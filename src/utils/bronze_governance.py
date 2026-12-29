import gzip
import hashlib
import json
import os
import shutil
import subprocess
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import boto3
from botocore.client import Config
from dotenv import load_dotenv
from pyspark.sql import SparkSession, functions as F
from pyspark.sql.types import (
    DoubleType,
    IntegerType,
    LongType,
    StringType,
    StructField,
    StructType,
    TimestampType,
)

PROJECT_ROOT = Path(__file__).resolve().parents[2]
load_dotenv(PROJECT_ROOT / "deploy" / ".env", override=False)

PCAP_MAGIC_BYTES = {
    b"\xd4\xc3\xb2\xa1",  # PCAP little-endian (microseconds)
    b"\xa1\xb2\xc3\xd4",  # PCAP big-endian (microseconds)
    b"\x4d\x3c\xb2\xa1",  # PCAP little-endian (nanoseconds)
    b"\xa1\xb2\x3c\x4d",  # PCAP big-endian (nanoseconds)
    b"\x0a\x0d\x0d\x0a",  # PCAPNG Section Header Block
}

MANIFEST_SCHEMA = StructType([
    StructField("batch_id", StringType(), False),
    StructField("pcap_sha256", StringType(), False),
    StructField("source_file", StringType(), False),
    StructField("pcap_stem", StringType(), False),
    StructField("file_size_bytes", LongType(), False),
    StructField("ingested_at", TimestampType(), False),
    StructField("ingest_date", StringType(), False),
    StructField("bronze_s3_uri", StringType(), False),
    StructField("zeek_filter_sha256", StringType(), False),
    StructField("pipeline_version", StringType(), False),
    StructField("log_summary_json", StringType(), False),
    StructField("status", StringType(), False),
    StructField("error_message", StringType(), True),
    StructField("source_tool", StringType(), True),
    StructField("schema_profile", StringType(), True),
    StructField("dedup_window_us", IntegerType(), True),
    StructField("dedup_stats_json", StringType(), True),
])

PIPELINE_LINEAGE_SCHEMA = StructType([
    StructField("batch_id", StringType(), False),
    StructField("capture_source", StringType(), False),
    StructField("source_tool", StringType(), False),
    StructField("schema_profile", StringType(), False),
    StructField("pipeline_version", StringType(), False),
    StructField("data_model_version", StringType(), False),
    StructField("silver_snapshot_id", LongType(), True),
    StructField("silver_records", LongType(), False),
    StructField("gold_flow_features_records", LongType(), False),
    StructField("gold_window_metrics_records", LongType(), False),
    StructField("gold_fact_records_json", StringType(), False),
    StructField("gold_dim_records_json", StringType(), False),
    StructField("completed_at", TimestampType(), False),
    StructField("ingest_date", StringType(), False),
    StructField("duration_seconds", DoubleType(), False),
    StructField("dq_anomaly_summary_json", StringType(), True),
])


def _str_to_bool(val: Optional[str], default: bool = True) -> bool:
    if val is None:
        return default
    return val.strip().lower() in ("1", "true", "yes", "on")


def _parse_csv_set(val: Optional[str], default: List[str]) -> set:
    if not val or not val.strip():
        return set(default)
    return {item.strip() for item in val.split(",") if item.strip()}


def compute_sha256(file_path: str) -> str:
    """Tính mã băm SHA-256 theo từng chunk 1MB để không tốn RAM với file PCAP lớn."""
    sha256 = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(1048576), b""):
            sha256.update(chunk)
    return sha256.hexdigest()


def validate_pcap_file(file_path: str) -> Tuple[str, str]:
    """
    Xác thực tệp đầu vào là định dạng PCAP hoặc PCAPNG hợp lệ qua 4 byte đầu (Magic Bytes).
    Trả về ('zeek', 'pcap') hoặc ('zeek', 'pcapng').
    """
    path_obj = Path(file_path)
    if not path_obj.exists() or path_obj.stat().st_size < 24:
        raise ValueError(f"Invalid or empty PCAP file: '{file_path}'")

    with open(file_path, "rb") as f:
        magic = f.read(4)

    if magic not in PCAP_MAGIC_BYTES:
        raise ValueError(
            f"Unsupported input format for '{path_obj.name}': "
            f"only PCAP/PCAPNG binary captures are accepted (magic={magic.hex()})."
        )

    profile = "pcapng" if magic == b"\x0a\x0d\x0d\x0a" else "pcap"
    return ("zeek", profile)


def get_pipeline_version(project_root: Path) -> str:
    """Lấy Git commit hash hiện tại hoặc fallback về biến môi trường PIPELINE_VERSION."""
    try:
        commit = subprocess.check_output(
            ["git", "rev-parse", "--short", "HEAD"],
            cwd=str(project_root),
            stderr=subprocess.DEVNULL,
        ).decode("utf-8").strip()
        if commit:
            return commit
    except Exception:
        pass
    return os.getenv("PIPELINE_VERSION", "unknown")


class BronzeGovernanceManager:
    def __init__(
        self,
        spark: SparkSession,
        project_root: Path = PROJECT_ROOT,
        catalog_name: str = "iceberg",
        enable_gzip: Optional[bool] = None,
        gzip_level: Optional[int] = None,
        upload_workers: Optional[int] = None,
        retention_days: Optional[int] = None,
        mandatory_logs: Optional[List[str]] = None,
        required_core_fields: Optional[List[str]] = None,
    ):
        self.spark = spark
        self.project_root = project_root
        self.catalog = catalog_name
        self.manifest_table = f"{self.catalog}.bronze.ingestion_manifest"
        self.lineage_table = f"{self.catalog}.bronze.pipeline_lineage"
        self.data_model_version = os.getenv("DATA_MODEL_VERSION", "dm_v2.0")

        self.bucket_name = os.getenv("WAREHOUSE_BUCKET", "warehouse")
        self.bronze_prefix = os.getenv("BRONZE_PREFIX", "bronze").strip("/")
        self.quarantine_prefix = os.getenv("QUARANTINE_PREFIX", "quarantine").strip("/")

        self.enable_gzip = (
            enable_gzip
            if enable_gzip is not None
            else _str_to_bool(os.getenv("BRONZE_ENABLE_GZIP"), default=True)
        )
        self.gzip_level = gzip_level if gzip_level is not None else int(os.getenv("BRONZE_GZIP_LEVEL", "1"))
        self.upload_workers = (
            upload_workers if upload_workers is not None else int(os.getenv("BRONZE_UPLOAD_WORKERS", "4"))
        )

        self.retention_days = (
            retention_days if retention_days is not None else int(os.getenv("BRONZE_LOCAL_RETENTION_DAYS", "7"))
        )
        self.mandatory_logs = (
            set(mandatory_logs)
            if mandatory_logs is not None
            else _parse_csv_set(os.getenv("BRONZE_MANDATORY_LOGS"), ["conn.log"])
        )
        self.required_core_fields = (
            set(required_core_fields)
            if required_core_fields is not None
            else _parse_csv_set(os.getenv("BRONZE_REQUIRED_CORE_FIELDS"), ["ts", "uid"])
        )
        self.pipeline_version = get_pipeline_version(project_root)

        self.s3_client = boto3.client(
            "s3",
            endpoint_url=os.getenv("MINIO_ENDPOINT", "http://localhost:9000"),
            aws_access_key_id=os.getenv("MINIO_ROOT_USER", "admin"),
            aws_secret_access_key=os.getenv("MINIO_ROOT_PASSWORD", "password"),
            region_name=os.getenv("MINIO_REGION", "us-east-1"),
            config=Config(signature_version="s3v4"),
        )

        self._ensure_manifest_table()
        self._ensure_lineage_table()

    def _bronze_table_properties(self, domain: str) -> Dict[str, str]:
        return {
            "format-version": "2",
            "write.parquet.compression-codec": "zstd",
            "write.metadata.delete-after-commit.enabled": "true",
            "write.metadata.previous-versions-max": "5",
            "history.expire.min-snapshots-to-keep": "5",
            "history.expire.max-snapshot-age-ms": str(7 * 86400 * 1000),
            "governance.layer": "bronze",
            "governance.owner": "data-engineering-nids",
            "governance.domain": domain,
        }

    def _sync_table_properties(self, table_name: str, props: Dict[str, str]) -> None:
        props_sql = ", ".join(f"'{k}' = '{v}'" for k, v in props.items())
        self.spark.sql(f"ALTER TABLE {table_name} SET TBLPROPERTIES ({props_sql})")

    def _sync_table_schema(self, table_name: str, schema: StructType) -> None:
        existing_cols = {f.name for f in self.spark.table(table_name).schema.fields}
        missing_cols = [
            f"{field.name} {field.dataType.simpleString()}"
            for field in schema.fields
            if field.name not in existing_cols
        ]
        if missing_cols:
            print(f"  [Schema Evolution] Adding columns to {table_name}: {missing_cols}")
            self.spark.sql(f"ALTER TABLE {table_name} ADD COLUMNS ({', '.join(missing_cols)})")

    def _ensure_manifest_table(self) -> None:
        self.spark.sql(f"CREATE NAMESPACE IF NOT EXISTS {self.catalog}.bronze")
        props = self._bronze_table_properties("ingestion-manifest")
        if not self.spark.catalog.tableExists(self.manifest_table):
            empty_df = self.spark.createDataFrame([], MANIFEST_SCHEMA)
            writer = empty_df.writeTo(self.manifest_table)
            for k, v in props.items():
                writer = writer.tableProperty(k, v)
            writer.partitionedBy(F.col("ingest_date")).create()
        else:
            self._sync_table_schema(self.manifest_table, MANIFEST_SCHEMA)
            self._sync_table_properties(self.manifest_table, props)

    def _ensure_lineage_table(self) -> None:
        self.spark.sql(f"CREATE NAMESPACE IF NOT EXISTS {self.catalog}.bronze")
        props = self._bronze_table_properties("pipeline-lineage")
        if not self.spark.catalog.tableExists(self.lineage_table):
            empty_df = self.spark.createDataFrame([], PIPELINE_LINEAGE_SCHEMA)
            writer = empty_df.writeTo(self.lineage_table)
            for k, v in props.items():
                writer = writer.tableProperty(k, v)
            writer.partitionedBy(F.col("ingest_date")).create()
        else:
            self._sync_table_schema(self.lineage_table, PIPELINE_LINEAGE_SCHEMA)
            self._sync_table_properties(self.lineage_table, props)

    def check_duplicate(
        self,
        pcap_sha256: str,
        zeek_filter_sha256: Optional[str] = None,
        dedup_window_us: Optional[int] = None,
    ) -> Optional[Dict[str, Any]]:
        """Kiểm tra trùng lặp theo pcap_sha256 (mã băm file .pcap gốc) và cấu hình trích xuất."""
        rows = (
            self.spark.table(self.manifest_table)
            .filter((F.col("pcap_sha256") == pcap_sha256) & (F.col("status") == "SUCCESS"))
            .select(
                "batch_id",
                "ingested_at",
                "bronze_s3_uri",
                "zeek_filter_sha256",
                "dedup_window_us",
            )
            .orderBy(F.col("ingested_at").desc())
            .collect()
        )
        if not rows:
            return None

        if zeek_filter_sha256 is None and dedup_window_us is None:
            r = rows[0]
            return {
                "batch_id": r["batch_id"],
                "ingested_at": str(r["ingested_at"]),
                "bronze_s3_uri": r["bronze_s3_uri"],
                "zeek_filter_sha256": r["zeek_filter_sha256"],
                "dedup_window_us": int(r["dedup_window_us"]) if r["dedup_window_us"] is not None else 0,
            }

        target_dedup = int(dedup_window_us) if dedup_window_us is not None else None
        for r in rows:
            row_dedup = int(r["dedup_window_us"]) if r["dedup_window_us"] is not None else 0
            filter_ok = (zeek_filter_sha256 is None) or (r["zeek_filter_sha256"] == zeek_filter_sha256)
            dedup_ok = (target_dedup is None) or (row_dedup == target_dedup)
            if filter_ok and dedup_ok:
                return {
                    "batch_id": r["batch_id"],
                    "ingested_at": str(r["ingested_at"]),
                    "bronze_s3_uri": r["bronze_s3_uri"],
                    "zeek_filter_sha256": r["zeek_filter_sha256"],
                    "dedup_window_us": row_dedup,
                }

        latest = rows[0]
        latest_dedup = int(latest["dedup_window_us"]) if latest["dedup_window_us"] is not None else 0
        print(
            f"  [Bronze Governance] WARNING: pcap_sha256 matched prior batch {latest['batch_id'][:8]}..., "
            f"but extraction config changed (filter={latest['zeek_filter_sha256'][:8]} -> "
            f"{(zeek_filter_sha256 or 'any')[:8]}, dedup_window_us={latest_dedup} -> "
            f"{target_dedup if target_dedup is not None else 'any'}). Proceeding with re-ingestion."
        )
        return None

    def validate_bronze_logs(self, local_bronze_dir: str) -> Tuple[bool, Dict[str, int], Optional[str]]:
        log_files = sorted(Path(local_bronze_dir).glob("*.log"))
        non_empty_logs = [f for f in log_files if f.stat().st_size > 0]

        if not non_empty_logs:
            return False, {}, "No non-empty Zeek .log files generated from PCAP."

        existing_names = {f.name for f in non_empty_logs}
        missing_mandatory = self.mandatory_logs - existing_names
        if missing_mandatory:
            return False, {}, f"Missing or empty mandatory log files: {sorted(missing_mandatory)}"

        record_counts: Dict[str, int] = {}

        for log_path in non_empty_logs:
            count = 0
            is_mandatory = log_path.name in self.mandatory_logs
            try:
                with open(log_path, "r", encoding="utf-8") as f:
                    for line_num, line in enumerate(f, start=1):
                        line = line.strip()
                        if not line:
                            continue
                        record = json.loads(line)
                        if not isinstance(record, dict):
                            return False, record_counts, f"{log_path.name}:{line_num} is not a JSON object."
                        if is_mandatory and self.required_core_fields and not self.required_core_fields.issubset(record.keys()):
                            return (
                                False,
                                record_counts,
                                f"{log_path.name}:{line_num} missing required fields {sorted(self.required_core_fields)}.",
                            )
                        count += 1
            except Exception as exc:
                return False, record_counts, f"Corrupted JSON in {log_path.name}: {exc}"

            if count == 0:
                return False, record_counts, f"{log_path.name} contains 0 valid JSON records."
            record_counts[log_path.name] = count

        return True, record_counts, None

    def _prefix_exists(self, prefix: str) -> bool:
        resp = self.s3_client.list_objects_v2(Bucket=self.bucket_name, Prefix=prefix, MaxKeys=1)
        return resp.get("KeyCount", 0) > 0

    def _compress_and_upload_file(
        self,
        file_path: Path,
        s3_prefix: str,
        s3_metadata: Dict[str, str],
    ) -> str:
        if self.enable_gzip:
            gz_path = file_path.parent / f"{file_path.name}.gz"
            try:
                with open(file_path, "rb") as f_in, gzip.open(gz_path, "wb", compresslevel=self.gzip_level) as f_out:
                    shutil.copyfileobj(f_in, f_out, length=65536)

                s3_key = f"{s3_prefix}/{gz_path.name}"
                self.s3_client.upload_file(
                    Filename=str(gz_path),
                    Bucket=self.bucket_name,
                    Key=s3_key,
                    ExtraArgs={
                        "ContentType": "application/gzip",
                        "ContentEncoding": "gzip",
                        "Metadata": s3_metadata,
                    },
                )
                return s3_key
            finally:
                if gz_path.exists():
                    gz_path.unlink()
        else:
            s3_key = f"{s3_prefix}/{file_path.name}"
            self.s3_client.upload_file(
                Filename=str(file_path),
                Bucket=self.bucket_name,
                Key=s3_key,
                ExtraArgs={
                    "ContentType": "text/plain",
                    "Metadata": s3_metadata,
                },
            )
            return s3_key

    def _upload_dedup_stats(
        self,
        local_bronze_dir: str,
        s3_prefix: str,
        dedup_stats: Optional[Dict[str, Any]],
        s3_metadata: Dict[str, str],
    ) -> None:
        dedup_json_path = Path(local_bronze_dir) / "dedup_stats.json"
        if dedup_json_path.exists():
            self.s3_client.upload_file(
                Filename=str(dedup_json_path),
                Bucket=self.bucket_name,
                Key=f"{s3_prefix}/dedup_stats.json",
                ExtraArgs={
                    "ContentType": "application/json",
                    "Metadata": s3_metadata,
                },
            )
        elif dedup_stats is not None:
            self.s3_client.put_object(
                Bucket=self.bucket_name,
                Key=f"{s3_prefix}/dedup_stats.json",
                Body=json.dumps(dedup_stats, indent=2).encode("utf-8"),
                ContentType="application/json",
                Metadata=s3_metadata,
            )

    def archive_to_minio_append_only(
        self,
        local_bronze_dir: str,
        pcap_path: str,
        pcap_stem: str,
        zeek_filter_path: str,
        pcap_sha256: str,
        schema_profile: str = "pcap",
        batch_id: Optional[str] = None,
        dedup_window_us: int = 0,
        dedup_stats: Optional[Dict[str, Any]] = None,
    ) -> Tuple[str, str]:
        """Kiểm tra chất lượng log Zeek, nén Gzip mức nhẹ, đẩy Append-Only lên MinIO và ghi Manifest."""
        now_utc = datetime.now(timezone.utc)
        batch_id = batch_id or str(uuid.uuid4())
        ingest_date = now_utc.strftime("%Y-%m-%d")
        hive_partition = now_utc.strftime("year=%Y/month=%m/day=%d")

        file_size = os.path.getsize(pcap_path)
        source_file = os.path.basename(pcap_path)
        zeek_filter_sha256 = compute_sha256(zeek_filter_path) if os.path.exists(zeek_filter_path) else "none"

        # Tự động nạp dedup_stats.json nếu pcap_extractor đã ghi xuống local_bronze_dir
        dedup_json_path = Path(local_bronze_dir) / "dedup_stats.json"
        if dedup_stats is None and dedup_json_path.exists():
            try:
                with open(dedup_json_path, "r", encoding="utf-8") as f:
                    dedup_stats = json.load(f)
            except Exception:
                dedup_stats = None

        effective_dedup_window_us = (
            int(dedup_stats.get("dedup_window_us", dedup_window_us))
            if isinstance(dedup_stats, dict)
            else int(dedup_window_us)
        )
        dedup_stats_json = json.dumps(dedup_stats) if dedup_stats is not None else None

        is_valid, record_counts, err_msg = self.validate_bronze_logs(local_bronze_dir)
        files_to_upload = [f for f in Path(local_bronze_dir).glob("*.log") if f.stat().st_size > 0] if is_valid else []

        if not is_valid:
            quarantine_target = f"{self.quarantine_prefix}/zeek/{hive_partition}/{pcap_stem}__{batch_id[:8]}"
            for f in Path(local_bronze_dir).glob("*.log"):
                if f.stat().st_size > 0:
                    self.s3_client.upload_file(str(f), self.bucket_name, f"{quarantine_target}/{f.name}")
            if dedup_json_path.exists():
                self.s3_client.upload_file(
                    str(dedup_json_path),
                    self.bucket_name,
                    f"{quarantine_target}/dedup_stats.json",
                    ExtraArgs={"ContentType": "application/json"},
                )
            quarantine_uri = f"s3a://{self.bucket_name}/{quarantine_target}"
            self._append_manifest_record(
                batch_id=batch_id,
                pcap_sha256=pcap_sha256,
                source_file=source_file,
                pcap_stem=pcap_stem,
                file_size_bytes=file_size,
                ingested_at=now_utc,
                ingest_date=ingest_date,
                bronze_s3_uri=quarantine_uri,
                zeek_filter_sha256=zeek_filter_sha256,
                log_summary_json=json.dumps(record_counts),
                status="QUARANTINED",
                error_message=err_msg,
                source_tool="zeek",
                schema_profile=schema_profile,
                dedup_window_us=effective_dedup_window_us,
                dedup_stats_json=dedup_stats_json,
            )
            shutil.rmtree(local_bronze_dir, ignore_errors=True)
            raise ValueError(f"[Bronze Quarantine] Batch {batch_id} rejected: {err_msg} (Moved to {quarantine_uri})")

        base_prefix = f"{self.bronze_prefix}/zeek/{hive_partition}/{pcap_stem}"
        target_prefix = f"{base_prefix}__{batch_id[:8]}" if self._prefix_exists(f"{base_prefix}/") else base_prefix

        s3_metadata = {
            "batch-id": batch_id,
            "pcap-sha256": pcap_sha256,
            "source-file": source_file,
            "source-tool": "zeek",
            "schema-profile": schema_profile,
            "zeek-filter-sha256": zeek_filter_sha256,
            "dedup-window-us": str(effective_dedup_window_us),
            "pipeline-version": self.pipeline_version,
            "ingested-at": now_utc.isoformat(),
        }

        with ThreadPoolExecutor(max_workers=self.upload_workers) as executor:
            futures = [
                executor.submit(self._compress_and_upload_file, file_obj, target_prefix, s3_metadata)
                for file_obj in files_to_upload
            ]
            for fut in futures:
                fut.result()

        self._upload_dedup_stats(local_bronze_dir, target_prefix, dedup_stats, s3_metadata)

        bronze_s3_uri = f"s3a://{self.bucket_name}/{target_prefix}"

        self._append_manifest_record(
            batch_id=batch_id,
            pcap_sha256=pcap_sha256,
            source_file=source_file,
            pcap_stem=pcap_stem,
            file_size_bytes=file_size,
            ingested_at=now_utc,
            ingest_date=ingest_date,
            bronze_s3_uri=bronze_s3_uri,
            zeek_filter_sha256=zeek_filter_sha256,
            log_summary_json=json.dumps(record_counts),
            status="SUCCESS",
            error_message=None,
            source_tool="zeek",
            schema_profile=schema_profile,
            dedup_window_us=effective_dedup_window_us,
            dedup_stats_json=dedup_stats_json,
        )

        fmt_label = "Gzip" if self.enable_gzip else "raw"
        dedup_note = " + dedup_stats.json" if (dedup_stats is not None or dedup_json_path.exists()) else ""
        print(f"  [Bronze -> MinIO] Archived {len(files_to_upload)} {fmt_label} Zeek log(s){dedup_note}: {bronze_s3_uri}")
        return bronze_s3_uri, batch_id

    def _append_manifest_record(self, **kwargs) -> None:
        kwargs["pipeline_version"] = self.pipeline_version
        kwargs.setdefault("dedup_window_us", 0)
        kwargs.setdefault("dedup_stats_json", None)
        df_record = self.spark.createDataFrame([kwargs], schema=MANIFEST_SCHEMA)
        df_record.coalesce(1).writeTo(self.manifest_table).append()

    def get_latest_snapshot_id(self, namespace: str, table_name: str) -> Optional[int]:
        full_table = f"{self.catalog}.{namespace}.{table_name}"
        if not self.spark.catalog.tableExists(full_table):
            return None
        rows = self.spark.sql(
            f"SELECT snapshot_id FROM {full_table}.snapshots ORDER BY committed_at DESC LIMIT 1"
        ).collect()
        return int(rows[0]["snapshot_id"]) if rows else None

    def record_pipeline_lineage(
        self,
        batch_id: str,
        capture_source: str,
        schema_profile: str,
        silver_records: int,
        gold_flow_features_records: int,
        gold_window_metrics_records: int,
        gold_fact_counts: Dict[str, int],
        gold_dim_counts: Dict[str, int],
        duration_seconds: float,
        dq_anomaly_summary: Optional[Dict[str, Any]] = None,
    ) -> None:
        now_utc = datetime.now(timezone.utc)
        silver_snapshot_id = self.get_latest_snapshot_id("silver", "unified_flows")

        record = {
            "batch_id": batch_id,
            "capture_source": capture_source,
            "source_tool": "zeek",
            "schema_profile": schema_profile,
            "pipeline_version": self.pipeline_version,
            "data_model_version": self.data_model_version,
            "silver_snapshot_id": silver_snapshot_id,
            "silver_records": int(silver_records),
            "gold_flow_features_records": int(gold_flow_features_records),
            "gold_window_metrics_records": int(gold_window_metrics_records),
            "gold_fact_records_json": json.dumps(gold_fact_counts),
            "gold_dim_records_json": json.dumps(gold_dim_counts),
            "completed_at": now_utc,
            "ingest_date": now_utc.strftime("%Y-%m-%d"),
            "duration_seconds": round(float(duration_seconds), 2),
            "dq_anomaly_summary_json": json.dumps(dq_anomaly_summary) if dq_anomaly_summary is not None else None,
        }
        df_record = self.spark.createDataFrame([record], schema=PIPELINE_LINEAGE_SCHEMA)
        df_record.coalesce(1).writeTo(self.lineage_table).append()
        print(
            f"  [Lineage -> Iceberg] Recorded end-to-end lineage for batch {batch_id[:8]}... "
            f"(Silver snapshot: {silver_snapshot_id})"
        )

    def enforce_local_retention(self, bronze_base_dir: str, enable_local: bool = True) -> None:
        base_path = Path(bronze_base_dir)
        if not base_path.exists():
            return

        if not enable_local:
            for item in base_path.iterdir():
                if item.is_dir():
                    shutil.rmtree(item, ignore_errors=True)
            print("  [Bronze Local] Cleaned all local Bronze directories (ENABLE_LOCAL_STORAGE=false).")
            return

        cutoff_epoch = time.time() - (self.retention_days * 86400)
        removed = 0
        for item in base_path.iterdir():
            if item.is_dir() and item.stat().st_mtime < cutoff_epoch:
                shutil.rmtree(item, ignore_errors=True)
                removed += 1

        if removed > 0:
            print(f"  [Bronze Local] Evicted {removed} expired directories older than {self.retention_days} days.")
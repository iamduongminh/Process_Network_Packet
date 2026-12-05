import os
import glob
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional
from dotenv import load_dotenv
from pyspark.sql import DataFrame, SparkSession, functions as F

PROJECT_ROOT = Path(__file__).resolve().parents[2]
load_dotenv(PROJECT_ROOT / "deploy" / ".env", override=False)

DIM_PRIMARY_KEYS = {
    "dim_time": ["time_key"],
    "dim_host": ["ip_address"],
    "dim_port": ["port_proto_key"],
    "dim_protocol": ["protocol_key"],
}

TABLE_SORT_ORDERS = {
    "silver.unified_flows": ["capture_source", "event_time"],
    "gold.fact_flows": ["capture_source", "traffic_direction", "event_time"],
    "gold.flow_features": ["capture_source", "uid"],
    "gold.window_metrics": ["capture_source", "window_start"],
}


def _str_to_bool(val: Optional[str], default: bool = True) -> bool:
    if val is None:
        return default
    return val.strip().lower() in ("1", "true", "yes", "on")


class MedallionStorageManager:
    """
    Quản lý lưu trữ Medallion (Local + Apache Iceberg) với đầy đủ quản trị metadata:
    - Tự động tiến hóa Schema (ALTER TABLE ADD COLUMNS) có ghi nhật ký
    - Áp dụng Write Sort Order tối ưu thống kê cột min/max trong manifest
    - Gắn Table Properties & Lineage Tags (batch_id, pipeline_version, layer, retention)
    - Hợp nhất khóa chiều Dimension không mất dữ liệu lịch sử
    - Chống trùng lặp phân vùng Fact/Silver khi chạy lại với --force
    """

    def __init__(
        self,
        spark: SparkSession,
        pcap_stem: str,
        enable_local: Optional[bool] = None,
        enable_lakehouse: Optional[bool] = None,
        local_format: Optional[str] = None,
        lakehouse_mode: str = "append",
        force_reingest: bool = False,
        catalog_name: str = "iceberg",
        batch_id: Optional[str] = None,
        pipeline_version: Optional[str] = None,
    ):
        self.spark = spark
        self.pcap_stem = pcap_stem

        self.enable_local = (
            enable_local
            if enable_local is not None
            else _str_to_bool(os.getenv("ENABLE_LOCAL_STORAGE"), default=True)
        )
        self.enable_lakehouse = (
            enable_lakehouse
            if enable_lakehouse is not None
            else _str_to_bool(os.getenv("ENABLE_LAKEHOUSE_STORAGE"), default=True)
        )
        self.local_format = (
            local_format
            or os.getenv("LOCAL_STORAGE_FORMAT", "parquet").strip().lower()
        )
        if self.local_format not in ("parquet", "csv"):
            raise ValueError(f"Unsupported local_format: {self.local_format}. Use 'parquet' or 'csv'.")

        self.lakehouse_mode = lakehouse_mode
        self.force_reingest = force_reingest
        self.catalog = catalog_name
        self.batch_id = batch_id or "manual_run"
        self.pipeline_version = pipeline_version or os.getenv("PIPELINE_VERSION", "v1.0.0")
        self.data_model_version = os.getenv("DATA_MODEL_VERSION", "dm_v1.0")
        self.governance_owner = os.getenv("GOVERNANCE_OWNER", "dminh14")
        self.governance_domain = os.getenv("GOVERNANCE_DOMAIN", "network_intrusion_detection")
        self.retain_snapshots = os.getenv("ICEBERG_RETAIN_SNAPSHOTS", "5")
        self.max_snapshot_age_hours = int(os.getenv("ICEBERG_SNAPSHOT_MAX_AGE_HOURS", "72"))

        if self.enable_lakehouse:
            self.spark.sql(f"CREATE NAMESPACE IF NOT EXISTS {self.catalog}.silver")
            self.spark.sql(f"CREATE NAMESPACE IF NOT EXISTS {self.catalog}.gold")

    def _build_governance_properties(self, namespace: str) -> Dict[str, str]:
        """Tạo tập thuộc tính kỹ thuật & quản trị (TBLPROPERTIES) cho bảng Iceberg."""
        max_age_ms = self.max_snapshot_age_hours * 3600 * 1000
        return {
            "format-version": "2",
            "write.format.default": "parquet",
            "write.parquet.compression-codec": "zstd",
            "write.target-file-size-bytes": "134217728",
            "write.metadata.metrics.default": "truncate(16)",
            "write.metadata.delete-after-commit.enabled": "true",
            "write.metadata.previous-versions-max": "3",
            "history.expire.min-snapshots-to-keep": str(self.retain_snapshots),
            "history.expire.max-snapshot-age-ms": str(max_age_ms),
            "governance.layer": namespace,
            "governance.domain": self.governance_domain,
            "governance.owner": self.governance_owner,
            "governance.pipeline.version": self.pipeline_version,
            "governance.last.batch.id": self.batch_id,
            "governance.last.capture.source": self.pcap_stem,
            "governance.updated.at.utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "data.model.version": self.data_model_version,
        }

    def _apply_table_governance(self, full_table: str, namespace: str, table_name: str, df_cols: List[str]) -> None:
        """Đồng bộ TBLPROPERTIES và Write Sort Order trên bảng Iceberg."""
        props = self._build_governance_properties(namespace)
        props_sql = ", ".join(f"'{k}' = '{v}'" for k, v in props.items())
        self.spark.sql(f"ALTER TABLE {full_table} SET TBLPROPERTIES ({props_sql})")

        table_key = f"{namespace}.{table_name}"
        sort_cols = [c for c in TABLE_SORT_ORDERS.get(table_key, []) if c in df_cols]
        if sort_cols:
            order_expr = ", ".join(sort_cols)
            self.spark.sql(f"ALTER TABLE {full_table} WRITE ORDERED BY {order_expr}")

    def _sync_iceberg_schema(self, full_table: str, df: DataFrame) -> None:
        """Tự động bổ sung cột mới vào bảng Iceberg hiện có và ghi log tiến hóa schema."""
        existing_cols = {f.name for f in self.spark.table(full_table).schema.fields}
        missing_cols = [
            f"{field.name} {field.dataType.simpleString()}"
            for field in df.schema.fields
            if field.name not in existing_cols
        ]
        if missing_cols:
            print(f"  [Schema Evolution] Adding columns to {full_table}: {missing_cols}")
            self.spark.sql(f"ALTER TABLE {full_table} ADD COLUMNS ({', '.join(missing_cols)})")

    def _write_local(self, df: DataFrame, output_path: str) -> None:
        if not self.enable_local:
            return

        tmp_dir = f"{output_path}_tmp"
        if os.path.exists(tmp_dir):
            shutil.rmtree(tmp_dir)

        if self.local_format == "csv":
            df.coalesce(1).write.mode("overwrite").option("header", "true").csv(tmp_dir)
            part_files = glob.glob(os.path.join(tmp_dir, "part-*.csv"))
            final_file = f"{output_path}.csv"
        else:
            df.coalesce(1).write.mode("overwrite").parquet(tmp_dir)
            part_files = glob.glob(os.path.join(tmp_dir, "part-*.parquet"))
            final_file = f"{output_path}.parquet"

        if part_files:
            os.makedirs(os.path.dirname(final_file), exist_ok=True)
            shutil.move(part_files[0], final_file)
            print(f"  [Local -> {self.local_format.upper()}] Saved: {final_file}")

        shutil.rmtree(tmp_dir, ignore_errors=True)

    def _write_iceberg(
        self,
        df: DataFrame,
        namespace: str,
        table_name: str,
        mode: Optional[str] = None,
        partition_cols: Optional[List[str]] = None,
        replace_partition: bool = False,
    ) -> None:
        if not self.enable_lakehouse:
            return

        full_table = f"{self.catalog}.{namespace}.{table_name}"
        write_mode = mode or self.lakehouse_mode
        props = self._build_governance_properties(namespace)

        table_key = f"{namespace}.{table_name}"
        sort_cols = [c for c in TABLE_SORT_ORDERS.get(table_key, []) if c in df.columns]
        # Coalesce trước khi sortWithinPartitions để giữ nguyên thứ tự sắp xếp và tận dụng 2 nhân CPU
        target_parts = 1 if table_name.startswith("dim_") else 2
        df_to_write = (
            df.coalesce(target_parts).sortWithinPartitions(*sort_cols)
            if sort_cols
            else df.coalesce(target_parts)
        )

        writer = df_to_write.writeTo(full_table)

        if not self.spark.catalog.tableExists(full_table) or write_mode == "overwrite":
            for k, v in props.items():
                writer = writer.tableProperty(k, v)
            if partition_cols:
                valid_cols = [F.col(c) for c in partition_cols if c in df.columns]
                if valid_cols:
                    writer = writer.partitionedBy(*valid_cols)

            if not self.spark.catalog.tableExists(full_table):
                writer.create()
            else:
                writer.createOrReplace()
            self._apply_table_governance(full_table, namespace, table_name, df.columns)
        else:
            self._sync_iceberg_schema(full_table, df_to_write)
            self._apply_table_governance(full_table, namespace, table_name, df.columns)
            if replace_partition and "capture_source" in df.columns:
                safe_stem = self.pcap_stem.replace("'", "''")
                self.spark.sql(f"DELETE FROM {full_table} WHERE capture_source = '{safe_stem}'")
            writer.append()

        print(f"  [Lakehouse -> Iceberg] Committed ({write_mode}): {full_table}")

    def save_silver(self, df_silver: DataFrame, silver_base_dir: str) -> None:
        local_out = os.path.join(silver_base_dir, self.pcap_stem, "unified_flows")
        self._write_local(df_silver, local_out)
        self._write_iceberg(
            df_silver,
            "silver",
            "unified_flows",
            partition_cols=["capture_source"],
            replace_partition=self.force_reingest,
        )

    def save_gold_feature_store(
        self,
        df_flow_features: DataFrame,
        df_window_metrics: DataFrame,
        feature_store_base_dir: str,
    ) -> None:
        fs_dir = os.path.join(feature_store_base_dir, self.pcap_stem)

        self._write_local(df_flow_features, os.path.join(fs_dir, "flow_features"))
        self._write_iceberg(
            df_flow_features,
            "gold",
            "flow_features",
            partition_cols=["capture_source"],
            replace_partition=self.force_reingest,
        )

        self._write_local(df_window_metrics, os.path.join(fs_dir, "window_metrics"))
        self._write_iceberg(
            df_window_metrics,
            "gold",
            "window_metrics",
            partition_cols=["capture_source"],
            replace_partition=self.force_reingest,
        )

    def save_gold_data_model(
        self,
        dimensions: Dict[str, DataFrame],
        facts: Dict[str, DataFrame],
        data_model_base_dir: str,
    ) -> None:
        dw_dir = os.path.join(data_model_base_dir, self.pcap_stem)

        for name, df_dim in dimensions.items():
            self._write_local(df_dim, os.path.join(dw_dir, name))
            full_table = f"{self.catalog}.gold.{name}"

            if self.enable_lakehouse and self.spark.catalog.tableExists(full_table) and name in DIM_PRIMARY_KEYS:
                self._sync_iceberg_schema(full_table, df_dim)
                pk_cols = DIM_PRIMARY_KEYS[name]
                df_existing = self.spark.table(full_table)
                df_merged = (
                    df_existing.unionByName(df_dim, allowMissingColumns=True)
                    .dropDuplicates(pk_cols)
                    .cache()
                )
                _ = df_merged.count()
                try:
                    self._write_iceberg(df_merged, "gold", name, mode="overwrite")
                finally:
                    df_merged.unpersist()
            else:
                self._write_iceberg(df_dim, "gold", name, mode="overwrite")

        for name, df_fact in facts.items():
            self._write_local(df_fact, os.path.join(dw_dir, name))
            fact_partitions = (
                ["capture_source", "traffic_direction"]
                if "traffic_direction" in df_fact.columns
                else ["capture_source"]
            )
            self._write_iceberg(
                df_fact,
                "gold",
                name,
                partition_cols=fact_partitions,
                replace_partition=self.force_reingest,
            )
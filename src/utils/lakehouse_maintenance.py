import os
import json
import argparse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from configs.pipeline_config import BRONZE_DIR
from src.utils.spark_session import (
    get_spark_session,
    CATALOG_URI,
    ICEBERG_PG_HOST,
    ICEBERG_PG_PORT,
    ICEBERG_PG_DB,
    ICEBERG_PG_USER,
    ICEBERG_PG_PASSWORD,
)
from src.utils.bronze_governance import BronzeGovernanceManager

PROJECT_ROOT = Path(__file__).resolve().parents[2]
MANAGED_NAMESPACES = ["bronze", "silver", "gold"]
MIN_ORPHAN_RETENTION_HOURS = 24


def create_baseline_tag(spark, tag_name: str, catalog: str = "iceberg") -> None:
    """Gắn nhãn phiên bản cố định (Iceberg Tag) lên toàn bộ bảng Silver & Gold."""
    safe_tag = tag_name.replace("'", "''")
    for ns in ["silver", "gold"]:
        if not spark.catalog.databaseExists(f"{catalog}.{ns}"):
            continue
        tables = [row.tableName for row in spark.sql(f"SHOW TABLES IN {catalog}.{ns}").collect()]
        for tbl in tables:
            full_tbl = f"{catalog}.{ns}.{tbl}"
            spark.sql(f"ALTER TABLE {full_tbl} CREATE OR REPLACE TAG `{safe_tag}`")
            print(f"  [Version Tag] Tagged {full_tbl} -> '{tag_name}'")


def inspect_postgres_catalog_pointers() -> List[Dict[str, Any]]:
    """
    Kiểm tra con trỏ metadata_location trực tiếp từ backend PostgreSQL của REST Catalog.
    Nếu môi trường chưa cài psycopg2, tự động fallback sang REST Catalog API.
    """
    try:
        import psycopg2
        conn = psycopg2.connect(
            host=ICEBERG_PG_HOST,
            port=ICEBERG_PG_PORT,
            dbname=ICEBERG_PG_DB,
            user=ICEBERG_PG_USER,
            password=ICEBERG_PG_PASSWORD,
            connect_timeout=5,
        )
        try:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT catalog_name, table_namespace, table_name,
                           metadata_location, previous_metadata_location
                    FROM iceberg_tables
                    ORDER BY table_namespace, table_name;
                    """
                )
                rows = cur.fetchall()
                return [
                    {
                        "source": "postgresql",
                        "catalog": r[0],
                        "namespace": r[1],
                        "table": r[2],
                        "metadata_location": r[3],
                        "previous_metadata_location": r[4],
                    }
                    for r in rows
                ]
        finally:
            conn.close()
    except ImportError:
        # Fallback qua Iceberg REST API nếu chưa cài psycopg2-binary
        results = []
        for ns in MANAGED_NAMESPACES:
            url = f"{CATALOG_URI}/v1/namespaces/{ns}/tables"
            try:
                with urllib.request.urlopen(url, timeout=5) as resp:
                    payload = json.loads(resp.read().decode("utf-8"))
                    for ident in payload.get("identifiers", []):
                        results.append({
                            "source": "rest_api_fallback",
                            "catalog": "rest_backend",
                            "namespace": ns,
                            "table": ident.get("name"),
                            "metadata_location": "Unavailable via REST API (install psycopg2-binary to inspect pointer)",
                        })
            except Exception:
                continue
        return results
    except Exception as exc:
        print(f"  [Warn] Cannot query PostgreSQL catalog directly ({exc}). Falling back to Spark metadata.")
        return []


def inspect_lakehouse_metadata(spark, catalog: str = "iceberg", output_json: Optional[str] = None) -> Dict[str, Any]:
    """
    Thu thập và hiển thị báo cáo Metadata Observability toàn diện:
    - Con trỏ catalog trên PostgreSQL
    - Số lượng snapshot, danh sách tags/branches ($refs)
    - Tổng số data files, phân vùng, dung lượng lưu trữ và cảnh báo small-file bloat theo phân vùng
    - Thống kê phân vùng của bảng fact_flows
    """
    print("\n" + "=" * 86)
    print("ICEBERG METADATA & CATALOG OBSERVABILITY REPORT")
    print("=" * 86)

    pg_pointers = inspect_postgres_catalog_pointers()
    if pg_pointers:
        print(f"[1] Catalog Backend Pointers ({pg_pointers[0]['source']}): {len(pg_pointers)} tables registered")
        for p in pg_pointers:
            loc = p.get("metadata_location")
            if p["source"] == "postgresql" and loc:
                meta_display = os.path.basename(loc)
            else:
                meta_display = loc or "None"
            print(f"    - {p['namespace']}.{p['table']:<22} -> {meta_display}")

    report: Dict[str, Any] = {
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "catalog_pointers": pg_pointers,
        "tables": [],
    }

    print("\n[2] Table Snapshots, Storage & Governance Metrics:")
    header = f"    {'Table':<28} | {'Snaps':>5} | {'Parts':>5} | {'Files':>5} | {'Records':>9} | {'Size(MB)':>8} | {'Batch / Model'}"
    print(header)
    print("    " + "-" * (len(header) - 4))

    for ns in MANAGED_NAMESPACES:
        if not spark.catalog.databaseExists(f"{catalog}.{ns}"):
            continue
        tables = [row.tableName for row in spark.sql(f"SHOW TABLES IN {catalog}.{ns}").collect()]
        for tbl in tables:
            full_tbl = f"{catalog}.{ns}.{tbl}"

            snap_df = spark.table(f"{full_tbl}.snapshots")
            snap_count = snap_df.count()
            latest_snap = (
                snap_df.orderBy("committed_at", ascending=False).select("snapshot_id").first()
            )
            latest_snap_id = latest_snap["snapshot_id"] if latest_snap else None

            part_count = max(spark.table(f"{full_tbl}.partitions").count(), 1)

            files_row = spark.sql(
                f"""
                SELECT
                    COUNT(*) AS file_count,
                    COALESCE(SUM(record_count), 0) AS total_records,
                    COALESCE(SUM(file_size_in_bytes), 0) AS total_bytes
                FROM {full_tbl}.files
                """
            ).first()

            file_count = int(files_row["file_count"])
            total_records = int(files_row["total_records"])
            total_mb = round(int(files_row["total_bytes"]) / (1024 * 1024), 2)
            avg_file_mb = round(total_mb / file_count, 2) if file_count > 0 else 0.0

            refs = [
                f"{r['type']}:{r['name']}"
                for r in spark.table(f"{full_tbl}.refs").collect()
                if r["name"] != "main"
            ]

            props_rows = spark.sql(f"SHOW TBLPROPERTIES {full_tbl}").collect()
            props = {r["key"]: r["value"] for r in props_rows}
            last_batch = props.get("governance.last.batch.id", "-")[:8]
            dm_ver = props.get("data.model.version", "-")

            # Chỉ cảnh báo SMALL_FILES khi tồn tại phân vùng có nhiều hơn 1 file nhỏ cần gom
            has_uncompacted_small_files = (file_count > part_count) and (avg_file_mb < 16.0)
            small_file_warn = " [SMALL_FILES]" if has_uncompacted_small_files else ""
            print(
                f"    {ns + '.' + tbl:<28} | {snap_count:>5} | {part_count:>5} | {file_count:>5} | "
                f"{total_records:>9} | {total_mb:>8.2f} | batch={last_batch} ({dm_ver}){small_file_warn}"
            )

            report["tables"].append({
                "table": f"{ns}.{tbl}",
                "latest_snapshot_id": latest_snap_id,
                "snapshot_count": snap_count,
                "partition_count": part_count,
                "file_count": file_count,
                "total_records": total_records,
                "total_size_mb": total_mb,
                "avg_file_size_mb": avg_file_mb,
                "small_file_warning": has_uncompacted_small_files,
                "refs": refs,
                "governance": {
                    "layer": props.get("governance.layer"),
                    "pipeline_version": props.get("governance.pipeline.version"),
                    "data_model_version": dm_ver,
                    "last_batch_id": props.get("governance.last.batch.id"),
                    "last_capture_source": props.get("governance.last.capture.source"),
                },
            })

    # Kiểm tra chi tiết phân vùng của bảng trung tâm gold.fact_flows nếu đã tồn tại
    if spark.catalog.tableExists(f"{catalog}.gold.fact_flows"):
        print("\n[3] gold.fact_flows Partition Distribution:")
        part_rows = spark.sql(
            f"""
            SELECT partition, record_count, file_count
            FROM {catalog}.gold.fact_flows.partitions
            ORDER BY record_count DESC
            """
        ).collect()
        for pr in part_rows:
            print(f"    - {pr['partition']} -> records={pr['record_count']}, files={pr['file_count']}")

    print("=" * 86 + "\n")

    if output_json:
        out_path = Path(output_json)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
        print(f"  [Metadata Report] Exported JSON to: {out_path}")

    return report


def run_maintenance(
    retain_snapshots: int = 5,
    older_than_hours: int = 24,
    tag_name: Optional[str] = None,
    inspect_only: bool = False,
    json_report: Optional[str] = None,
    spark_session=None,
) -> None:
    own_spark = spark_session is None
    spark = spark_session or get_spark_session("NIDS_Lakehouse_Maintenance")
    spark.sparkContext.setLogLevel("WARN")

    now_utc = datetime.now(timezone.utc)
    snapshot_cutoff_ts = (now_utc - timedelta(hours=older_than_hours)).strftime("%Y-%m-%d %H:%M:%S")
    effective_orphan_hours = max(older_than_hours, MIN_ORPHAN_RETENTION_HOURS)
    orphan_cutoff_ts = (now_utc - timedelta(hours=effective_orphan_hours)).strftime("%Y-%m-%d %H:%M:%S")

    try:
        if inspect_only:
            inspect_lakehouse_metadata(spark, output_json=json_report)
            return

        if older_than_hours < MIN_ORPHAN_RETENTION_HOURS:
            print(
                f"[Info] remove_orphan_files requires >= {MIN_ORPHAN_RETENTION_HOURS}h safety window; "
                f"using {effective_orphan_hours}h for orphan cleanup and {older_than_hours}h for snapshot expiration."
            )

        if tag_name:
            print(f"[Versioning] Creating baseline tag '{tag_name}'...")
            create_baseline_tag(spark, tag_name)

        for ns in MANAGED_NAMESPACES:
            if not spark.catalog.databaseExists(f"iceberg.{ns}"):
                continue
            tables = [row.tableName for row in spark.sql(f"SHOW TABLES IN iceberg.{ns}").collect()]
            for tbl in tables:
                full_tbl = f"iceberg.{ns}.{tbl}"
                print(f"[Maintenance] Optimizing {full_tbl}...")
                spark.sql(
                    f"CALL iceberg.system.rewrite_data_files("
                    f"table => '{full_tbl}', options => map('min-input-files', '2'))"
                )
                spark.sql(f"CALL iceberg.system.rewrite_manifests('{full_tbl}')")
                spark.sql(
                    f"CALL iceberg.system.expire_snapshots("
                    f"table => '{full_tbl}', older_than => TIMESTAMP '{snapshot_cutoff_ts}', retain_last => {retain_snapshots})"
                )
                spark.sql(
                    f"CALL iceberg.system.remove_orphan_files("
                    f"table => '{full_tbl}', older_than => TIMESTAMP '{orphan_cutoff_ts}')"
                )

        bronze_gov = BronzeGovernanceManager(spark=spark, project_root=PROJECT_ROOT)
        bronze_gov.enforce_local_retention(BRONZE_DIR, enable_local=True)

        # In báo cáo metadata sau khi hoàn tất tối ưu
        inspect_lakehouse_metadata(spark, output_json=json_report)
        print("[SUCCESS] Lakehouse maintenance completed.")
    finally:
        if own_spark:
            spark.stop()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Iceberg Lakehouse Maintenance, Versioning & Metadata Observability")
    parser.add_argument("--retain", type=int, default=5, help="Số lượng snapshot gần nhất giữ lại")
    parser.add_argument("--older-than-hours", type=int, default=24, help="Ngưỡng giờ an toàn khi xóa snapshot/orphan files")
    parser.add_argument("--tag", type=str, default=None, help="Tạo Iceberg Tag mốc chuẩn (vd: cic2017_v1_baseline)")
    parser.add_argument("--inspect", action="store_true", help="Chỉ kiểm tra và báo cáo trạng thái metadata, không chạy compaction/xóa")
    parser.add_argument("--json-report", type=str, default=None, help="Đường dẫn xuất báo cáo metadata dạng JSON")
    args = parser.parse_args()

    run_maintenance(
        retain_snapshots=args.retain,
        older_than_hours=args.older_than_hours,
        tag_name=args.tag,
        inspect_only=args.inspect,
        json_report=args.json_report,
    )
import argparse
from datetime import datetime, timedelta, timezone
from pathlib import Path
from configs.zeek_schemas import BRONZE_DIR
from src.utils.spark_session import get_spark_session
from src.utils.bronze_governance import BronzeGovernanceManager

PROJECT_ROOT = Path(__file__).resolve().parents[2]
MANAGED_NAMESPACES = ["bronze", "silver", "gold"]


def create_baseline_tag(spark, tag_name: str, catalog: str = "iceberg") -> None:
    """Gắn nhãn phiên bản cố định (Iceberg Tag) lên toàn bộ bảng Silver & Gold."""
    safe_tag = tag_name.replace("'", "''")
    for ns in ["silver", "gold"]:
        tables = [row.tableName for row in spark.sql(f"SHOW TABLES IN {catalog}.{ns}").collect()]
        for tbl in tables:
            full_tbl = f"{catalog}.{ns}.{tbl}"
            spark.sql(f"ALTER TABLE {full_tbl} CREATE OR REPLACE TAG `{safe_tag}`")
            print(f"  [Version Tag] Tagged {full_tbl} -> '{tag_name}'")


def run_maintenance(retain_snapshots: int = 3, older_than_hours: int = 24, tag_name: str = None):
    spark = get_spark_session("NIDS_Lakehouse_Maintenance")
    spark.sparkContext.setLogLevel("WARN")
    cutoff_ts = (datetime.now(timezone.utc) - timedelta(hours=older_than_hours)).strftime("%Y-%m-%d %H:%M:%S")

    try:
        if tag_name:
            print(f"[Versioning] Creating baseline tag '{tag_name}'...")
            create_baseline_tag(spark, tag_name)

        for ns in MANAGED_NAMESPACES:
            tables = [row.tableName for row in spark.sql(f"SHOW TABLES IN iceberg.{ns}").collect()]
            for tbl in tables:
                full_tbl = f"iceberg.{ns}.{tbl}"
                print(f"[Maintenance] Optimizing {full_tbl}...")
                spark.sql(f"CALL iceberg.system.rewrite_data_files(table => '{full_tbl}')")
                spark.sql(f"CALL iceberg.system.rewrite_manifests('{full_tbl}')")
                spark.sql(
                    f"CALL iceberg.system.expire_snapshots("
                    f"table => '{full_tbl}', older_than => TIMESTAMP '{cutoff_ts}', retain_last => {retain_snapshots})"
                )
                spark.sql(f"CALL iceberg.system.remove_orphan_files(table => '{full_tbl}')")

        bronze_gov = BronzeGovernanceManager(spark=spark, project_root=PROJECT_ROOT)
        bronze_gov.enforce_local_retention(BRONZE_DIR, enable_local=True)
        print("[SUCCESS] Lakehouse maintenance completed.")
    finally:
        spark.stop()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Iceberg Lakehouse Maintenance & Versioning")
    parser.add_argument("--retain", type=int, default=3, help="Số lượng snapshot gần nhất giữ lại")
    parser.add_argument("--tag", type=str, default=None, help="Tạo Iceberg Tag mốc chuẩn (vd: cic2017_v1_baseline)")
    args = parser.parse_args()
    run_maintenance(retain_snapshots=args.retain, tag_name=args.tag)
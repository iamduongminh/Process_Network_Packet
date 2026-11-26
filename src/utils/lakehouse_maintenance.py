from datetime import datetime, timedelta, timezone
from src.utils.spark_session import get_spark_session

TABLES_TO_MAINTAIN = [
    "silver.unified_flows",
    "gold.flow_features",
    "gold.window_metrics",
    "gold.fact_inbound",
    "gold.fact_outbound",
    "gold.fact_internal",
]


def run_maintenance(retain_snapshots: int = 2):
    spark = get_spark_session("Iceberg_Lakehouse_Maintenance")
    spark.sparkContext.setLogLevel("WARN")

    # Thời điểm cắt (xóa các snapshot cũ hơn 1 giờ trước)
    cutoff_ts = (datetime.now(timezone.utc) - timedelta(hours=1)).strftime("%Y-%m-%d %H:%M:%S")

    for table in TABLES_TO_MAINTAIN:
        full_name = f"iceberg.{table}"
        if not spark.catalog.tableExists(full_name):
            continue

        print(f"--- Optimizing & Cleaning: {full_name} ---")

        # 1. Gom các file Parquet nhỏ thành file lớn chuẩn 128MB (tăng tốc đọc Trino)
        spark.sql(f"CALL iceberg.system.rewrite_data_files(table => '{table}')").show()

        # 2. Gom các file manifest (.avro) nhỏ để rút ngắn thời gian lập kế hoạch truy vấn
        spark.sql(f"CALL iceberg.system.rewrite_manifests('{table}')").show()

        # 3. Hết hạn các snapshot cũ (chỉ giữ lại các bản mới nhất)
        spark.sql(f"""
            CALL iceberg.system.expire_snapshots(
                table => '{table}',
                older_than => TIMESTAMP '{cutoff_ts}',
                retain_last => {retain_snapshots}
            )
        """).show()

        # 4. Xóa vật lý các file Parquet/Avro mồ côi trên MinIO để giải phóng ổ đĩa
        spark.sql(f"CALL iceberg.system.remove_orphan_files(table => '{table}')").show()

    spark.stop()
    print("[SUCCESS] Lakehouse maintenance completed.")


if __name__ == "__main__":
    run_maintenance()
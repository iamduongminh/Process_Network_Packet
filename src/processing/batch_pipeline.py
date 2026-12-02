import os
import argparse
from pathlib import Path
from pyspark.sql import functions as F

from configs.zeek_schemas import (
    ZEEK_FILTER_PATH, BRONZE_DIR, SILVER_DIR,
    GOLD_FEATURE_STORE_DIR, GOLD_DATA_MODEL_DIR, get_zeek_schemas
)
from src.utils.spark_session import get_spark_session
from src.utils.storage_manager import MedallionStorageManager
from src.ingestion.zeek.pcap_extractor import extract_pcap_to_bronze
from src.processing.transformations import cleaning, enrichment, windowing, modeling
from src.utils.bronze_governance import BronzeGovernanceManager, compute_sha256

PROJECT_ROOT = Path(__file__).resolve().parents[2]


def read_bronze_log(spark, log_path: str, schema):
    if os.path.exists(log_path) and os.path.getsize(log_path) > 0:
        df = spark.read.schema(schema).json(log_path)
    else:
        df = spark.createDataFrame([], schema)
    return df.withColumn("event_time", F.to_timestamp(F.col("ts")))


def main():
    parser = argparse.ArgumentParser(description="NIDS Medallion Batch Pipeline")
    parser.add_argument("--pcap", type=str, required=True, help="Path to input .pcap file")
    parser.add_argument("--mode", type=str, choices=["append", "overwrite"], default="append", help="Iceberg write mode")
    parser.add_argument("--format", type=str, choices=["csv", "parquet"], default=None, help="Override local format")
    parser.add_argument(
        "--force",
        action="store_true",
        help="Bỏ qua kiểm tra trùng lặp SHA-256 và nạp lại file PCAP theo cơ chế Append-Only",
    )
    parser.add_argument("--no-local", action="store_true", help="Tắt lưu trữ dữ liệu ra ổ đĩa local")
    parser.add_argument("--no-lakehouse", action="store_true", help="Tắt đẩy dữ liệu lên Iceberg/MinIO")
    args = parser.parse_args()

    if not os.path.exists(args.pcap):
        raise FileNotFoundError(f"Input PCAP file not found: {args.pcap}")

    pcap_stem = os.path.splitext(os.path.basename(args.pcap))[0]
    bronze_path = os.path.join(BRONZE_DIR, pcap_stem)

    # 1. KHỞI TẠO SPARK & STORAGE / GOVERNANCE MANAGER
    spark = get_spark_session(f"NIDS_Batch_{pcap_stem}")
    spark.sparkContext.setLogLevel("WARN")

    try:
        storage = MedallionStorageManager(
            spark=spark,
            pcap_stem=pcap_stem,
            enable_local=False if args.no_local else None,
            enable_lakehouse=False if args.no_lakehouse else None,
            local_format=args.format,
            lakehouse_mode=args.mode,
        )

        bronze_gov = None
        pcap_sha256 = compute_sha256(args.pcap)

        # 2. CHỐNG NẠP TRÙNG DỮ LIỆU (Kiểm tra trước khi chạy Zeek để tiết kiệm CPU)
        if storage.enable_lakehouse:
            bronze_gov = BronzeGovernanceManager(spark=spark, project_root=PROJECT_ROOT)
            if not args.force and args.mode == "append":
                dup = bronze_gov.check_duplicate(pcap_sha256)
                if dup:
                    print(
                        f"[SKIP DUPLICATE] File '{os.path.basename(args.pcap)}' (SHA256: {pcap_sha256[:12]}...) "
                        f"already ingested at {dup['ingested_at']} (Batch: {dup['batch_id']} -> {dup['bronze_s3_uri']}). "
                        f"Use --force to re-ingest."
                    )
                    return

        # 3. TẦNG BRONZE: Chạy Zeek bóc tách PCAP ra thư mục Hot (Local)
        extract_pcap_to_bronze(args.pcap, bronze_path, ZEEK_FILTER_PATH)

        # Kiểm tra chất lượng, nén Gzip mức nhẹ, đẩy Append-Only lên MinIO & ghi Lineage
        if storage.enable_lakehouse and bronze_gov is not None:
            bronze_gov.archive_to_minio_append_only(
                local_bronze_dir=bronze_path,
                pcap_path=args.pcap,
                pcap_stem=pcap_stem,
                zeek_filter_path=ZEEK_FILTER_PATH,
                pcap_sha256=pcap_sha256,
            )

        # 4. TẦNG SILVER: Đọc trực tiếp 8 log từ Local Hot, làm sạch & hợp nhất
        schemas = get_zeek_schemas()
        print("[Silver] Merging 8 Zeek log streams...")
        logs = {
            name: read_bronze_log(spark, os.path.join(bronze_path, f"{name}.log"), schema)
            for name, schema in schemas.items()
        }
        logs["conn"] = cleaning.run(logs["conn"])
        df_silver = (
            enrichment.run(logs)
            .withColumn("capture_source", F.lit(pcap_stem))
            .cache()
        )
        storage.save_silver(df_silver, SILVER_DIR)

        # 5. TẦNG GOLD - NHÁNH 1: FEATURE STORE
        print("[Gold - Feature Store] Generating behavioral and time-window features...")
        ml_drop_cols = ["event_time", "uid", "orig_h", "resp_h", "proto", "service", "conn_state", "capture_source"]
        df_ml_flows = df_silver.drop(*[c for c in ml_drop_cols if c in df_silver.columns])
        df_ml_windows = windowing.run(df_silver).withColumn("capture_source", F.lit(pcap_stem))
        storage.save_gold_feature_store(df_ml_flows, df_ml_windows, GOLD_FEATURE_STORE_DIR)

        # 6. TẦNG GOLD - NHÁNH 2: DATA MODEL (Star Schema)
        print("[Gold - Data Model] Building Dimension and Fact tables...")
        dims = modeling.build_dimensions(df_silver)
        facts = {
            name: df_fact.withColumn("capture_source", F.lit(pcap_stem))
            for name, df_fact in modeling.build_facts_by_direction(df_silver).items()
        }
        storage.save_gold_data_model(dims, facts, GOLD_DATA_MODEL_DIR)

        print(f"[SUCCESS] Completed processing {pcap_stem}: {df_silver.count()} flows.")
        df_silver.unpersist()

        # 7. ÁP DỤNG CHÍNH SÁCH LƯU LOCAL HOT 7 NGÀY GẦN NHẤT
        if bronze_gov is not None:
            bronze_gov.enforce_local_retention(BRONZE_DIR, enable_local=storage.enable_local)

    finally:
        spark.stop()


if __name__ == "__main__":
    main()
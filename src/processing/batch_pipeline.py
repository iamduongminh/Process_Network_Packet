import os
import time
import uuid
import argparse
from pathlib import Path
from pyspark.sql import functions as F

from configs.pipeline_config import (
    ZEEK_FILTER_PATH,
    BRONZE_DIR,
    SILVER_DIR,
    GOLD_FEATURE_STORE_DIR,
    GOLD_DATA_MODEL_DIR,
    get_zeek_schemas,
)
from src.utils.spark_session import get_spark_session
from src.utils.storage_manager import MedallionStorageManager
from src.utils.lakehouse_maintenance import inspect_lakehouse_metadata, run_maintenance
from src.ingestion.zeek.pcap_extractor import extract_pcap_to_bronze
from src.processing.transformations import cleaning, enrichment, feature_engineering, modeling
from src.utils.bronze_governance import (
    BronzeGovernanceManager,
    compute_sha256,
    validate_pcap_file,
    get_pipeline_version,
)

PROJECT_ROOT = Path(__file__).resolve().parents[2]


def read_bronze_log(spark, log_path: str, schema):
    if os.path.exists(log_path) and os.path.getsize(log_path) > 0:
        df = spark.read.schema(schema).json(log_path)
    else:
        df = spark.createDataFrame([], schema)
    return df.withColumn("event_time", F.to_timestamp(F.col("ts")))


def main():
    start_time = time.time()
    parser = argparse.ArgumentParser(description="NIDS PCAP-Only Medallion Batch Pipeline")
    parser.add_argument(
        "--pcap", "--input",
        dest="pcap_path",
        type=str,
        required=True,
        help="Path to input .pcap or .pcapng file (e.g., CIC-IDS-2017 capture)",
    )
    parser.add_argument("--mode", type=str, choices=["append", "overwrite"], default="append", help="Iceberg write mode")
    parser.add_argument("--format", type=str, choices=["csv", "parquet"], default=None, help="Override local format")
    parser.add_argument(
        "--force",
        action="store_true",
        help="Bỏ qua kiểm tra trùng lặp SHA-256 và nạp lại PCAP",
    )
    parser.add_argument(
        "--no-enterprise",
        action="store_true",
        help="Tắt 7 luồng giám sát Windows/AD (dùng cho PCAP máy cá nhân; mặc định bật đủ 16 luồng cho dataset)",
    )
    parser.add_argument("--no-local", action="store_true", help="Tắt lưu trữ dữ liệu ra ổ đĩa local")
    parser.add_argument("--no-lakehouse", action="store_true", help="Tắt đẩy dữ liệu lên Iceberg/MinIO")
    parser.add_argument("--inspect-metadata", action="store_true", help="In báo cáo Iceberg metadata sau khi nạp xong")
    parser.add_argument("--maintain", action="store_true", help="Chạy compaction & dọn snapshot cũ sau khi nạp xong")
    args = parser.parse_args()

    # 1. XÁC THỰC ĐỊNH DẠNG PCAP/PCAPNG
    _, schema_profile = validate_pcap_file(args.pcap_path)
    pcap_stem = os.path.splitext(os.path.basename(args.pcap_path))[0]
    bronze_path = os.path.join(BRONZE_DIR, pcap_stem)
    pipeline_version = get_pipeline_version(PROJECT_ROOT)
    batch_id = str(uuid.uuid4())
    enable_enterprise_logs = not args.no_enterprise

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
            force_reingest=args.force,
            batch_id=batch_id,
            pipeline_version=pipeline_version,
        )

        bronze_gov = None
        pcap_sha256 = compute_sha256(args.pcap_path)

        # 2. CHỐNG NẠP TRÙNG DỮ LIỆU
        if storage.enable_lakehouse:
            bronze_gov = BronzeGovernanceManager(spark=spark, project_root=PROJECT_ROOT)
            if not args.force and args.mode == "append":
                dup = bronze_gov.check_duplicate(pcap_sha256)
                if dup:
                    print(
                        f"[SKIP DUPLICATE] PCAP '{os.path.basename(args.pcap_path)}' (SHA256: {pcap_sha256[:12]}...) "
                        f"already ingested at {dup['ingested_at']} (Batch: {dup['batch_id']} -> {dup['bronze_s3_uri']}). "
                        f"Use --force to re-ingest."
                    )
                    return

        # 3. TẦNG BRONZE: Bóc tách Zeek & lưu trữ Append-Only lên MinIO
        print(
            f"[Bronze - Zeek] Extracting packets from {os.path.basename(args.pcap_path)} "
            f"({schema_profile}, enterprise_logs={enable_enterprise_logs})..."
        )
        extract_pcap_to_bronze(
            args.pcap_path,
            bronze_path,
            ZEEK_FILTER_PATH,
            enable_enterprise_logs=enable_enterprise_logs,
        )

        if storage.enable_lakehouse and bronze_gov is not None:
            _, batch_id = bronze_gov.archive_to_minio_append_only(
                local_bronze_dir=bronze_path,
                pcap_path=args.pcap_path,
                pcap_stem=pcap_stem,
                zeek_filter_path=ZEEK_FILTER_PATH,
                pcap_sha256=pcap_sha256,
                schema_profile=schema_profile,
                batch_id=batch_id,
            )
            storage.batch_id = batch_id

        # 4. TẦNG SILVER: Hợp nhất 16 luồng log Zeek + gắn metadata truy vết
        schemas = get_zeek_schemas()
        print(f"[Silver - Zeek] Merging {len(schemas)} Zeek log streams...")
        logs = {
            name: read_bronze_log(spark, os.path.join(bronze_path, f"{name}.log"), schema)
            for name, schema in schemas.items()
        }
        logs["conn"] = cleaning.run(logs["conn"])
        df_silver = (
            enrichment.run(logs)
            .withColumn("source_tool", F.lit("zeek"))
            .withColumn("schema_profile", F.lit(schema_profile))
            .withColumn("capture_source", F.lit(pcap_stem))
            .withColumn("batch_id", F.lit(batch_id))
            .withColumn("pipeline_version", F.lit(pipeline_version))
            .cache()
        )

        silver_count = df_silver.count()
        storage.save_silver(df_silver, SILVER_DIR)

        # 5. TẦNG GOLD - NHÁNH 1: FEATURE STORE (Flow-level + Window-level)
        print("[Gold - Feature Store] Engineering behavioral flow and time-window features...")
        df_ml_flows = feature_engineering.build_flow_features(df_silver).cache()
        df_ml_windows = (
            feature_engineering.build_window_features(df_silver, window_duration="1 minute")
            .withColumn("capture_source", F.lit(pcap_stem))
            .withColumn("batch_id", F.lit(batch_id))
            .withColumn("pipeline_version", F.lit(pipeline_version))
            .cache()
        )
        flow_feat_count = df_ml_flows.count()
        window_count = df_ml_windows.count()
        storage.save_gold_feature_store(df_ml_flows, df_ml_windows, GOLD_FEATURE_STORE_DIR)
        df_ml_flows.unpersist()
        df_ml_windows.unpersist()

        # 6. TẦNG GOLD - NHÁNH 2: DATA MODEL (Star Schema: 4 Dim + 1 Fact trung tâm)
        print("[Gold - Data Model] Building Dimension and unified Fact tables...")
        dims = modeling.build_dimensions(df_silver)
        facts = {
            "fact_flows": modeling.build_fact_flows(df_silver).withColumn("capture_source", F.lit(pcap_stem))
        }
        storage.save_gold_data_model(dims, facts, GOLD_DATA_MODEL_DIR)

        # 7. GHI NHẬN SỔ CÁI LINEAGE LIÊN TẦNG & DỌN DẸP LOCAL
        if storage.enable_lakehouse and bronze_gov is not None:
            fact_counts = {name: df_f.count() for name, df_f in facts.items()}
            dim_counts = {name: df_d.count() for name, df_d in dims.items()}
            bronze_gov.record_pipeline_lineage(
                batch_id=batch_id,
                capture_source=pcap_stem,
                schema_profile=schema_profile,
                silver_records=silver_count,
                gold_flow_features_records=flow_feat_count,
                gold_window_metrics_records=window_count,
                gold_fact_counts=fact_counts,
                gold_dim_counts=dim_counts,
                duration_seconds=time.time() - start_time,
            )

        print(f"[SUCCESS] Completed PCAP pipeline for {pcap_stem}: {silver_count} flows.")
        df_silver.unpersist()

        if bronze_gov is not None:
            bronze_gov.enforce_local_retention(BRONZE_DIR, enable_local=storage.enable_local)

        if storage.enable_lakehouse:
            if args.maintain:
                run_maintenance(spark_session=spark)
            elif args.inspect_metadata:
                inspect_lakehouse_metadata(spark)

    finally:
        spark.stop()


if __name__ == "__main__":
    main()
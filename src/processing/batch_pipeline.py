import os
import time
import uuid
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
from src.processing.transformations import cleaning, enrichment, windowing, modeling, cicflowmeter_adapter
from src.utils.bronze_governance import (
    BronzeGovernanceManager,
    compute_sha256,
    detect_input_source,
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
    parser = argparse.ArgumentParser(description="NIDS Medallion Batch Pipeline")
    parser.add_argument(
        "--input", "--pcap",
        dest="input_path",
        type=str,
        required=True,
        help="Path to input .pcap/.pcapng or CICFlowMeter .csv file",
    )
    parser.add_argument("--mode", type=str, choices=["append", "overwrite"], default="append", help="Iceberg write mode")
    parser.add_argument("--format", type=str, choices=["csv", "parquet"], default=None, help="Override local format")
    parser.add_argument(
        "--force",
        action="store_true",
        help="Bỏ qua kiểm tra trùng lặp SHA-256 và nạp lại file theo cơ chế Append-Only",
    )
    parser.add_argument("--no-local", action="store_true", help="Tắt lưu trữ dữ liệu ra ổ đĩa local")
    parser.add_argument("--no-lakehouse", action="store_true", help="Tắt đẩy dữ liệu lên Iceberg/MinIO")
    args = parser.parse_args()

    if not os.path.exists(args.input_path):
        raise FileNotFoundError(f"Input file not found: {args.input_path}")

    source_tool, schema_profile = detect_input_source(args.input_path)
    input_stem = os.path.splitext(os.path.basename(args.input_path))[0]
    bronze_path = os.path.join(BRONZE_DIR, input_stem)
    pipeline_version = get_pipeline_version(PROJECT_ROOT)
    batch_id = str(uuid.uuid4())

    spark = get_spark_session(f"NIDS_Batch_{input_stem}")
    spark.sparkContext.setLogLevel("WARN")

    try:
        storage = MedallionStorageManager(
            spark=spark,
            pcap_stem=input_stem,
            enable_local=False if args.no_local else None,
            enable_lakehouse=False if args.no_lakehouse else None,
            local_format=args.format,
            lakehouse_mode=args.mode,
            force_reingest=args.force,
        )

        bronze_gov = None
        file_sha256 = compute_sha256(args.input_path)

        # 2. CHỐNG NẠP TRÙNG DỮ LIỆU
        if storage.enable_lakehouse:
            bronze_gov = BronzeGovernanceManager(spark=spark, project_root=PROJECT_ROOT)
            if not args.force and args.mode == "append":
                dup = bronze_gov.check_duplicate(file_sha256)
                if dup:
                    print(
                        f"[SKIP DUPLICATE] File '{os.path.basename(args.input_path)}' (SHA256: {file_sha256[:12]}...) "
                        f"already ingested at {dup['ingested_at']} (Batch: {dup['batch_id']} -> {dup['bronze_s3_uri']}). "
                        f"Use --force to re-ingest."
                    )
                    return

        # 3. TẦNG BRONZE
        if source_tool == "zeek":
            print(f"[Bronze - Zeek] Extracting packets from {os.path.basename(args.input_path)}...")
            extract_pcap_to_bronze(args.input_path, bronze_path, ZEEK_FILTER_PATH)
        else:
            print(f"[Bronze - CICFlowMeter] Detected profile '{schema_profile}', skipping Zeek extraction...")

        if storage.enable_lakehouse and bronze_gov is not None:
            _, batch_id = bronze_gov.archive_to_minio_append_only(
                local_bronze_dir=bronze_path,
                pcap_path=args.input_path,
                pcap_stem=input_stem,
                zeek_filter_path=ZEEK_FILTER_PATH,
                pcap_sha256=file_sha256,
                source_tool=source_tool,
                schema_profile=schema_profile,
                batch_id=batch_id,
            )

        # 4. TẦNG SILVER: Gắn kèm batch_id & pipeline_version để truy vết xuyên tầng
        if source_tool == "zeek":
            schemas = get_zeek_schemas()
            print("[Silver - Zeek] Merging 8 Zeek log streams...")
            logs = {
                name: read_bronze_log(spark, os.path.join(bronze_path, f"{name}.log"), schema)
                for name, schema in schemas.items()
            }
            logs["conn"] = cleaning.run(logs["conn"])
            df_silver = (
                enrichment.run(logs)
                .withColumn("source_tool", F.lit("zeek"))
                .withColumn("schema_profile", F.lit(schema_profile))
                .withColumn("raw_label", F.lit("UNLABELED"))
                .withColumn("attack_category", F.lit("UNLABELED"))
                .withColumn("capture_source", F.lit(input_stem))
                .withColumn("batch_id", F.lit(batch_id))
                .withColumn("pipeline_version", F.lit(pipeline_version))
                .cache()
            )
        else:
            print(f"[Silver - CICFlowMeter] Aligning CSV flows ({schema_profile}) to canonical Silver schema...")
            df_silver = (
                cicflowmeter_adapter.run(
                    spark=spark,
                    csv_path=args.input_path,
                    schema_profile=schema_profile,
                    capture_source=input_stem,
                )
                .withColumn("batch_id", F.lit(batch_id))
                .withColumn("pipeline_version", F.lit(pipeline_version))
                .cache()
            )

        silver_count = df_silver.count()
        storage.save_silver(df_silver, SILVER_DIR)

        # 5. TẦNG GOLD - NHÁNH 1: FEATURE STORE
        print("[Gold - Feature Store] Generating behavioral and time-window features...")
        ml_drop_cols = [
            "event_time", "uid", "orig_h", "resp_h", "proto", "service",
            "conn_state", "source_tool", "schema_profile", "raw_label",
            "attack_category", "capture_source", "batch_id", "pipeline_version",
        ]
        df_ml_flows = df_silver.drop(*[c for c in ml_drop_cols if c in df_silver.columns])
        df_ml_windows = (
            windowing.run(df_silver)
            .withColumn("capture_source", F.lit(input_stem))
            .withColumn("batch_id", F.lit(batch_id))
            .withColumn("pipeline_version", F.lit(pipeline_version))
            .cache()
        )
        window_count = df_ml_windows.count()
        storage.save_gold_feature_store(df_ml_flows, df_ml_windows, GOLD_FEATURE_STORE_DIR)
        df_ml_windows.unpersist()

        # 6. TẦNG GOLD - NHÁNH 2: DATA MODEL (Star Schema)
        # Lưu ý: Các bảng fact_* tự động kế thừa cột batch_id và pipeline_version từ df_silver
        print("[Gold - Data Model] Building Dimension and Fact tables...")
        dims = modeling.build_dimensions(df_silver)
        facts = {
            name: df_fact.withColumn("capture_source", F.lit(input_stem))
            for name, df_fact in modeling.build_facts_by_direction(df_silver).items()
        }
        storage.save_gold_data_model(dims, facts, GOLD_DATA_MODEL_DIR)

        # 7. GHI NHẬN SỔ CÁI LINEAGE LIÊN TẦNG & DỌN DẸP LOCAL HOT
        if storage.enable_lakehouse and bronze_gov is not None:
            fact_counts = {name: df_f.count() for name, df_f in facts.items()}
            dim_counts = {name: df_d.count() for name, df_d in dims.items()}
            bronze_gov.record_pipeline_lineage(
                batch_id=batch_id,
                capture_source=input_stem,
                source_tool=source_tool,
                schema_profile=schema_profile,
                silver_records=silver_count,
                gold_flow_features_records=silver_count,
                gold_window_metrics_records=window_count,
                gold_fact_counts=fact_counts,
                gold_dim_counts=dim_counts,
                duration_seconds=time.time() - start_time,
            )

        print(f"[SUCCESS] Completed processing {input_stem} ({source_tool}): {silver_count} flows.")
        df_silver.unpersist()

        if bronze_gov is not None:
            bronze_gov.enforce_local_retention(BRONZE_DIR, enable_local=storage.enable_local)

    finally:
        spark.stop()


if __name__ == "__main__":
    main()
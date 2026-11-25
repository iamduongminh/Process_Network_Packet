import os
import argparse
import glob
import shutil
from pyspark.sql import functions as F

from configs.zeek_schemas import (
    ZEEK_FILTER_PATH, BRONZE_DIR, SILVER_DIR,
    GOLD_FEATURE_STORE_DIR, GOLD_DATA_MODEL_DIR, get_zeek_schemas
)
from src.utils.spark_session import get_spark_session
from src.ingestion.zeek.pcap_extractor import extract_pcap_to_bronze
from src.processing.transformations import cleaning, enrichment, windowing, modeling


def read_bronze_log(spark, log_path: str, schema):
    if os.path.exists(log_path) and os.path.getsize(log_path) > 0:
        df = spark.read.schema(schema).json(log_path)
    else:
        df = spark.createDataFrame([], schema)
    return df.withColumn("event_time", F.to_timestamp(F.col("ts")))


def save_local_table(df, output_path: str, fmt: str):
    """Giữ lại chế độ xuất file cục bộ khi cần kiểm thử nhanh"""
    tmp_dir = output_path + "_tmp"
    if os.path.exists(tmp_dir):
        shutil.rmtree(tmp_dir)

    if fmt == "csv":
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
    shutil.rmtree(tmp_dir, ignore_errors=True)


def write_iceberg_table(spark, df, table_name: str, mode: str = "append"):
    """Ghi DataFrame vào bảng Apache Iceberg trên MinIO qua REST Catalog"""
    writer = df.writeTo(table_name)
    if not spark.catalog.tableExists(table_name):
        writer.create()
    elif mode == "overwrite":
        writer.createOrReplace()
    else:
        writer.append()


def main():
    parser = argparse.ArgumentParser(description="NIDS Medallion Batch Pipeline")
    parser.add_argument("--pcap", type=str, required=True, help="Path to input .pcap file")
    parser.add_argument("--target", type=str, choices=["lakehouse", "local"], default="lakehouse", help="Storage destination")
    parser.add_argument("--mode", type=str, choices=["append", "overwrite"], default="append", help="Iceberg write mode")
    parser.add_argument("--format", type=str, choices=["csv", "parquet"], default="parquet", help="Local output format")
    args = parser.parse_args()

    pcap_stem = os.path.splitext(os.path.basename(args.pcap))[0]

    # 1. TẦNG BRONZE: Chạy Zeek bóc tách PCAP
    bronze_path = os.path.join(BRONZE_DIR, pcap_stem)
    extract_pcap_to_bronze(args.pcap, bronze_path, ZEEK_FILTER_PATH)

    # 2. TẦNG SILVER: Đọc 8 log, làm sạch & hợp nhất
    spark = get_spark_session(f"NIDS_Batch_{pcap_stem}")
    spark.sparkContext.setLogLevel("WARN")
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

    if args.target == "lakehouse":
        spark.sql("CREATE NAMESPACE IF NOT EXISTS iceberg.silver")
        spark.sql("CREATE NAMESPACE IF NOT EXISTS iceberg.gold")
        write_iceberg_table(spark, df_silver, "iceberg.silver.unified_flows", args.mode)
    else:
        silver_out = os.path.join(SILVER_DIR, pcap_stem, "unified_flows")
        save_local_table(df_silver, silver_out, args.format)

    # 3. TẦNG GOLD - NHÁNH 1: FEATURE STORE (Phục vụ AI/ML)
    print("[Gold - Feature Store] Generating behavioral and time-window features...")
    ml_drop_cols = ["event_time", "uid", "orig_h", "resp_h", "proto", "service", "conn_state", "capture_source"]
    df_ml_flows = df_silver.drop(*[c for c in ml_drop_cols if c in df_silver.columns])
    df_ml_windows = windowing.run(df_silver).withColumn("capture_source", F.lit(pcap_stem))

    if args.target == "lakehouse":
        write_iceberg_table(spark, df_ml_flows, "iceberg.gold.flow_features", args.mode)
        write_iceberg_table(spark, df_ml_windows, "iceberg.gold.window_metrics", args.mode)
    else:
        fs_base = os.path.join(GOLD_FEATURE_STORE_DIR, pcap_stem)
        save_local_table(df_ml_flows, os.path.join(fs_base, "flow_features"), args.format)
        save_local_table(df_ml_windows, os.path.join(fs_base, "window_metrics"), args.format)

    # 4. TẦNG GOLD - NHÁNH 2: DATA MODEL (Star Schema phục vụ BI)
    print("[Gold - Data Model] Building Dimension and Fact tables...")
    dims = modeling.build_dimensions(df_silver)
    facts = modeling.build_facts_by_direction(df_silver)

    if args.target == "lakehouse":
        # Bảng Dimension nên overwrite (hoặc merge) để tránh trùng khóa chính khi nạp nhiều file
        for name, df_dim in dims.items():
            write_iceberg_table(spark, df_dim, f"iceberg.gold.{name}", mode="overwrite")
        for name, df_fact in facts.items():
            df_fact_tagged = df_fact.withColumn("capture_source", F.lit(pcap_stem))
            write_iceberg_table(spark, df_fact_tagged, f"iceberg.gold.{name}", mode=args.mode)
    else:
        dw_base = os.path.join(GOLD_DATA_MODEL_DIR, pcap_stem)
        for name, df_dim in dims.items():
            save_local_table(df_dim, os.path.join(dw_base, name), args.format)
        for name, df_fact in facts.items():
            save_local_table(df_fact, os.path.join(dw_base, name), args.format)

    print(f"[SUCCESS] Completed processing {pcap_stem} -> {args.target}: {df_silver.count()} flows.")
    df_silver.unpersist()
    spark.stop()


if __name__ == "__main__":
    main()
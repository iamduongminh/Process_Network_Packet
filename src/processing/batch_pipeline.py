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
    DATA_MODEL_VERSION_DEFAULT,
    DEFAULT_DEDUP_WINDOW_US,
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


def _str_to_bool(val: str | None, default: bool = False) -> bool:
    if val is None:
        return default
    return val.strip().lower() in ("1", "true", "yes", "on")


def read_bronze_log(spark, log_path: str, schema):
    if os.path.exists(log_path) and os.path.getsize(log_path) > 0:
        df = spark.read.schema(schema).json(log_path)
    else:
        df = spark.createDataFrame([], schema)
    return df.withColumn("event_time", F.to_timestamp(F.col("ts")))


def compute_dq_anomaly_summary(df_silver) -> dict:
    """Tổng hợp số lượng luồng và dấu hiệu bất thường trong đúng 1 lần quét cache Silver."""
    row = df_silver.agg(
        F.count("*").alias("total_flows"),
        F.coalesce(F.sum("total_ip_bytes"), F.lit(0)).alias("total_ip_bytes"),
        F.coalesce(F.sum("zeek_total_bytes"), F.lit(0)).alias("zeek_total_bytes"),
        F.coalesce(F.sum("total_payload_bytes"), F.lit(0)).alias("total_payload_bytes"),
        F.coalesce(F.sum("is_conn_failed"), F.lit(0)).alias("conn_failed_flows"),
        F.coalesce(F.sum("is_seq_inflated"), F.lit(0)).alias("seq_inflated_flows"),
        F.coalesce(F.sum("is_isn_reset_anomaly"), F.lit(0)).alias("isn_reset_flows"),
        F.coalesce(F.sum("is_synack_reorder_anomaly"), F.lit(0)).alias("synack_reorder_flows"),
        F.coalesce(F.sum("is_neg_iat_anomaly"), F.lit(0)).alias("neg_iat_flows"),
        F.coalesce(F.sum("is_dup_pkt_anomaly"), F.lit(0)).alias("dup_pkt_flows"),
        F.coalesce(F.sum("dup_pkt_count"), F.lit(0)).alias("dup_pkt_total"),
        F.coalesce(F.sum("dup_data_pkt_count"), F.lit(0)).alias("dup_data_pkt_total"),
        F.coalesce(F.sum("is_mtu_exceeded"), F.lit(0)).alias("mtu_exceeded_flows"),
        F.coalesce(F.sum("gt_1500_pkt_count"), F.lit(0)).alias("gt_1500_pkt_total"),
        F.coalesce(F.sum("is_duration_truncated"), F.lit(0)).alias("duration_truncated_flows"),
        F.coalesce(F.sum("is_start_time_shifted"), F.lit(0)).alias("start_time_shifted_flows"),
        F.coalesce(F.sum("is_null_or_xmas_scan"), F.lit(0)).alias("null_or_xmas_scan_flows"),
        F.coalesce(F.sum("is_dq_anomaly"), F.lit(0)).alias("dq_anomaly_flows"),
    ).collect()[0]
    return {k: int(row[k]) for k in row.asDict().keys()}


def main():
    start_time = time.time()
    # Đảm bảo đồng bộ dm_v2.0 giữa MedallionStorageManager và BronzeGovernanceManager
    os.environ.setdefault("DATA_MODEL_VERSION", DATA_MODEL_VERSION_DEFAULT)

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
    parser.add_argument(
        "--dedup-window-us",
        type=int,
        default=int(os.getenv("PCAP_DEDUP_WINDOW_US", str(DEFAULT_DEDUP_WINDOW_US))),
        help="Cửa sổ khử trùng khung tin PCAP theo micro-giây (0 = tắt; khuyến nghị 100 khi cần khử trùng)",
    )
    parser.add_argument(
        "--dedup-audit-only",
        action="store_true",
        default=_str_to_bool(os.getenv("PCAP_DEDUP_AUDIT_ONLY"), default=False),
        help="Chỉ đếm và ghi dedup_stats.json, không loại bỏ gói khỏi file đưa vào Zeek",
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
    zeek_filter_sha256 = compute_sha256(ZEEK_FILTER_PATH) if os.path.exists(ZEEK_FILTER_PATH) else "none"
    effective_dedup_window_us = 0 if args.dedup_audit_only else max(int(args.dedup_window_us), 0)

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

        # 2. CHỐNG NẠP TRÙNG DỮ LIỆU (kèm kiểm tra zeek_filter_sha256 và dedup_window_us)
        if storage.enable_lakehouse:
            bronze_gov = BronzeGovernanceManager(spark=spark, project_root=PROJECT_ROOT)
            if not args.force and args.mode == "append":
                dup = bronze_gov.check_duplicate(
                    pcap_sha256,
                    zeek_filter_sha256=zeek_filter_sha256,
                    dedup_window_us=effective_dedup_window_us,
                )
                if dup:
                    print(
                        f"[SKIP DUPLICATE] PCAP '{os.path.basename(args.pcap_path)}' (SHA256: {pcap_sha256[:12]}...) "
                        f"already ingested at {dup['ingested_at']} (Batch: {dup['batch_id']} -> {dup['bronze_s3_uri']}). "
                        f"Use --force to re-ingest."
                    )
                    return

        # 3. TẦNG BRONZE: Khử trùng tùy chọn, bóc tách Zeek & lưu trữ Append-Only lên MinIO
        print(
            f"[Bronze - Zeek] Extracting packets from {os.path.basename(args.pcap_path)} "
            f"({schema_profile}, enterprise_logs={enable_enterprise_logs}, "
            f"dedup_window_us={args.dedup_window_us}, audit_only={args.dedup_audit_only})..."
        )
        dedup_stats = extract_pcap_to_bronze(
            args.pcap_path,
            bronze_path,
            ZEEK_FILTER_PATH,
            enable_enterprise_logs=enable_enterprise_logs,
            dedup_window_us=args.dedup_window_us,
            dedup_audit_only=args.dedup_audit_only,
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
                dedup_window_us=effective_dedup_window_us,
                dedup_stats=dedup_stats,
            )
            storage.batch_id = batch_id

        # 4. TẦNG SILVER: Hợp nhất 16 luồng log Zeek + đối chiếu DQ + gắn metadata truy vết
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

        dq_summary = compute_dq_anomaly_summary(df_silver)
        silver_count = dq_summary["total_flows"]
        print(
            f"  [DQ Audit] flows={silver_count:,} | "
            f"total_ip_bytes={dq_summary['total_ip_bytes']:,} | "
            f"zeek_total_bytes={dq_summary['zeek_total_bytes']:,} | "
            f"total_payload_bytes={dq_summary['total_payload_bytes']:,}"
        )
        print(
            f"  [DQ Audit] dq_anomaly_flows={dq_summary['dq_anomaly_flows']:,} "
            f"(seq_inflated={dq_summary['seq_inflated_flows']:,}, "
            f"isn_reset={dq_summary['isn_reset_flows']:,}, "
            f"synack_reorder={dq_summary['synack_reorder_flows']:,}, "
            f"neg_iat={dq_summary['neg_iat_flows']:,}, "
            f"dup_flows={dq_summary['dup_pkt_flows']:,} [{dq_summary['dup_pkt_total']:,} pkts, "
            f"{dq_summary['dup_data_pkt_total']:,} data], "
            f"mtu_gt_1500={dq_summary['mtu_exceeded_flows']:,} [{dq_summary['gt_1500_pkt_total']:,} pkts], "
            f"dur_trunc={dq_summary['duration_truncated_flows']:,}, "
            f"ts_shift={dq_summary['start_time_shifted_flows']:,}) | "
            f"null_xmas_scan={dq_summary['null_or_xmas_scan_flows']:,} | "
            f"conn_failed={dq_summary['conn_failed_flows']:,}"
        )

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
                dq_anomaly_summary=dq_summary,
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
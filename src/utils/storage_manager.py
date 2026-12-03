import os
import glob
import shutil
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


def _str_to_bool(val: Optional[str], default: bool = True) -> bool:
    if val is None:
        return default
    return val.strip().lower() in ("1", "true", "yes", "on")


class MedallionStorageManager:
    """
    Quản lý lưu trữ Medallion (Local + Apache Iceberg) với:
    - Tự động tiến hóa Schema (ALTER TABLE ADD COLUMNS)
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
        self.data_model_version = os.getenv("DATA_MODEL_VERSION", "dm_v1.0")

        if self.enable_lakehouse:
            self.spark.sql(f"CREATE NAMESPACE IF NOT EXISTS {self.catalog}.silver")
            self.spark.sql(f"CREATE NAMESPACE IF NOT EXISTS {self.catalog}.gold")

    def _sync_iceberg_schema(self, full_table: str, df: DataFrame) -> None:
        """Tự động bổ sung cột mới vào bảng Iceberg hiện có nếu schema mở rộng."""
        existing_cols = {f.name for f in self.spark.table(full_table).schema.fields}
        missing_cols = [
            f"{field.name} {field.dataType.simpleString()}"
            for field in df.schema.fields
            if field.name not in existing_cols
        ]
        if missing_cols:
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

        df_to_write = df.coalesce(1)

        writer = (
            df_to_write.writeTo(full_table)
            .tableProperty("format-version", "2")
            .tableProperty("write.format.default", "parquet")
            .tableProperty("write.parquet.compression-codec", "zstd")
            .tableProperty("write.target-file-size-bytes", "134217728")
            .tableProperty("write.metadata.metrics.default", "truncate(16)")
            .tableProperty("write.metadata.delete-after-commit.enabled", "true")
            .tableProperty("write.metadata.previous-versions-max", "3")
            .tableProperty("data.model.version", self.data_model_version)
        )

        if partition_cols:
            valid_cols = [F.col(c) for c in partition_cols if c in df.columns]
            if valid_cols:
                writer = writer.partitionedBy(*valid_cols)

        if not self.spark.catalog.tableExists(full_table):
            writer.create()
        elif write_mode == "overwrite":
            writer.createOrReplace()
        else:
            self._sync_iceberg_schema(full_table, df_to_write)
            # Nếu chạy lại với --force, xóa dữ liệu cũ của riêng capture_source này trước khi append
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
                # Vật liệu hóa bảng hợp nhất trên RAM để tránh xung đột đọc-ghi đồng thời trên cùng 1 bảng Iceberg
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
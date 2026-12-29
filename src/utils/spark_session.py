import os
from pathlib import Path
from dotenv import load_dotenv

# Tìm đường dẫn tới deploy/.env tính từ thư mục gốc dự án
PROJECT_ROOT = Path(__file__).resolve().parents[2]
load_dotenv(PROJECT_ROOT / "deploy" / ".env", override=True)

# Cập nhật PATH theo JAVA_HOME vừa nạp từ deploy/.env
if os.getenv("JAVA_HOME"):
    os.environ["PATH"] = f"{os.environ['JAVA_HOME']}/bin:" + os.environ.get("PATH", "")

MINIO_ENDPOINT = os.getenv("MINIO_ENDPOINT", "http://localhost:9000")
MINIO_USER = os.getenv("MINIO_ROOT_USER", "admin")
MINIO_PASSWORD = os.getenv("MINIO_ROOT_PASSWORD", "password")
MINIO_REGION = os.getenv("MINIO_REGION", "us-east-1")
WAREHOUSE_BUCKET = os.getenv("WAREHOUSE_BUCKET", "warehouse")
CATALOG_URI = os.getenv("ICEBERG_REST_URI", "http://localhost:8181")

# Cấu hình kết nối PostgreSQL Catalog Backend (phục vụ Metadata Observability)
ICEBERG_PG_HOST = os.getenv("ICEBERG_PG_HOST", "localhost")
ICEBERG_PG_PORT = int(os.getenv("ICEBERG_PG_PORT", "5433"))
ICEBERG_PG_DB = os.getenv("ICEBERG_PG_DB", "iceberg_catalog")
ICEBERG_PG_USER = os.getenv("ICEBERG_PG_USER", "iceberg")
ICEBERG_PG_PASSWORD = os.getenv("ICEBERG_PG_PASSWORD", "iceberg_password")

# Ánh xạ thông tin MinIO sang biến chuẩn của AWS SDK v2 (S3FileIO)
os.environ.setdefault("AWS_ACCESS_KEY_ID", MINIO_USER)
os.environ.setdefault("AWS_SECRET_ACCESS_KEY", MINIO_PASSWORD)
os.environ.setdefault("AWS_REGION", MINIO_REGION)

from pyspark.sql import SparkSession


def get_spark_session(app_name: str = "NIDS_Batch_Pipeline") -> SparkSession:
    packages = [
        "org.apache.iceberg:iceberg-spark-runtime-3.5_2.12:1.6.1",
        "org.apache.iceberg:iceberg-aws-bundle:1.6.1",
        "org.apache.hadoop:hadoop-aws:3.3.4",
        "com.amazonaws:aws-java-sdk-bundle:1.12.262",
    ]

    driver_memory = os.getenv("SPARK_DRIVER_MEMORY", "4g")
    shuffle_partitions = os.getenv("SPARK_SHUFFLE_PARTITIONS", "8")
    spark_local_dir = os.getenv("SPARK_LOCAL_DIR", "/tmp/spark-temp")

    return (
        SparkSession.builder
        .appName(app_name)
        .master("local[2]")
        .config("spark.driver.memory", driver_memory)
        .config("spark.sql.shuffle.partitions", shuffle_partitions)
        .config("spark.sql.session.timeZone", "UTC")
        .config("spark.local.dir", spark_local_dir)
        .config("spark.memory.fraction", "0.6")
        .config("spark.memory.storageFraction", "0.25")
        .config("spark.sql.adaptive.enabled", "true")
        .config("spark.jars.packages", ",".join(packages))
        # Kích hoạt Iceberg SQL Extensions
        .config(
            "spark.sql.extensions",
            "org.apache.iceberg.spark.extensions.IcebergSparkSessionExtensions",
        )
        # Khai báo Iceberg REST Catalog & S3FileIO (AWS SDK v2)
        .config("spark.sql.catalog.iceberg", "org.apache.iceberg.spark.SparkCatalog")
        .config("spark.sql.catalog.iceberg.type", "rest")
        .config("spark.sql.catalog.iceberg.uri", CATALOG_URI)
        .config("spark.sql.catalog.iceberg.warehouse", f"s3://{WAREHOUSE_BUCKET}/")
        .config("spark.sql.catalog.iceberg.io-impl", "org.apache.iceberg.aws.s3.S3FileIO")
        .config("spark.sql.catalog.iceberg.s3.endpoint", MINIO_ENDPOINT)
        .config("spark.sql.catalog.iceberg.s3.path-style-access", "true")
        .config("spark.sql.catalog.iceberg.s3.access-key-id", MINIO_USER)
        .config("spark.sql.catalog.iceberg.s3.secret-access-key", MINIO_PASSWORD)
        .config("spark.sql.catalog.iceberg.client.region", MINIO_REGION)
        # Cấu hình Hadoop S3A (AWS SDK v1) & ánh xạ scheme s3:// cho thủ tục bảo trì Iceberg
        .config("spark.hadoop.fs.s3.impl", "org.apache.hadoop.fs.s3a.S3AFileSystem")
        .config("spark.hadoop.fs.s3a.endpoint", MINIO_ENDPOINT)
        .config("spark.hadoop.fs.s3a.access.key", MINIO_USER)
        .config("spark.hadoop.fs.s3a.secret.key", MINIO_PASSWORD)
        .config("spark.hadoop.fs.s3a.path.style.access", "true")
        .config("spark.hadoop.fs.s3a.impl", "org.apache.hadoop.fs.s3a.S3AFileSystem")
        .config("spark.hadoop.fs.s3a.connection.ssl.enabled", "false")
        .config("spark.hadoop.fs.s3a.fast.upload", "true")
        .config("spark.hadoop.fs.s3a.fast.upload.buffer", "bytebuffer")
        .config("spark.hadoop.fs.s3a.multipart.size", "67108864")
        .config("spark.hadoop.fs.s3a.connection.maximum", "64")
        .config("spark.hadoop.fs.s3a.threads.max", "16")
        .config("spark.hadoop.fs.s3a.change.detection.mode", "none")
        .config("spark.hadoop.fs.s3a.impl.disable.cache", "false")
        .getOrCreate()
    )
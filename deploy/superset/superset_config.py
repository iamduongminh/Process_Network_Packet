# Timeout cho các truy vấn Trino quét dữ liệu Iceberg trên MinIO (giây)
SQLLAB_TIMEOUT = 300
SUPERSET_WEBSERVER_TIMEOUT = 300

# Tắt chế độ bất đồng bộ do hạ tầng không dùng Celery Worker riêng cho Superset
FEATURE_FLAGS = {
    "GLOBAL_ASYNC_QUERIES": False,
}
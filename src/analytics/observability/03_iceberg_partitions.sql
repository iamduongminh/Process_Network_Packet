-- Thống kê phân bổ dữ liệu và dung lượng lưu trữ theo từng Partition
SELECT partition,
    record_count,
    file_count,
    ROUND(total_size / 1048576.0, 2) AS partition_size_mb
FROM iceberg.gold."fact_flows$partitions"
ORDER BY record_count DESC
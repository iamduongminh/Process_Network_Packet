-- Đánh giá mức độ phân mảnh file nhỏ (Small File Problem) và hiệu quả Compaction
-- content = 0: Data files | content = 1: Position delete files | content = 2: Equality delete files
SELECT content,
    COUNT(*) AS file_count,
    SUM(record_count) AS total_records,
    ROUND(SUM(file_size_in_bytes) / 1048576.0, 2) AS total_size_mb,
    ROUND(AVG(file_size_in_bytes) / 1048576.0, 2) AS avg_file_size_mb,
    ROUND(MIN(file_size_in_bytes) / 1024.0, 2) AS min_file_size_kb,
    ROUND(MAX(file_size_in_bytes) / 1048576.0, 2) AS max_file_size_mb
FROM iceberg.gold."fact_flows$files"
GROUP BY content
ORDER BY content
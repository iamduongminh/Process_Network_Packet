SELECT 'silver.unified_flows' AS layer_table,
    COUNT(*) AS row_count,
    SUM(total_ip_bytes) AS sum_total_ip_bytes,
    to_hex(checksum(uid)) AS uid_checksum
FROM iceberg.silver.unified_flows
UNION ALL
SELECT 'gold.fact_flows' AS layer_table,
    COUNT(*) AS row_count,
    SUM(total_ip_bytes) AS sum_total_ip_bytes,
    to_hex(checksum(uid)) AS uid_checksum
FROM iceberg.gold.fact_flows
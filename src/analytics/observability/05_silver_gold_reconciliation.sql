-- Đối chiếu số lượng bản ghi và tổng lưu lượng Bytes giữa tầng Silver và tầng Gold
SELECT 'silver.unified_flows' AS layer_table,
    COUNT(*) AS row_count,
    COUNT(DISTINCT uid) AS distinct_uids,
    SUM(orig_bytes) AS sum_orig_bytes,
    SUM(resp_bytes) AS sum_resp_bytes
FROM iceberg.silver.enriched_flows
UNION ALL
SELECT 'gold.fact_flows' AS layer_table,
    COUNT(*) AS row_count,
    COUNT(DISTINCT uid) AS distinct_uids,
    SUM(orig_bytes) AS sum_orig_bytes,
    SUM(resp_bytes) AS sum_resp_bytes
FROM iceberg.gold.fact_flows -- Sử dụng hàm ước lượng HyperLogLog:
    -- SELECT
    --     'silver.unified_flows'          AS layer_table,
    --     COUNT(*)                        AS row_count,
    --     APPROX_DISTINCT(uid, 0.0040625) AS approx_distinct_uids,
    --     SUM(orig_bytes)                 AS sum_orig_bytes,
    --     SUM(resp_bytes)                 AS sum_resp_bytes
    -- FROM iceberg.silver.unified_flows
    -- UNION ALL
    -- SELECT
    --     'gold.fact_flows'               AS layer_table,
    --     COUNT(*)                        AS row_count,
    --     APPROX_DISTINCT(uid, 0.0040625) AS approx_distinct_uids,
    --     SUM(orig_bytes)                 AS sum_orig_bytes,
    --     SUM(resp_bytes)                 AS sum_resp_bytes
    -- FROM iceberg.gold.fact_flows
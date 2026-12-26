SELECT f.time_key AS minute_ts,
    f.capture_source,
    f.traffic_direction,
    f.orig_h AS client_ip,
    f.resp_h AS dns_server_ip,
    COUNT(*) AS dns_flows,
    SUM(f.dns_query_count) AS total_queries,
    SUM(f.is_dns_error) AS dns_error_flows,
    MAX(f.dns_max_query_len) AS max_query_length,
    SUM(f.total_bytes) AS dns_bytes
FROM iceberg.gold.fact_flows f
WHERE f.dns_query_count > 0
    OR f.is_dns_error > 0
GROUP BY 1,
    2,
    3,
    4,
    5
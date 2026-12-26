-- Phát hiện các đợt truy vấn DNS lỗi hàng loạt hoặc tên miền ngắn bất thường (DGA / Tunneling / WPAD)
SELECT date_trunc('minute', event_time) AS minute_ts,
    orig_h AS client_ip,
    resp_h AS dns_server_ip,
    COUNT(*) AS total_dns_flows,
    SUM(dns_query_count) AS total_queries,
    SUM(is_dns_error) AS error_flows,
    MIN(dns_max_query_len) AS min_query_len,
    MAX(dns_max_query_len) AS max_query_len
FROM iceberg.gold.fact_flows
WHERE dns_query_count > 0
GROUP BY 1,
    2,
    3
HAVING SUM(is_dns_error) > 0
ORDER BY error_flows DESC,
    minute_ts DESC
SELECT f.capture_source,
    f.traffic_direction,
    f.conn_state,
    f.flow_size_category,
    COUNT(*) AS flow_count,
    SUM(f.total_ip_bytes) AS total_ip_bytes,
    SUM(f.orig_pkts) AS total_orig_pkts,
    SUM(f.resp_pkts) AS total_resp_pkts,
    SUM(f.total_pkts) AS total_pkts,
    SUM(f.missed_bytes) AS total_missed_bytes,
    AVG(f.duration) AS avg_duration,
    MAX(f.duration) AS max_duration
FROM iceberg.gold.fact_flows f
GROUP BY 1,
    2,
    3,
    4
SELECT f.time_key AS minute_ts,
    f.capture_source,
    f.traffic_direction,
    f.orig_h AS client_ip,
    f.resp_h AS server_ip,
    p.service,
    p.is_encrypted,
    COUNT(*) AS web_tls_flows,
    SUM(f.http_req_count) AS total_http_requests,
    SUM(f.is_http_error) AS http_error_flows,
    MAX(f.http_max_uri_len) AS max_uri_length,
    SUM(f.is_obsolete_tls) AS obsolete_tls_flows,
    SUM(f.is_ssl_cert_invalid) AS invalid_cert_flows,
    SUM(
        CASE
            WHEN regexp_like(
                lower(coalesce(p.service, '')),
                '(^|,)(ssl|tls|quic)(,|$)'
            )
            AND f.ssl_has_sni = 0 THEN 1
            ELSE 0
        END
    ) AS tls_missing_sni_flows,
    SUM(f.total_ip_bytes) AS web_tls_bytes
FROM iceberg.gold.fact_flows f
    LEFT JOIN iceberg.gold.dim_protocol p ON f.protocol_key = p.protocol_key
WHERE f.http_req_count > 0
    OR f.is_http_error > 0
    OR f.is_obsolete_tls > 0
    OR f.ssl_has_sni > 0
    OR f.is_ssl_cert_invalid > 0
    OR regexp_like(
        lower(coalesce(p.service, '')),
        '(^|,)(http|ssl|tls|quic)(,|$)'
    )
GROUP BY 1,
    2,
    3,
    4,
    5,
    6,
    7
-- Lưu lượng mạng tổng hợp theo từng phút (Time-Series Traffic Overview)
SELECT date_trunc('minute', f.event_time) AS minute_ts,
    f.traffic_direction,
    COALESCE(pr.proto, 'unknown') AS proto,
    COUNT(*) AS total_flows,
    SUM(f.total_pkts) AS total_packets,
    SUM(f.total_ip_bytes) AS total_ip_bytes,
    SUM(f.missed_bytes) AS total_missed_bytes,
    SUM(
        CASE
            WHEN f.is_conn_failed = 1 THEN 1
            ELSE 0
        END
    ) AS failed_flows,
    SUM(
        CASE
            WHEN (
                f.is_dns_error = 1
                OR f.is_http_error = 1
                OR f.is_obsolete_tls = 1
                OR f.is_ssl_cert_invalid = 1
                OR f.file_has_executable = 1
                OR f.weird_event_count > 0
                OR f.is_ftp_error = 1
                OR f.is_ssh_auth_failed = 1
                OR f.smb_has_modify_op = 1
                OR f.smb_has_admin_share = 1
                OR f.is_krb_failed = 1
                OR f.is_ntlm_failed = 1
                OR f.is_ldap_error = 1
            ) THEN 1
            ELSE 0
        END
    ) AS anomaly_flows
FROM iceberg.gold.fact_flows f
    LEFT JOIN iceberg.gold.dim_protocol pr ON f.protocol_key = pr.protocol_key
GROUP BY 1,
    2,
    3;
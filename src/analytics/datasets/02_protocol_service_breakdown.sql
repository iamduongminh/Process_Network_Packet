-- Phân bổ lưu lượng theo giao thức tầng vận chuyển và dịch vụ ứng dụng L7
SELECT COALESCE(pr.proto, 'unknown') AS proto,
    COALESCE(
        NULLIF(NULLIF(lower(trim(pr.service)), ''), 'unknown'),
        rp.common_service,
        'Unknown'
    ) AS effective_service,
    rp.port AS resp_port,
    f.traffic_direction,
    COUNT(*) AS flow_count,
    SUM(f.total_ip_bytes) AS total_ip_bytes,
    ROUND(AVG(f.duration), 4) AS avg_duration_sec,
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
    ) AS anomaly_count
FROM iceberg.gold.fact_flows f
    LEFT JOIN iceberg.gold.dim_protocol pr ON f.protocol_key = pr.protocol_key
    LEFT JOIN iceberg.gold.dim_port rp ON f.resp_port_proto_key = rp.port_proto_key
GROUP BY 1,
    2,
    3,
    4
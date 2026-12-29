WITH pair_agg AS (
    SELECT f.orig_h,
        f.resp_h,
        f.traffic_direction,
        COUNT(*) AS connection_count,
        SUM(f.total_ip_bytes) AS total_ip_bytes,
        SUM(f.orig_ip_bytes) AS total_sent_bytes,
        SUM(f.resp_ip_bytes) AS total_recv_bytes,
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
    GROUP BY 1,
        2,
        3
)
SELECT orig_h,
    CASE
        WHEN orig_h IS NULL
        OR orig_h = 'UNKNOWN' THEN 'unknown'
        WHEN strpos(orig_h, ':') > 0 THEN 'ipv6'
        ELSE concat(
            split_part(orig_h, '.', 1),
            '.',
            split_part(orig_h, '.', 2),
            '.',
            split_part(orig_h, '.', 3),
            '.0/24'
        )
    END AS orig_subnet,
    resp_h,
    CASE
        WHEN resp_h IS NULL
        OR resp_h = 'UNKNOWN' THEN 'unknown'
        WHEN strpos(resp_h, ':') > 0 THEN 'ipv6'
        ELSE concat(
            split_part(resp_h, '.', 1),
            '.',
            split_part(resp_h, '.', 2),
            '.',
            split_part(resp_h, '.', 3),
            '.0/24'
        )
    END AS resp_subnet,
    traffic_direction,
    connection_count,
    total_ip_bytes,
    total_sent_bytes,
    total_recv_bytes,
    anomaly_flows
FROM pair_agg
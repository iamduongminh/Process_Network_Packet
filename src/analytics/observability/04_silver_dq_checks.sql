-- Kiểm tra toàn vẹn khóa, giá trị âm và độ phủ hợp nhất 16 luồng Zeek tại tầng Silver
SELECT COUNT(*) AS total_rows,
    COUNT(DISTINCT uid) AS distinct_uids,
    COUNT(*) - COUNT(DISTINCT uid) AS duplicate_uid_rows,
    SUM(
        CASE
            WHEN uid IS NULL
            OR event_time IS NULL THEN 1
            ELSE 0
        END
    ) AS null_key_rows,
    SUM(
        CASE
            WHEN orig_h IS NULL
            OR resp_h IS NULL THEN 1
            ELSE 0
        END
    ) AS null_ip_rows,
    SUM(
        CASE
            WHEN duration < 0
            OR orig_bytes < 0
            OR resp_bytes < 0 THEN 1
            ELSE 0
        END
    ) AS negative_metric_rows,
    SUM(
        CASE
            WHEN dns_query_count > 0 THEN 1
            ELSE 0
        END
    ) AS flows_with_dns,
    SUM(
        CASE
            WHEN http_req_count > 0 THEN 1
            ELSE 0
        END
    ) AS flows_with_http,
    SUM(
        CASE
            WHEN ssl_has_sni = 1
            OR is_obsolete_tls = 1 THEN 1
            ELSE 0
        END
    ) AS flows_with_ssl,
    SUM(
        CASE
            WHEN krb_req_count > 0
            OR ntlm_auth_count > 0 THEN 1
            ELSE 0
        END
    ) AS flows_with_ad_auth,
    SUM(
        CASE
            WHEN smb_file_ops_count > 0
            OR smb_mapping_count > 0 THEN 1
            ELSE 0
        END
    ) AS flows_with_smb
FROM iceberg.silver.unified_flows -- Sử dụng hàm ước lượng HyperLogLog:
    -- SELECT
    --     COUNT(*)                                                                         AS total_rows,
    --     APPROX_DISTINCT(uid)                                                             AS approx_distinct_uids,
    --     COUNT(*) - APPROX_DISTINCT(uid)                                                  AS approx_duplicate_uid_rows,
    --     SUM(CASE WHEN uid IS NULL OR event_time IS NULL THEN 1 ELSE 0 END)               AS null_key_rows,
    --     SUM(CASE WHEN orig_h IS NULL OR resp_h IS NULL THEN 1 ELSE 0 END)                AS null_ip_rows,
    --     SUM(CASE WHEN duration < 0 OR orig_bytes < 0 OR resp_bytes < 0 THEN 1 ELSE 0 END) AS negative_metric_rows,
    --     SUM(CASE WHEN dns_query_count > 0 THEN 1 ELSE 0 END)                             AS flows_with_dns,
    --     SUM(CASE WHEN http_req_count > 0 THEN 1 ELSE 0 END)                              AS flows_with_http,
    --     SUM(CASE WHEN ssl_has_sni = 1 OR is_obsolete_tls = 1 THEN 1 ELSE 0 END)          AS flows_with_ssl,
    --     SUM(CASE WHEN krb_req_count > 0 OR ntlm_auth_count > 0 THEN 1 ELSE 0 END)        AS flows_with_ad_auth,
    --     SUM(CASE WHEN smb_file_ops_count > 0 OR smb_mapping_count > 0 THEN 1 ELSE 0 END) AS flows_with_smb
    -- FROM iceberg.silver.unified_flows
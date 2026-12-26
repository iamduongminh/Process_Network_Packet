SELECT COUNT(*) AS total_fact_rows,
    -- 1. Kiểm tra toàn vẹn khóa ngoại (Orphan Foreign Keys -> phải bằng 0)
    SUM(
        CASE
            WHEN p.protocol_key IS NULL THEN 1
            ELSE 0
        END
    ) AS orphan_protocol_fk_cnt,
    SUM(
        CASE
            WHEN dp_orig.port_proto_key IS NULL THEN 1
            ELSE 0
        END
    ) AS orphan_orig_port_fk_cnt,
    SUM(
        CASE
            WHEN dp_resp.port_proto_key IS NULL THEN 1
            ELSE 0
        END
    ) AS orphan_resp_port_fk_cnt,
    SUM(
        CASE
            WHEN dh_orig.ip_address IS NULL THEN 1
            ELSE 0
        END
    ) AS orphan_orig_host_fk_cnt,
    SUM(
        CASE
            WHEN dh_resp.ip_address IS NULL THEN 1
            ELSE 0
        END
    ) AS orphan_resp_host_fk_cnt,
    SUM(
        CASE
            WHEN dt.time_key IS NULL THEN 1
            ELSE 0
        END
    ) AS orphan_time_fk_cnt,
    -- 2. Kiểm tra tính nhất quán số học các chỉ số L4 (phải bằng 0)
    SUM(
        CASE
            WHEN f.total_bytes <> (f.orig_bytes + f.resp_bytes) THEN 1
            ELSE 0
        END
    ) AS invalid_total_bytes_cnt,
    SUM(
        CASE
            WHEN f.total_pkts <> (f.orig_pkts + f.resp_pkts) THEN 1
            ELSE 0
        END
    ) AS invalid_total_pkts_cnt,
    SUM(
        CASE
            WHEN f.duration < 0
            OR f.orig_bytes < 0
            OR f.resp_bytes < 0 THEN 1
            ELSE 0
        END
    ) AS negative_metric_cnt,
    -- 3. Kiểm tra 2 quy tắc phân loại nghiệp vụ vừa cập nhật trong modeling.py (phải bằng 0)
    SUM(
        CASE
            WHEN dp_resp.proto IN ('icmp', 'icmpv6')
            AND dp_resp.common_service NOT IN ('ICMP Control Message', 'Unknown') THEN 1
            ELSE 0
        END
    ) AS icmp_misclassified_service_cnt,
    SUM(
        CASE
            WHEN f.traffic_direction = 'external'
            AND (
                f.orig_h LIKE 'fe80:%'
                OR f.orig_h LIKE 'ff%'
                OR f.orig_h IN ('::1', '::')
                OR f.resp_h LIKE 'fe80:%'
                OR f.resp_h LIKE 'ff%'
                OR f.resp_h IN ('::1', '::')
            ) THEN 1
            ELSE 0
        END
    ) AS ipv6_local_marked_external_cnt
FROM iceberg.gold.fact_flows f
    LEFT JOIN iceberg.gold.dim_protocol p ON f.protocol_key = p.protocol_key
    LEFT JOIN iceberg.gold.dim_port dp_orig ON f.orig_port_proto_key = dp_orig.port_proto_key
    LEFT JOIN iceberg.gold.dim_port dp_resp ON f.resp_port_proto_key = dp_resp.port_proto_key
    LEFT JOIN iceberg.gold.dim_host dh_orig ON f.orig_h = dh_orig.ip_address
    LEFT JOIN iceberg.gold.dim_host dh_resp ON f.resp_h = dh_resp.ip_address
    LEFT JOIN iceberg.gold.dim_time dt ON f.time_key = dt.time_keySELECT COUNT(*) AS total_fact_rows,
    -- 1. Kiểm tra toàn vẹn khóa ngoại (Orphan Foreign Keys -> phải bằng 0)
    SUM(
        CASE
            WHEN p.protocol_key IS NULL THEN 1
            ELSE 0
        END
    ) AS orphan_protocol_fk_cnt,
    SUM(
        CASE
            WHEN dp_orig.port_proto_key IS NULL THEN 1
            ELSE 0
        END
    ) AS orphan_orig_port_fk_cnt,
    SUM(
        CASE
            WHEN dp_resp.port_proto_key IS NULL THEN 1
            ELSE 0
        END
    ) AS orphan_resp_port_fk_cnt,
    SUM(
        CASE
            WHEN dh_orig.ip_address IS NULL THEN 1
            ELSE 0
        END
    ) AS orphan_orig_host_fk_cnt,
    SUM(
        CASE
            WHEN dh_resp.ip_address IS NULL THEN 1
            ELSE 0
        END
    ) AS orphan_resp_host_fk_cnt,
    SUM(
        CASE
            WHEN dt.time_key IS NULL THEN 1
            ELSE 0
        END
    ) AS orphan_time_fk_cnt,
    -- 2. Kiểm tra tính nhất quán số học các chỉ số L4 (phải bằng 0)
    SUM(
        CASE
            WHEN f.total_bytes <> (f.orig_bytes + f.resp_bytes) THEN 1
            ELSE 0
        END
    ) AS invalid_total_bytes_cnt,
    SUM(
        CASE
            WHEN f.total_pkts <> (f.orig_pkts + f.resp_pkts) THEN 1
            ELSE 0
        END
    ) AS invalid_total_pkts_cnt,
    SUM(
        CASE
            WHEN f.duration < 0
            OR f.orig_bytes < 0
            OR f.resp_bytes < 0 THEN 1
            ELSE 0
        END
    ) AS negative_metric_cnt,
    -- 3. Kiểm tra 2 quy tắc phân loại nghiệp vụ vừa cập nhật trong modeling.py (phải bằng 0)
    SUM(
        CASE
            WHEN dp_resp.proto IN ('icmp', 'icmpv6')
            AND dp_resp.common_service NOT IN ('ICMP Control Message', 'Unknown') THEN 1
            ELSE 0
        END
    ) AS icmp_misclassified_service_cnt,
    SUM(
        CASE
            WHEN f.traffic_direction = 'external'
            AND (
                f.orig_h LIKE 'fe80:%'
                OR f.orig_h LIKE 'ff%'
                OR f.orig_h IN ('::1', '::')
                OR f.resp_h LIKE 'fe80:%'
                OR f.resp_h LIKE 'ff%'
                OR f.resp_h IN ('::1', '::')
            ) THEN 1
            ELSE 0
        END
    ) AS ipv6_local_marked_external_cnt
FROM iceberg.gold.fact_flows f
    LEFT JOIN iceberg.gold.dim_protocol p ON f.protocol_key = p.protocol_key
    LEFT JOIN iceberg.gold.dim_port dp_orig ON f.orig_port_proto_key = dp_orig.port_proto_key
    LEFT JOIN iceberg.gold.dim_port dp_resp ON f.resp_port_proto_key = dp_resp.port_proto_key
    LEFT JOIN iceberg.gold.dim_host dh_orig ON f.orig_h = dh_orig.ip_address
    LEFT JOIN iceberg.gold.dim_host dh_resp ON f.resp_h = dh_resp.ip_address
    LEFT JOIN iceberg.gold.dim_time dt ON f.time_key = dt.time_key
-- Danh sách chi tiết các flow phát hiện bất thường tầng ứng dụng (L7 / Enterprise AD)
SELECT f.event_time,
    f.uid,
    f.capture_source,
    f.orig_h,
    op.port AS orig_port,
    f.resp_h,
    rp.port AS resp_port,
    pr.proto,
    pr.service AS l7_service,
    f.conn_state,
    f.duration,
    f.total_ip_bytes,
    f.orig_bytes,
    f.resp_bytes,
    f.missed_bytes,
    f.dns_query_count,
    f.is_dns_error,
    f.dns_max_query_len,
    f.http_req_count,
    f.is_http_error,
    f.is_obsolete_tls,
    f.is_ssl_cert_invalid,
    f.file_has_executable,
    f.weird_event_count,
    f.smb_has_admin_share,
    f.smb_has_modify_op,
    f.is_ssh_auth_failed,
    f.is_ftp_error,
    f.is_krb_failed,
    f.is_ntlm_failed,
    f.is_ldap_error
FROM iceberg.gold.fact_flows f
    LEFT JOIN iceberg.gold.dim_protocol pr ON f.protocol_key = pr.protocol_key
    LEFT JOIN iceberg.gold.dim_port op ON f.orig_port_proto_key = op.port_proto_key
    LEFT JOIN iceberg.gold.dim_port rp ON f.resp_port_proto_key = rp.port_proto_key
WHERE f.is_dns_error = 1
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
ORDER BY f.event_time DESC
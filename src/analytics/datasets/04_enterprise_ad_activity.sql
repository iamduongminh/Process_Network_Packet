-- Giám sát hoạt động xác thực và chia sẻ tài nguyên nội bộ Active Directory
SELECT date_trunc('minute', event_time) AS minute_ts,
    orig_h,
    resp_h,
    SUM(krb_req_count) AS krb_requests,
    SUM(is_krb_failed) AS krb_failures,
    SUM(ntlm_auth_count) AS ntlm_auths,
    SUM(is_ntlm_failed) AS ntlm_failures,
    SUM(ldap_msg_count) AS ldap_messages,
    SUM(is_ldap_error) AS ldap_errors,
    SUM(smb_file_ops_count) AS smb_file_ops,
    SUM(smb_total_file_bytes) AS smb_bytes,
    SUM(smb_has_admin_share) AS smb_admin_share_hits,
    SUM(dcerpc_call_count) AS dcerpc_calls
FROM iceberg.gold.fact_flows
WHERE krb_req_count > 0
    OR ntlm_auth_count > 0
    OR ldap_msg_count > 0
    OR smb_file_ops_count > 0
    OR smb_mapping_count > 0
    OR dcerpc_call_count > 0
GROUP BY 1,
    2,
    3
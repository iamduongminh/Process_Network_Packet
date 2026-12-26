SELECT f.time_key AS minute_ts,
    f.capture_source,
    f.traffic_direction,
    f.orig_h AS client_ip,
    f.resp_h AS auth_server_ip,
    COUNT(*) AS auth_flows,
    SUM(f.krb_req_count) AS krb_requests,
    SUM(f.is_krb_failed) AS krb_failures,
    SUM(f.ntlm_auth_count) AS ntlm_attempts,
    SUM(f.is_ntlm_failed) AS ntlm_failures,
    SUM(f.ldap_msg_count) AS ldap_messages,
    SUM(f.is_ldap_error) AS ldap_errors,
    SUM(f.ldap_search_count) AS ldap_searches,
    SUM(f.ssh_auth_attempts) AS ssh_attempts,
    SUM(f.is_ssh_auth_failed) AS ssh_failures,
    SUM(f.ftp_cmd_count) AS ftp_commands,
    SUM(f.is_ftp_error) AS ftp_errors,
    SUM(f.ldap_total_results) AS ldap_results,
    SUM(f.ssh_session_count) AS ssh_sessions,
    SUM(f.ftp_has_login) AS ftp_logins
FROM iceberg.gold.fact_flows f
WHERE f.krb_req_count > 0
    OR f.is_krb_failed > 0
    OR f.ntlm_auth_count > 0
    OR f.is_ntlm_failed > 0
    OR f.ldap_msg_count > 0
    OR f.is_ldap_error > 0
    OR f.ssh_session_count > 0
    OR f.ssh_auth_attempts > 0
    OR f.is_ssh_auth_failed > 0
    OR f.ftp_cmd_count > 0
    OR f.is_ftp_error > 0
GROUP BY 1,
    2,
    3,
    4,
    5
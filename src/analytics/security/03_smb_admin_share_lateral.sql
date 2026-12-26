SELECT f.event_time,
    f.uid,
    f.orig_h,
    f.resp_h,
    COALESCE(NULLIF(pr.service, ''), 'unknown') AS l7_service,
    f.conn_state,
    f.smb_mapping_count,
    f.smb_has_admin_share,
    f.smb_file_ops_count,
    f.smb_total_file_bytes,
    f.smb_has_modify_op,
    f.file_transfer_count,
    f.file_total_bytes,
    f.file_has_executable,
    f.missed_bytes
FROM iceberg.gold.fact_flows f
    LEFT JOIN iceberg.gold.dim_protocol pr ON f.protocol_key = pr.protocol_key
WHERE f.smb_has_admin_share = 1
    OR f.smb_has_modify_op = 1
    OR f.file_has_executable = 1
    OR (
        f.ftp_cmd_count > 0
        AND (
            f.is_ftp_error = 1
            OR f.missed_bytes > 0
        )
    )
ORDER BY f.event_time DESC
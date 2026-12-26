SELECT f.time_key AS minute_ts,
    f.capture_source,
    f.traffic_direction,
    f.orig_h AS source_ip,
    f.resp_h AS target_ip,
    COUNT(*) AS lateral_file_flows,
    SUM(f.smb_mapping_count) AS smb_mappings,
    SUM(f.smb_has_admin_share) AS smb_admin_share_hits,
    SUM(f.smb_file_ops_count) AS smb_file_ops,
    SUM(f.smb_has_modify_op) AS smb_modify_hits,
    SUM(f.smb_total_file_bytes) AS smb_bytes,
    SUM(f.dcerpc_call_count) AS dcerpc_calls,
    SUM(f.file_transfer_count) AS file_transfers,
    SUM(f.file_has_executable) AS executable_file_hits,
    SUM(f.file_total_bytes) AS file_bytes,
    SUM(f.weird_event_count) AS weird_events,
    SUM(f.weird_has_notice) AS weird_notices
FROM iceberg.gold.fact_flows f
WHERE f.smb_mapping_count > 0
    OR f.smb_has_admin_share > 0
    OR f.smb_file_ops_count > 0
    OR f.dcerpc_call_count > 0
    OR f.file_transfer_count > 0
    OR f.file_has_executable > 0
    OR f.weird_event_count > 0
GROUP BY 1,
    2,
    3,
    4,
    5
import pyspark.sql.functions as F
from pyspark.sql import DataFrame

from configs.pipeline_config import (
    DURATION_TRUNC_DIFF_SEC_THRESHOLD,
    DURATION_TRUNC_RATIO_THRESHOLD,
    MTU_THRESHOLD_BYTES,
    START_TIME_SHIFT_SEC_THRESHOLD,
)


def _has_rows(logs: dict, stream_name: str) -> bool:
    df = logs.get(stream_name)
    return df is not None and not df.isEmpty()


def _join_or_defaults(df_base: DataFrame, agg_df: DataFrame | None, defaults: dict[str, F.Column]) -> DataFrame:
    """Left-join bảng tổng hợp nếu có dữ liệu; nếu rỗng thì gán thẳng giá trị mặc định để tránh shuffle."""
    if agg_df is not None:
        df_base = df_base.join(agg_df, "uid", "left")
    for col_name, default_expr in defaults.items():
        if col_name in df_base.columns:
            df_base = df_base.withColumn(col_name, F.coalesce(F.col(col_name), default_expr))
        else:
            df_base = df_base.withColumn(col_name, default_expr)
    return df_base


def run(logs: dict) -> DataFrame:
    df = logs["conn"]

    # 1. Thống kê vi mô gói tin & dấu hiệu bất thường (flow_stats.log — 41 cột)
    stats_agg = None
    if _has_rows(logs, "flow_stats"):
        stats_agg = logs["flow_stats"].groupBy("uid").agg(
            F.first("pkt_len_min", ignorenulls=True).alias("pkt_len_min"),
            F.first("pkt_len_max", ignorenulls=True).alias("pkt_len_max"),
            F.first("pkt_len_mean", ignorenulls=True).alias("pkt_len_mean"),
            F.first("pkt_len_std", ignorenulls=True).alias("pkt_len_std"),
            F.first("iat_min", ignorenulls=True).alias("iat_min"),
            F.first("iat_max", ignorenulls=True).alias("iat_max"),
            F.first("iat_mean", ignorenulls=True).alias("iat_mean"),
            F.first("iat_std", ignorenulls=True).alias("iat_std"),
            F.first("init_fwd_win_bytes", ignorenulls=True).alias("init_fwd_win_bytes"),
            F.first("init_bwd_win_bytes", ignorenulls=True).alias("init_bwd_win_bytes"),
            F.first("fwd_header_bytes", ignorenulls=True).alias("fwd_header_bytes"),
            F.first("bwd_header_bytes", ignorenulls=True).alias("bwd_header_bytes"),
            # Telemetry vật lý & bất thường cấp gói tin
            F.first("fwd_ip_bytes", ignorenulls=True).alias("fwd_ip_bytes"),
            F.first("bwd_ip_bytes", ignorenulls=True).alias("bwd_ip_bytes"),
            F.first("fwd_payload_bytes", ignorenulls=True).alias("fwd_payload_bytes"),
            F.first("bwd_payload_bytes", ignorenulls=True).alias("bwd_payload_bytes"),
            F.first("first_pkt_ts", ignorenulls=True).alias("first_pkt_ts"),
            F.first("last_pkt_ts", ignorenulls=True).alias("last_pkt_ts"),
            F.first("obs_duration", ignorenulls=True).alias("obs_duration"),
            F.first("neg_iat_count", ignorenulls=True).alias("neg_iat_count"),
            F.first("orig_syn_count", ignorenulls=True).alias("orig_syn_count"),
            F.first("resp_synack_count", ignorenulls=True).alias("resp_synack_count"),
            F.first("orig_isn_change_count", ignorenulls=True).alias("orig_isn_change_count"),
            F.first("resp_isn_change_count", ignorenulls=True).alias("resp_isn_change_count"),
            F.first("synack_before_syn_count", ignorenulls=True).alias("synack_before_syn_count"),
            F.first("max_synack_lead_us", ignorenulls=True).alias("max_synack_lead_us"),
            F.first("gt_1500_pkt_count", ignorenulls=True).alias("gt_1500_pkt_count"),
            F.first("dup_pkt_count", ignorenulls=True).alias("dup_pkt_count"),
            F.first("dup_data_pkt_count", ignorenulls=True).alias("dup_data_pkt_count"),
            F.first("orig_psh_pkts", ignorenulls=True).alias("orig_psh_pkts"),
            F.first("resp_psh_pkts", ignorenulls=True).alias("resp_psh_pkts"),
            F.first("orig_urg_pkts", ignorenulls=True).alias("orig_urg_pkts"),
            F.first("resp_urg_pkts", ignorenulls=True).alias("resp_urg_pkts"),
            F.first("null_pkt_count", ignorenulls=True).alias("null_pkt_count"),
            F.first("xmas_pkt_count", ignorenulls=True).alias("xmas_pkt_count"),
        )
    df = _join_or_defaults(df, stats_agg, {
        "pkt_len_min": F.lit(0).cast("long"),
        "pkt_len_max": F.lit(0).cast("long"),
        "pkt_len_mean": F.lit(0.0).cast("double"),
        "pkt_len_std": F.lit(0.0).cast("double"),
        "iat_min": F.lit(0.0).cast("double"),
        "iat_max": F.lit(0.0).cast("double"),
        "iat_mean": F.lit(0.0).cast("double"),
        "iat_std": F.lit(0.0).cast("double"),
        "init_fwd_win_bytes": F.lit(-1).cast("int"),
        "init_bwd_win_bytes": F.lit(-1).cast("int"),
        "fwd_header_bytes": F.lit(0).cast("long"),
        "bwd_header_bytes": F.lit(0).cast("long"),
        "fwd_ip_bytes": F.lit(0).cast("long"),
        "bwd_ip_bytes": F.lit(0).cast("long"),
        "fwd_payload_bytes": F.lit(0).cast("long"),
        "bwd_payload_bytes": F.lit(0).cast("long"),
        "first_pkt_ts": F.lit(0.0).cast("double"),
        "last_pkt_ts": F.lit(0.0).cast("double"),
        "obs_duration": F.lit(0.0).cast("double"),
        "neg_iat_count": F.lit(0).cast("long"),
        "orig_syn_count": F.lit(0).cast("long"),
        "resp_synack_count": F.lit(0).cast("long"),
        "orig_isn_change_count": F.lit(0).cast("long"),
        "resp_isn_change_count": F.lit(0).cast("long"),
        "synack_before_syn_count": F.lit(0).cast("long"),
        "max_synack_lead_us": F.lit(0.0).cast("double"),
        "gt_1500_pkt_count": F.lit(0).cast("long"),
        "dup_pkt_count": F.lit(0).cast("long"),
        "dup_data_pkt_count": F.lit(0).cast("long"),
        "orig_psh_pkts": F.lit(0).cast("long"),
        "resp_psh_pkts": F.lit(0).cast("long"),
        "orig_urg_pkts": F.lit(0).cast("long"),
        "resp_urg_pkts": F.lit(0).cast("long"),
        "null_pkt_count": F.lit(0).cast("long"),
        "xmas_pkt_count": F.lit(0).cast("long"),
    })

    # Cập nhật cờ PSH/URG thật từ bộ đếm cấp gói tin của flow_stats.log
    df = (
        df
        .withColumn(
            "psh_flag_cnt",
            F.when((F.col("orig_psh_pkts") + F.col("resp_psh_pkts")) > 0, 1).otherwise(0),
        )
        .withColumn(
            "urg_flag_cnt",
            F.when((F.col("orig_urg_pkts") + F.col("resp_urg_pkts")) > 0, 1).otherwise(0),
        )
    )

    # Đối chiếu sai lệch byte, thời lượng, thứ tự bắt tay và gắn cờ DQ anomaly
    has_stats = F.col("first_pkt_ts") > F.lit(0.0)
    orig_gap = F.col("orig_bytes_clean") - F.col("fwd_payload_bytes")
    resp_gap = F.col("resp_bytes_clean") - F.col("bwd_payload_bytes")
    dur_diff = F.col("obs_duration") - F.col("duration_clean")

    df = (
        df
        .withColumn("total_payload_bytes", F.col("fwd_payload_bytes") + F.col("bwd_payload_bytes"))
        .withColumn("zeek_vs_payload_gap", F.col("zeek_total_bytes") - F.col("total_payload_bytes"))
        .withColumn(
            "is_seq_inflated",
            F.when(
                has_stats
                & (
                    ((orig_gap > F.col("missed_bytes_clean")) & (F.col("orig_isn_change_count") > 0))
                    | ((resp_gap > F.col("missed_bytes_clean")) & (F.col("resp_isn_change_count") > 0))
                    | (F.greatest(orig_gap, resp_gap) > (F.col("missed_bytes_clean") + F.lit(65536)))
                ),
                1,
            ).otherwise(0),
        )
        .withColumn(
            "is_isn_reset_anomaly",
            F.when((F.col("orig_isn_change_count") > 0) | (F.col("resp_isn_change_count") > 0), 1).otherwise(0),
        )
        .withColumn(
            "is_synack_reorder_anomaly",
            F.when(F.col("synack_before_syn_count") > 0, 1).otherwise(0),
        )
        .withColumn("is_neg_iat_anomaly", F.when(F.col("neg_iat_count") > 0, 1).otherwise(0))
        .withColumn("is_dup_pkt_anomaly", F.when(F.col("dup_pkt_count") > 0, 1).otherwise(0))
        .withColumn(
            "is_mtu_exceeded",
            F.when(
                (F.col("gt_1500_pkt_count") > 0) | (F.col("pkt_len_max") > F.lit(MTU_THRESHOLD_BYTES)),
                1,
            ).otherwise(0),
        )
        .withColumn(
            "is_duration_truncated",
            F.when(
                has_stats
                & (F.col("obs_duration") > F.lit(0.0))
                & (dur_diff > F.lit(DURATION_TRUNC_DIFF_SEC_THRESHOLD))
                & ((dur_diff / F.col("obs_duration")) > F.lit(DURATION_TRUNC_RATIO_THRESHOLD)),
                1,
            ).otherwise(0),
        )
        .withColumn(
            "is_start_time_shifted",
            F.when(
                has_stats & (F.abs(F.col("ts") - F.col("first_pkt_ts")) > F.lit(START_TIME_SHIFT_SEC_THRESHOLD)),
                1,
            ).otherwise(0),
        )
        .withColumn(
            "is_null_or_xmas_scan",
            F.when((F.col("null_pkt_count") > 0) | (F.col("xmas_pkt_count") > 0), 1).otherwise(0),
        )
        .withColumn(
            "is_dq_anomaly",
            F.when(
                (F.col("is_seq_inflated") == 1)
                | (F.col("is_isn_reset_anomaly") == 1)
                | (F.col("is_synack_reorder_anomaly") == 1)
                | (F.col("is_neg_iat_anomaly") == 1)
                | (F.col("is_dup_pkt_anomaly") == 1)
                | (F.col("is_mtu_exceeded") == 1)
                | (F.col("is_duration_truncated") == 1)
                | (F.col("is_start_time_shifted") == 1),
                1,
            ).otherwise(0),
        )
    )

    # 2. DNS (dns.log)
    dns_agg = None
    if _has_rows(logs, "dns"):
        dns_agg = logs["dns"].groupBy("uid").agg(
            F.count("*").alias("dns_query_count"),
            F.max(F.when(F.col("rcode_name").isNotNull() & (F.upper(F.col("rcode_name")) != "NOERROR"), 1).otherwise(0)).alias("is_dns_error"),
            F.max(F.coalesce(F.length("query"), F.lit(0))).alias("dns_max_query_len"),
        )
    df = _join_or_defaults(df, dns_agg, {
        "dns_query_count": F.lit(0).cast("long"),
        "is_dns_error": F.lit(0),
        "dns_max_query_len": F.lit(0),
    })

    # 3. HTTP (http.log)
    http_agg = None
    if _has_rows(logs, "http"):
        http_agg = logs["http"].groupBy("uid").agg(
            F.count("*").alias("http_req_count"),
            F.max(F.when(F.col("status_code") >= 400, 1).otherwise(0)).alias("is_http_error"),
            F.max(F.coalesce(F.length("uri"), F.lit(0))).alias("http_max_uri_len"),
        )
    df = _join_or_defaults(df, http_agg, {
        "http_req_count": F.lit(0).cast("long"),
        "is_http_error": F.lit(0),
        "http_max_uri_len": F.lit(0),
    })

    # 4. SSL/TLS (ssl.log)
    ssl_agg = None
    if _has_rows(logs, "ssl"):
        ssl_agg = logs["ssl"].groupBy("uid").agg(
            F.max(F.when(F.col("version").isin("TLSv1.0", "TLSv1.1", "SSLv3"), 1).otherwise(0)).alias("is_obsolete_tls"),
            F.max(F.when(F.col("server_name").isNotNull(), 1).otherwise(0)).alias("ssl_has_sni"),
            F.max(F.when(F.col("validation_status").isNotNull() & (F.lower(F.col("validation_status")) != "ok"), 1).otherwise(0)).alias("is_ssl_cert_invalid"),
        )
    df = _join_or_defaults(df, ssl_agg, {
        "is_obsolete_tls": F.lit(0),
        "ssl_has_sni": F.lit(0),
        "is_ssl_cert_invalid": F.lit(0),
    })

    # 5. Files (files.log — liên kết qua mảng conn_uids)
    files_agg = None
    if _has_rows(logs, "files"):
        exec_mime_cond = F.lower(F.coalesce(F.col("mime_type"), F.lit(""))).rlike(r"(dosexec|executable|x-msdownload)")
        exec_ext_cond = F.lower(F.coalesce(F.col("filename"), F.lit(""))).rlike(r"\.(exe|dll|ps1|bat|vbs|sh)$")
        files_agg = (
            logs["files"]
            .filter(F.col("conn_uids").isNotNull() & (F.size("conn_uids") > 0))
            .select(
                F.explode(F.array_distinct("conn_uids")).alias("uid"),
                F.coalesce(F.col("seen_bytes"), F.col("total_bytes"), F.lit(0)).cast("long").alias("file_bytes"),
                F.when(exec_mime_cond | exec_ext_cond, 1).otherwise(0).alias("is_exec"),
            )
            .groupBy("uid")
            .agg(
                F.count("*").alias("file_transfer_count"),
                F.sum("file_bytes").alias("file_total_bytes"),
                F.max("is_exec").alias("file_has_executable"),
            )
        )
    df = _join_or_defaults(df, files_agg, {
        "file_transfer_count": F.lit(0).cast("long"),
        "file_total_bytes": F.lit(0).cast("long"),
        "file_has_executable": F.lit(0),
    })

    # 6. Weird / Protocol Anomalies (weird.log)
    weird_agg = None
    if _has_rows(logs, "weird"):
        weird_agg = (
            logs["weird"]
            .filter(F.col("uid").isNotNull())
            .groupBy("uid")
            .agg(
                F.count("*").alias("weird_event_count"),
                F.max(F.when(F.col("notice") == True, 1).otherwise(0)).alias("weird_has_notice"),
            )
        )
    df = _join_or_defaults(df, weird_agg, {
        "weird_event_count": F.lit(0).cast("long"),
        "weird_has_notice": F.lit(0),
    })

    # 7. FTP (ftp.log)
    ftp_agg = None
    if _has_rows(logs, "ftp"):
        ftp_agg = logs["ftp"].groupBy("uid").agg(
            F.count("*").alias("ftp_cmd_count"),
            F.max(F.when(F.col("reply_code") >= 400, 1).otherwise(0)).alias("is_ftp_error"),
            F.max(F.when(F.upper(F.coalesce(F.col("command"), F.lit(""))).isin("USER", "PASS"), 1).otherwise(0)).alias("ftp_has_login"),
        )
    df = _join_or_defaults(df, ftp_agg, {
        "ftp_cmd_count": F.lit(0).cast("long"),
        "is_ftp_error": F.lit(0),
        "ftp_has_login": F.lit(0),
    })

    # 8. SSH (ssh.log)
    ssh_agg = None
    if _has_rows(logs, "ssh"):
        ssh_agg = logs["ssh"].groupBy("uid").agg(
            F.count("*").alias("ssh_session_count"),
            F.max(F.coalesce(F.col("auth_attempts"), F.lit(0))).alias("ssh_auth_attempts"),
            F.max(F.when(F.col("auth_success") == False, 1).otherwise(0)).alias("is_ssh_auth_failed"),
        )
    df = _join_or_defaults(df, ssh_agg, {
        "ssh_session_count": F.lit(0).cast("long"),
        "ssh_auth_attempts": F.lit(0),
        "is_ssh_auth_failed": F.lit(0),
    })

    # 9. SMB Files (smb_files.log)
    smb_agg = None
    if _has_rows(logs, "smb_files"):
        smb_agg = logs["smb_files"].groupBy("uid").agg(
            F.count("*").alias("smb_file_ops_count"),
            F.sum(F.coalesce(F.col("size"), F.lit(0)).cast("long")).alias("smb_total_file_bytes"),
            F.max(F.when(F.col("action").isin("SMB::FILE_DELETE", "SMB::FILE_RENAME"), 1).otherwise(0)).alias("smb_has_modify_op"),
        )
    df = _join_or_defaults(df, smb_agg, {
        "smb_file_ops_count": F.lit(0).cast("long"),
        "smb_total_file_bytes": F.lit(0).cast("long"),
        "smb_has_modify_op": F.lit(0),
    })

    # 10. SMB Mapping (smb_mapping.log)
    smb_map_agg = None
    if _has_rows(logs, "smb_mapping"):
        clean_smb_path = F.regexp_replace(F.upper(F.coalesce(F.col("path"), F.lit(""))), r"\\+$", "")
        smb_map_agg = logs["smb_mapping"].groupBy("uid").agg(
            F.count("*").alias("smb_mapping_count"),
            F.max(F.when(clean_smb_path.rlike(r"\\(ADMIN\$|IPC\$|[A-Z]\$)$"), 1).otherwise(0)).alias("smb_has_admin_share"),
        )
    df = _join_or_defaults(df, smb_map_agg, {
        "smb_mapping_count": F.lit(0).cast("long"),
        "smb_has_admin_share": F.lit(0),
    })

    # 11. DCE-RPC (dce_rpc.log)
    dcerpc_agg = None
    if _has_rows(logs, "dce_rpc"):
        dcerpc_agg = logs["dce_rpc"].groupBy("uid").agg(
            F.count("*").alias("dcerpc_call_count"),
        )
    df = _join_or_defaults(df, dcerpc_agg, {
        "dcerpc_call_count": F.lit(0).cast("long"),
    })

    # 12. Kerberos (kerberos.log)
    krb_agg = None
    if _has_rows(logs, "kerberos"):
        krb_agg = logs["kerberos"].groupBy("uid").agg(
            F.count("*").alias("krb_req_count"),
            F.max(F.when(F.col("success") == False, 1).otherwise(0)).alias("is_krb_failed"),
        )
    df = _join_or_defaults(df, krb_agg, {
        "krb_req_count": F.lit(0).cast("long"),
        "is_krb_failed": F.lit(0),
    })

    # 13. NTLM (ntlm.log)
    ntlm_agg = None
    if _has_rows(logs, "ntlm"):
        ntlm_agg = logs["ntlm"].groupBy("uid").agg(
            F.count("*").alias("ntlm_auth_count"),
            F.max(F.when(F.col("success") == False, 1).otherwise(0)).alias("is_ntlm_failed"),
        )
    df = _join_or_defaults(df, ntlm_agg, {
        "ntlm_auth_count": F.lit(0).cast("long"),
        "is_ntlm_failed": F.lit(0),
    })

    # 14. LDAP (ldap.log)
    ldap_agg = None
    if _has_rows(logs, "ldap"):
        ldap_err_cond = (
            F.col("result").isNotNull()
            & (F.size("result") > 0)
            & (~F.exists(F.col("result"), lambda x: F.lower(x) == "success"))
        )
        ldap_agg = logs["ldap"].groupBy("uid").agg(
            F.count("*").alias("ldap_msg_count"),
            F.max(F.when(ldap_err_cond, 1).otherwise(0)).alias("is_ldap_error"),
        )
    df = _join_or_defaults(df, ldap_agg, {
        "ldap_msg_count": F.lit(0).cast("long"),
        "is_ldap_error": F.lit(0),
    })

    # 15. LDAP Search (ldap_search.log)
    ldap_search_agg = None
    if _has_rows(logs, "ldap_search"):
        ldap_search_agg = logs["ldap_search"].groupBy("uid").agg(
            F.count("*").alias("ldap_search_count"),
            F.sum(F.coalesce(F.col("result_count"), F.lit(0)).cast("long")).alias("ldap_total_results"),
        )
    df = _join_or_defaults(df, ldap_search_agg, {
        "ldap_search_count": F.lit(0).cast("long"),
        "ldap_total_results": F.lit(0).cast("long"),
    })

    # Chuẩn hóa tên dịch vụ cho ICMP và NetBIOS-NS (UDP/137) trước khi xuống tầng Gold
    proto_lower = F.lower(F.coalesce(F.col("proto"), F.lit("")))
    service_normalized = (
        F.when(proto_lower.isin("icmp", "icmpv6"), F.lit("icmp"))
        .when((proto_lower == "udp") & (F.col("`id.resp_p`") == 137), F.lit("nbns"))
        .otherwise(F.col("service_clean"))
    )

    return df.select(
        "event_time",
        "uid",
        F.col("`id.orig_h`").alias("orig_h"),
        F.col("`id.resp_h`").alias("resp_h"),
        F.col("`id.orig_p`").alias("orig_p"),
        F.col("`id.resp_p`").alias("resp_p"),
        "proto",
        service_normalized.alias("service"),
        F.col("duration_clean").alias("duration"),
        "first_pkt_ts",
        "last_pkt_ts",
        "obs_duration",
        F.col("orig_ip_bytes_clean").alias("orig_ip_bytes"),
        F.col("resp_ip_bytes_clean").alias("resp_ip_bytes"),
        "total_ip_bytes",
        F.col("orig_bytes_clean").alias("orig_bytes"),
        F.col("resp_bytes_clean").alias("resp_bytes"),
        "zeek_total_bytes",
        "total_payload_bytes",
        "zeek_vs_payload_gap",
        F.col("orig_pkts_clean").alias("orig_pkts"),
        F.col("resp_pkts_clean").alias("resp_pkts"),
        F.col("missed_bytes_clean").alias("missed_bytes"),
        "conn_state",
        "is_conn_failed",
        "fwd_pkt_len_mean",
        "bwd_pkt_len_mean",
        "down_up_ratio",
        "orig_to_resp_pkt_ratio",
        "flow_byts_s",
        "flow_pkts_s",
        "syn_flag_cnt",
        "fin_flag_cnt",
        "rst_flag_cnt",
        "ack_flag_cnt",
        "psh_flag_cnt",
        "urg_flag_cnt",
        # Nhóm thống kê vi mô gói tin (flow_stats)
        "pkt_len_min",
        "pkt_len_max",
        "pkt_len_mean",
        "pkt_len_std",
        "iat_min",
        "iat_max",
        "iat_mean",
        "iat_std",
        "init_fwd_win_bytes",
        "init_bwd_win_bytes",
        "fwd_header_bytes",
        "bwd_header_bytes",
        # Nhóm telemetry vật lý & phát hiện bất thường DQ/capture
        "fwd_ip_bytes",
        "bwd_ip_bytes",
        "fwd_payload_bytes",
        "bwd_payload_bytes",
        "neg_iat_count",
        "orig_syn_count",
        "resp_synack_count",
        "orig_isn_change_count",
        "resp_isn_change_count",
        "synack_before_syn_count",
        "max_synack_lead_us",
        "gt_1500_pkt_count",
        "dup_pkt_count",
        "dup_data_pkt_count",
        "orig_psh_pkts",
        "resp_psh_pkts",
        "orig_urg_pkts",
        "resp_urg_pkts",
        "null_pkt_count",
        "xmas_pkt_count",
        "is_seq_inflated",
        "is_isn_reset_anomaly",
        "is_synack_reorder_anomaly",
        "is_neg_iat_anomaly",
        "is_dup_pkt_anomaly",
        "is_mtu_exceeded",
        "is_duration_truncated",
        "is_start_time_shifted",
        "is_null_or_xmas_scan",
        "is_dq_anomaly",
        # Nhóm giao thức Core L7
        "dns_query_count",
        "is_dns_error",
        "dns_max_query_len",
        "http_req_count",
        "is_http_error",
        "http_max_uri_len",
        "is_obsolete_tls",
        "ssl_has_sni",
        "is_ssl_cert_invalid",
        "file_transfer_count",
        "file_total_bytes",
        "file_has_executable",
        "weird_event_count",
        "weird_has_notice",
        "ftp_cmd_count",
        "is_ftp_error",
        "ftp_has_login",
        "ssh_session_count",
        "ssh_auth_attempts",
        "is_ssh_auth_failed",
        # Nhóm giao thức nội bộ doanh nghiệp (Enterprise AD)
        "smb_file_ops_count",
        "smb_total_file_bytes",
        "smb_has_modify_op",
        "smb_mapping_count",
        "smb_has_admin_share",
        "dcerpc_call_count",
        "krb_req_count",
        "is_krb_failed",
        "ntlm_auth_count",
        "is_ntlm_failed",
        "ldap_msg_count",
        "is_ldap_error",
        "ldap_search_count",
        "ldap_total_results",
    )
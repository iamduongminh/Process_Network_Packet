import pyspark.sql.functions as F
from pyspark.sql import DataFrame
from pyspark.sql.window import Window


def build_flow_features(df_silver: DataFrame) -> DataFrame:
    """
    Trích xuất vector đặc trưng cấp độ luồng (Flow-Level Feature Store: gold.flow_features).
    Mọi đặc trưng lưu lượng chính dùng IP bytes vật lý (orig_ip_bytes, resp_ip_bytes, total_ip_bytes)
    để tránh méo phân phối do nhảy seq TCP trong orig_bytes/resp_bytes của Zeek.
    """
    orig_ip_bytes = F.coalesce(F.col("orig_ip_bytes"), F.lit(0)).cast("double")
    resp_ip_bytes = F.coalesce(F.col("resp_ip_bytes"), F.lit(0)).cast("double")
    total_payload_bytes = F.coalesce(F.col("total_payload_bytes"), F.lit(0)).cast("double")
    orig_pkts = F.coalesce(F.col("orig_pkts"), F.lit(0)).cast("double")
    resp_pkts = F.coalesce(F.col("resp_pkts"), F.lit(0)).cast("double")
    missed_bytes = F.coalesce(F.col("missed_bytes"), F.lit(0)).cast("double")
    duration = F.greatest(F.coalesce(F.col("duration"), F.lit(0.0)).cast("double"), F.lit(0.0))
    obs_duration = F.greatest(F.coalesce(F.col("obs_duration"), F.lit(0.0)).cast("double"), F.lit(0.0))

    pkt_len_mean = F.coalesce(F.col("pkt_len_mean"), F.lit(0.0)).cast("double")
    pkt_len_std = F.coalesce(F.col("pkt_len_std"), F.lit(0.0)).cast("double")
    iat_mean = F.coalesce(F.col("iat_mean"), F.lit(0.0)).cast("double")
    iat_std = F.coalesce(F.col("iat_std"), F.lit(0.0)).cast("double")

    total_ip_bytes = orig_ip_bytes + resp_ip_bytes
    total_pkts = orig_pkts + resp_pkts
    safe_duration = F.greatest(duration, F.lit(1e-6))

    # Cửa sổ trượt 60 giây theo IP nguồn để bắt hành vi quét cổng / tấn công vét cạn
    w_host_60s = (
        Window.partitionBy("orig_h")
        .orderBy(F.col("event_time").cast("long"))
        .rangeBetween(-60, 0)
    )

    l7_depth = (
        F.when(F.coalesce(F.col("dns_query_count"), F.lit(0)) > 0, 1).otherwise(0)
        + F.when(F.coalesce(F.col("http_req_count"), F.lit(0)) > 0, 1).otherwise(0)
        + F.when(F.coalesce(F.col("ssl_has_sni"), F.lit(0)) > 0, 1).otherwise(0)
        + F.when(F.coalesce(F.col("file_transfer_count"), F.lit(0)) > 0, 1).otherwise(0)
        + F.when(F.coalesce(F.col("ftp_cmd_count"), F.lit(0)) > 0, 1).otherwise(0)
        + F.when(F.coalesce(F.col("ssh_session_count"), F.lit(0)) > 0, 1).otherwise(0)
        + F.when(F.coalesce(F.col("smb_file_ops_count"), F.lit(0)) > 0, 1).otherwise(0)
        + F.when(F.coalesce(F.col("smb_mapping_count"), F.lit(0)) > 0, 1).otherwise(0)
        + F.when(F.coalesce(F.col("dcerpc_call_count"), F.lit(0)) > 0, 1).otherwise(0)
        + F.when(F.coalesce(F.col("krb_req_count"), F.lit(0)) > 0, 1).otherwise(0)
        + F.when(F.coalesce(F.col("ntlm_auth_count"), F.lit(0)) > 0, 1).otherwise(0)
        + F.when(F.coalesce(F.col("ldap_msg_count"), F.lit(0)) > 0, 1).otherwise(0)
    )

    l7_errors = (
        F.coalesce(F.col("is_dns_error"), F.lit(0))
        + F.coalesce(F.col("is_http_error"), F.lit(0))
        + F.coalesce(F.col("is_ssl_cert_invalid"), F.lit(0))
        + F.coalesce(F.col("is_ftp_error"), F.lit(0))
        + F.coalesce(F.col("is_ssh_auth_failed"), F.lit(0))
        + F.coalesce(F.col("is_krb_failed"), F.lit(0))
        + F.coalesce(F.col("is_ntlm_failed"), F.lit(0))
        + F.coalesce(F.col("is_ldap_error"), F.lit(0))
    )

    df_features = (
        df_silver
        # 1. Đặc trưng tỷ lệ & hình thái luồng (theo IP bytes vật lý)
        .withColumn("feat_total_ip_bytes", total_ip_bytes)
        .withColumn("feat_total_pkts", total_pkts)
        .withColumn("feat_byte_asymmetry_ratio", (orig_ip_bytes - resp_ip_bytes) / (total_ip_bytes + F.lit(1.0)))
        .withColumn("feat_pkt_asymmetry_ratio", (orig_pkts - resp_pkts) / (total_pkts + F.lit(1.0)))
        .withColumn("feat_orig_to_resp_byte_ratio", orig_ip_bytes / (resp_ip_bytes + F.lit(1.0)))
        .withColumn("feat_orig_to_resp_pkt_ratio", orig_pkts / (resp_pkts + F.lit(1.0)))
        .withColumn("feat_orig_bytes_per_pkt", orig_ip_bytes / (orig_pkts + F.lit(1.0)))
        .withColumn("feat_resp_bytes_per_pkt", resp_ip_bytes / (resp_pkts + F.lit(1.0)))
        .withColumn("feat_payload_to_ip_ratio", total_payload_bytes / (total_ip_bytes + F.lit(1.0)))
        .withColumn("feat_missed_bytes_ratio", missed_bytes / (total_ip_bytes + F.lit(1.0)))
        # 2. Biến đổi Log-scale & hệ số biến thiên vi mô gói tin
        .withColumn("feat_log_duration", F.log1p(duration))
        .withColumn("feat_log_obs_duration", F.log1p(obs_duration))
        .withColumn("feat_log_orig_ip_bytes", F.log1p(F.greatest(orig_ip_bytes, F.lit(0.0))))
        .withColumn("feat_log_resp_ip_bytes", F.log1p(F.greatest(resp_ip_bytes, F.lit(0.0))))
        .withColumn("feat_log_orig_pkts", F.log1p(F.greatest(orig_pkts, F.lit(0.0))))
        .withColumn("feat_log_resp_pkts", F.log1p(F.greatest(resp_pkts, F.lit(0.0))))
        .withColumn("feat_pkt_len_cv", pkt_len_std / (pkt_len_mean + F.lit(1.0)))
        .withColumn("feat_iat_cv", iat_std / (iat_mean + F.lit(1e-6)))
        # 3. Tốc độ & thông lượng
        .withColumn("feat_orig_ip_byte_rate", orig_ip_bytes / safe_duration)
        .withColumn("feat_resp_ip_byte_rate", resp_ip_bytes / safe_duration)
        .withColumn("feat_total_pkt_rate", total_pkts / safe_duration)
        # 4. Mã hóa hành vi giao thức L4 & L7
        .withColumn("feat_is_tcp", F.when(F.col("proto") == "tcp", 1).otherwise(0))
        .withColumn("feat_is_udp", F.when(F.col("proto") == "udp", 1).otherwise(0))
        .withColumn("feat_is_icmp", F.when(F.col("proto") == "icmp", 1).otherwise(0))
        .withColumn("feat_is_conn_failed", F.coalesce(F.col("is_conn_failed"), F.lit(0)))
        .withColumn("feat_is_established_sf", F.when(F.col("conn_state") == "SF", 1).otherwise(0))
        .withColumn("feat_is_privileged_resp_port", F.when(F.col("resp_p") < 1024, 1).otherwise(0))
        .withColumn("feat_is_ephemeral_orig_port", F.when(F.col("orig_p") >= 49152, 1).otherwise(0))
        .withColumn("feat_is_null_or_xmas_scan", F.coalesce(F.col("is_null_or_xmas_scan"), F.lit(0)))
        .withColumn("feat_has_dq_anomaly", F.coalesce(F.col("is_dq_anomaly"), F.lit(0)))
        .withColumn("feat_l7_active_protocols", l7_depth)
        .withColumn("feat_l7_total_errors", l7_errors)
        # 5. Đặc trưng ngữ cảnh trượt 60s trên từng IP nguồn
        .withColumn("feat_src_flows_60s", F.count("uid").over(w_host_60s))
        .withColumn("feat_src_unique_dst_ports_60s", F.size(F.collect_set("resp_p").over(w_host_60s)))
        .withColumn("feat_src_unique_dst_ips_60s", F.size(F.collect_set("resp_h").over(w_host_60s)))
        .withColumn(
            "feat_src_failed_conn_ratio_60s",
            F.avg(F.coalesce(F.col("is_conn_failed"), F.lit(0)).cast("double")).over(w_host_60s),
        )
        .withColumn("feat_src_total_ip_bytes_60s", F.sum(total_ip_bytes).over(w_host_60s))
    )

    feature_cols = [c for c in df_features.columns if c.startswith("feat_")]
    base_stat_and_l7_cols = [
        # L3/L4 physical bytes, audit bytes, rates & TCP flags
        "orig_ip_bytes", "resp_ip_bytes", "total_ip_bytes",
        "zeek_total_bytes", "zeek_vs_payload_gap", "obs_duration",
        "fwd_pkt_len_mean", "bwd_pkt_len_mean", "down_up_ratio",
        "orig_to_resp_pkt_ratio", "flow_byts_s", "flow_pkts_s",
        "syn_flag_cnt", "fin_flag_cnt", "rst_flag_cnt", "ack_flag_cnt",
        "psh_flag_cnt", "urg_flag_cnt",
        "orig_psh_pkts", "resp_psh_pkts", "orig_urg_pkts", "resp_urg_pkts",
        "null_pkt_count", "xmas_pkt_count",
        # FlowStats packet micro-statistics
        "pkt_len_min", "pkt_len_max", "pkt_len_mean", "pkt_len_std",
        "iat_min", "iat_max", "iat_mean", "iat_std",
        "init_fwd_win_bytes", "init_bwd_win_bytes",
        "fwd_header_bytes", "bwd_header_bytes",
        "fwd_ip_bytes", "bwd_ip_bytes", "fwd_payload_bytes", "bwd_payload_bytes",
        # Capture / Zeek DQ telemetry & flags
        "neg_iat_count", "orig_syn_count", "resp_synack_count",
        "orig_isn_change_count", "resp_isn_change_count",
        "synack_before_syn_count", "max_synack_lead_us",
        "gt_1500_pkt_count", "dup_pkt_count", "dup_data_pkt_count",
        "is_seq_inflated", "is_isn_reset_anomaly", "is_synack_reorder_anomaly",
        "is_neg_iat_anomaly", "is_dup_pkt_anomaly", "is_mtu_exceeded",
        "is_duration_truncated", "is_start_time_shifted",
        # Core L7
        "dns_query_count", "is_dns_error", "dns_max_query_len",
        "http_req_count", "is_http_error", "http_max_uri_len",
        "is_obsolete_tls", "ssl_has_sni", "is_ssl_cert_invalid",
        "file_transfer_count", "file_total_bytes", "file_has_executable",
        "weird_event_count", "weird_has_notice",
        "ftp_cmd_count", "is_ftp_error", "ftp_has_login",
        "ssh_session_count", "ssh_auth_attempts", "is_ssh_auth_failed",
        # Enterprise L7
        "smb_file_ops_count", "smb_total_file_bytes", "smb_has_modify_op",
        "smb_mapping_count", "smb_has_admin_share",
        "dcerpc_call_count",
        "krb_req_count", "is_krb_failed",
        "ntlm_auth_count", "is_ntlm_failed",
        "ldap_msg_count", "is_ldap_error",
        "ldap_search_count", "ldap_total_results",
    ]
    existing_extra_cols = [c for c in base_stat_and_l7_cols if c in df_features.columns]

    select_cols = (
        ["uid", "event_time", "orig_p", "resp_p"]
        + feature_cols
        + existing_extra_cols
        + ["capture_source", "batch_id", "pipeline_version"]
    )
    return df_features.select(*select_cols)


def build_window_features(df_silver: DataFrame, window_duration: str = "1 minute") -> DataFrame:
    """
    Trích xuất đặc trưng tổng hợp theo cửa sổ thời gian & IP nguồn (Window-Level Feature Store: gold.window_metrics),
    bao gồm Shannon Entropy của cổng đích, lưu lượng IP vật lý, đối chiếu Zeek bytes và bộ đếm DQ/scan anomalies.
    """
    df_with_win = df_silver.withColumn("time_window", F.window("event_time", window_duration))

    port_counts = (
        df_with_win.groupBy("time_window", "orig_h", "resp_p")
        .agg(F.count("uid").alias("port_flow_cnt"))
    )
    w_win_host = Window.partitionBy("time_window", "orig_h")
    port_entropy_df = (
        port_counts
        .withColumn("total_host_flows", F.sum("port_flow_cnt").over(w_win_host))
        .withColumn("p_port", F.col("port_flow_cnt") / F.col("total_host_flows"))
        .groupBy("time_window", "orig_h")
        .agg(
            (-F.sum(F.col("p_port") * F.log2(F.col("p_port")))).alias("win_dst_port_entropy")
        )
    )

    agg_df = (
        df_with_win.groupBy("time_window", "orig_h")
        .agg(
            F.count("uid").alias("win_flow_count"),
            F.countDistinct("resp_h").alias("win_unique_dst_ips"),
            F.countDistinct("resp_p").alias("win_unique_dst_ports"),
            F.sum(F.coalesce(F.col("orig_ip_bytes"), F.lit(0))).alias("win_total_orig_ip_bytes"),
            F.sum(F.coalesce(F.col("resp_ip_bytes"), F.lit(0))).alias("win_total_resp_ip_bytes"),
            F.sum(F.coalesce(F.col("total_ip_bytes"), F.lit(0))).alias("win_total_ip_bytes"),
            F.sum(F.coalesce(F.col("total_payload_bytes"), F.lit(0))).alias("win_total_payload_bytes"),
            F.sum(F.coalesce(F.col("zeek_total_bytes"), F.lit(0))).alias("win_total_zeek_bytes"),
            F.sum(F.coalesce(F.col("orig_pkts"), F.lit(0))).alias("win_total_orig_pkts"),
            F.sum(F.coalesce(F.col("resp_pkts"), F.lit(0))).alias("win_total_resp_pkts"),
            F.avg(F.coalesce(F.col("duration"), F.lit(0.0))).alias("win_avg_duration"),
            F.stddev_pop(F.coalesce(F.col("duration"), F.lit(0.0))).alias("win_std_duration"),
            F.sum(F.coalesce(F.col("is_conn_failed"), F.lit(0))).alias("win_failed_conn_count"),
            F.avg(F.coalesce(F.col("is_conn_failed"), F.lit(0)).cast("double")).alias("win_failed_conn_ratio"),
            # DQ & attack-scan rollups
            F.sum(F.coalesce(F.col("is_seq_inflated"), F.lit(0))).alias("win_seq_inflated_flows"),
            F.sum(F.coalesce(F.col("is_isn_reset_anomaly"), F.lit(0))).alias("win_isn_reset_flows"),
            F.sum(F.coalesce(F.col("is_synack_reorder_anomaly"), F.lit(0))).alias("win_synack_reorder_flows"),
            F.sum(F.coalesce(F.col("is_neg_iat_anomaly"), F.lit(0))).alias("win_neg_iat_flows"),
            F.sum(F.coalesce(F.col("is_dup_pkt_anomaly"), F.lit(0))).alias("win_dup_pkt_flows"),
            F.sum(F.coalesce(F.col("is_mtu_exceeded"), F.lit(0))).alias("win_mtu_exceeded_flows"),
            F.sum(F.coalesce(F.col("is_duration_truncated"), F.lit(0))).alias("win_duration_trunc_flows"),
            F.sum(F.coalesce(F.col("is_null_or_xmas_scan"), F.lit(0))).alias("win_null_or_xmas_flows"),
            F.sum(F.coalesce(F.col("is_dq_anomaly"), F.lit(0))).alias("win_dq_anomaly_flows"),
            # L7 Core & Enterprise
            F.sum(F.coalesce(F.col("dns_query_count"), F.lit(0))).alias("win_dns_queries"),
            F.sum(F.coalesce(F.col("is_dns_error"), F.lit(0))).alias("win_dns_errors"),
            F.sum(F.coalesce(F.col("http_req_count"), F.lit(0))).alias("win_http_reqs"),
            F.sum(F.coalesce(F.col("is_http_error"), F.lit(0))).alias("win_http_errors"),
            F.sum(F.coalesce(F.col("weird_event_count"), F.lit(0))).alias("win_weird_events"),
            F.sum(F.coalesce(F.col("file_transfer_count"), F.lit(0))).alias("win_file_transfers"),
            F.sum(F.coalesce(F.col("ftp_cmd_count"), F.lit(0)) + F.coalesce(F.col("ssh_session_count"), F.lit(0))).alias("win_ftp_ssh_events"),
            F.sum(
                F.coalesce(F.col("is_krb_failed"), F.lit(0))
                + F.coalesce(F.col("is_ntlm_failed"), F.lit(0))
                + F.coalesce(F.col("is_ssh_auth_failed"), F.lit(0))
                + F.coalesce(F.col("is_ftp_error"), F.lit(0))
                + F.coalesce(F.col("is_ldap_error"), F.lit(0))
            ).alias("win_auth_failures"),
            F.sum(
                F.coalesce(F.col("smb_file_ops_count"), F.lit(0))
                + F.coalesce(F.col("smb_mapping_count"), F.lit(0))
                + F.coalesce(F.col("dcerpc_call_count"), F.lit(0))
                + F.coalesce(F.col("ldap_msg_count"), F.lit(0))
            ).alias("win_enterprise_events"),
        )
    )

    return (
        agg_df.join(port_entropy_df, on=["time_window", "orig_h"], how="left")
        .select(
            F.col("time_window.start").alias("window_start"),
            F.col("time_window.end").alias("window_end"),
            F.col("orig_h"),
            F.col("win_flow_count"),
            F.col("win_unique_dst_ips"),
            F.col("win_unique_dst_ports"),
            F.coalesce(F.col("win_dst_port_entropy"), F.lit(0.0)).alias("win_dst_port_entropy"),
            F.col("win_total_orig_ip_bytes"),
            F.col("win_total_resp_ip_bytes"),
            F.col("win_total_ip_bytes"),
            F.col("win_total_payload_bytes"),
            F.col("win_total_zeek_bytes"),
            F.col("win_total_orig_pkts"),
            F.col("win_total_resp_pkts"),
            F.col("win_avg_duration"),
            F.coalesce(F.col("win_std_duration"), F.lit(0.0)).alias("win_std_duration"),
            F.col("win_failed_conn_count"),
            F.col("win_failed_conn_ratio"),
            F.col("win_seq_inflated_flows"),
            F.col("win_isn_reset_flows"),
            F.col("win_synack_reorder_flows"),
            F.col("win_neg_iat_flows"),
            F.col("win_dup_pkt_flows"),
            F.col("win_mtu_exceeded_flows"),
            F.col("win_duration_trunc_flows"),
            F.col("win_null_or_xmas_flows"),
            F.col("win_dq_anomaly_flows"),
            F.col("win_dns_queries"),
            F.col("win_dns_errors"),
            F.col("win_http_reqs"),
            F.col("win_http_errors"),
            F.col("win_weird_events"),
            F.col("win_file_transfers"),
            F.col("win_ftp_ssh_events"),
            F.col("win_auth_failures"),
            F.col("win_enterprise_events"),
        )
    )
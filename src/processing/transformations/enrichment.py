import pyspark.sql.functions as F

def run(logs: dict):
    df_conn = logs["conn"]

    # 1. Thống kê vi mô gói tin (1-1 với uid)
    stats_agg = logs["flow_stats"].groupBy("uid").agg(
        F.first("pkt_len_min").alias("pkt_len_min"),
        F.first("pkt_len_max").alias("pkt_len_max"),
        F.first("pkt_len_mean").alias("pkt_len_mean"),
        F.first("pkt_len_std").alias("pkt_len_std"),
        F.first("iat_min").alias("iat_min"),
        F.first("iat_max").alias("iat_max"),
        F.first("iat_mean").alias("iat_mean"),
        F.first("iat_std").alias("iat_std"),
        F.first("init_fwd_win_bytes").alias("init_fwd_win_bytes"),
        F.first("init_bwd_win_bytes").alias("init_bwd_win_bytes"),
        F.first("fwd_header_bytes").alias("fwd_header_bytes"),
        F.first("bwd_header_bytes").alias("bwd_header_bytes"),
    )

    # 2. Giao thức Internet (DNS, HTTP, SSL)
    dns_agg = logs["dns"].groupBy("uid").agg(
        F.count("*").alias("dns_query_count"),
        F.max(F.when(F.col("rcode_name").isNotNull() & (F.col("rcode_name") != "NOERROR"), 1).otherwise(0)).alias("is_dns_error"),
        F.max(F.coalesce(F.length("query"), F.lit(0))).alias("dns_max_query_len")
    )

    http_agg = logs["http"].groupBy("uid").agg(
        F.count("*").alias("http_req_count"),
        F.max(F.when(F.col("status_code") >= 400, 1).otherwise(0)).alias("is_http_error"),
        F.max(F.coalesce(F.length("uri"), F.lit(0))).alias("http_max_uri_len")
    )

    ssl_agg = logs["ssl"].groupBy("uid").agg(
        F.max(F.when(F.col("version").isin("TLSv1.0", "TLSv1.1", "SSLv3"), 1).otherwise(0)).alias("is_obsolete_tls"),
        F.max(F.when(F.col("server_name").isNotNull(), 1).otherwise(0)).alias("ssl_has_sni"),
        F.max(F.when(F.col("validation_status").isNotNull() & (F.col("validation_status") != "ok"), 1).otherwise(0)).alias("is_ssl_cert_invalid")
    )

    # 3. Giao thức nội bộ doanh nghiệp (SMB, Kerberos, NTLM)
    smb_agg = logs["smb_files"].groupBy("uid").agg(
        F.count("*").alias("smb_file_ops_count"),
        F.sum(F.coalesce(F.col("size"), F.lit(0))).alias("smb_total_file_bytes"),
        F.max(F.when(F.col("action").isin("SMB::FILE_DELETE", "SMB::FILE_RENAME"), 1).otherwise(0)).alias("smb_has_modify_op")
    )

    krb_agg = logs["kerberos"].groupBy("uid").agg(
        F.count("*").alias("krb_req_count"),
        F.max(F.when(F.col("success") == False, 1).otherwise(0)).alias("is_krb_failed")
    )

    ntlm_agg = logs["ntlm"].groupBy("uid").agg(
        F.count("*").alias("ntlm_auth_count"),
        F.max(F.when(F.col("success") == False, 1).otherwise(0)).alias("is_ntlm_failed")
    )

    # 4. Left Join toàn bộ vào conn
    df_joined = (
        df_conn
        .join(stats_agg, "uid", "left")
        .join(dns_agg, "uid", "left")
        .join(http_agg, "uid", "left")
        .join(ssl_agg, "uid", "left")
        .join(smb_agg, "uid", "left")
        .join(krb_agg, "uid", "left")
        .join(ntlm_agg, "uid", "left")
    )

    return df_joined.select(
        "event_time", "uid",
        F.col("`id.orig_h`").alias("orig_h"),
        F.col("`id.resp_h`").alias("resp_h"),
        F.col("`id.orig_p`").alias("orig_p"),
        F.col("`id.resp_p`").alias("resp_p"),
        "proto",
        F.col("service_clean").alias("service"),
        F.col("duration_clean").alias("duration"),
        F.col("orig_bytes_clean").alias("orig_bytes"),
        F.col("resp_bytes_clean").alias("resp_bytes"),
        F.col("orig_pkts_clean").alias("orig_pkts"),
        F.col("resp_pkts_clean").alias("resp_pkts"),
        F.col("missed_bytes_clean").alias("missed_bytes"),
        "conn_state", "is_conn_failed",
        "fwd_pkt_len_mean", "bwd_pkt_len_mean", "down_up_ratio",
        "orig_to_resp_pkt_ratio", "flow_byts_s", "flow_pkts_s",
        "syn_flag_cnt", "fin_flag_cnt", "rst_flag_cnt", "ack_flag_cnt",
        "psh_flag_cnt", "urg_flag_cnt",
        # Nhóm thống kê vi mô gói tin
        F.coalesce(F.col("pkt_len_min"), F.lit(0)).alias("pkt_len_min"),
        F.coalesce(F.col("pkt_len_max"), F.lit(0)).alias("pkt_len_max"),
        F.coalesce(F.col("pkt_len_mean"), F.lit(0.0)).alias("pkt_len_mean"),
        F.coalesce(F.col("pkt_len_std"), F.lit(0.0)).alias("pkt_len_std"),
        F.coalesce(F.col("iat_min"), F.lit(0.0)).alias("iat_min"),
        F.coalesce(F.col("iat_max"), F.lit(0.0)).alias("iat_max"),
        F.coalesce(F.col("iat_mean"), F.lit(0.0)).alias("iat_mean"),
        F.coalesce(F.col("iat_std"), F.lit(0.0)).alias("iat_std"),
        F.coalesce(F.col("init_fwd_win_bytes"), F.lit(-1)).alias("init_fwd_win_bytes"),
        F.coalesce(F.col("init_bwd_win_bytes"), F.lit(-1)).alias("init_bwd_win_bytes"),
        F.coalesce(F.col("fwd_header_bytes"), F.lit(0)).alias("fwd_header_bytes"),
        F.coalesce(F.col("bwd_header_bytes"), F.lit(0)).alias("bwd_header_bytes"),
        # Nhóm giao thức Internet
        F.coalesce(F.col("dns_query_count"), F.lit(0)).alias("dns_query_count"),
        F.coalesce(F.col("is_dns_error"), F.lit(0)).alias("is_dns_error"),
        F.coalesce(F.col("dns_max_query_len"), F.lit(0)).alias("dns_max_query_len"),
        F.coalesce(F.col("http_req_count"), F.lit(0)).alias("http_req_count"),
        F.coalesce(F.col("is_http_error"), F.lit(0)).alias("is_http_error"),
        F.coalesce(F.col("http_max_uri_len"), F.lit(0)).alias("http_max_uri_len"),
        F.coalesce(F.col("is_obsolete_tls"), F.lit(0)).alias("is_obsolete_tls"),
        F.coalesce(F.col("ssl_has_sni"), F.lit(0)).alias("ssl_has_sni"),
        F.coalesce(F.col("is_ssl_cert_invalid"), F.lit(0)).alias("is_ssl_cert_invalid"),
        # Nhóm giao thức nội bộ
        F.coalesce(F.col("smb_file_ops_count"), F.lit(0)).alias("smb_file_ops_count"),
        F.coalesce(F.col("smb_total_file_bytes"), F.lit(0)).alias("smb_total_file_bytes"),
        F.coalesce(F.col("smb_has_modify_op"), F.lit(0)).alias("smb_has_modify_op"),
        F.coalesce(F.col("krb_req_count"), F.lit(0)).alias("krb_req_count"),
        F.coalesce(F.col("is_krb_failed"), F.lit(0)).alias("is_krb_failed"),
        F.coalesce(F.col("ntlm_auth_count"), F.lit(0)).alias("ntlm_auth_count"),
        F.coalesce(F.col("is_ntlm_failed"), F.lit(0)).alias("is_ntlm_failed"),
    )
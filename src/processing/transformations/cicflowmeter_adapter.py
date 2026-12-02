import pyspark.sql.functions as F
from pyspark.sql import DataFrame, SparkSession
from pyspark.sql.types import DoubleType, IntegerType, LongType, StringType
from pyspark.sql.window import Window

# Ánh xạ tên cột chuẩn của CICFlowMeter (hỗ trợ cả tên đầy đủ và viết tắt)
COLUMN_ALIASES = {
    "Flow ID": "flow_id",
    "Source IP": "orig_h",
    "Src IP": "orig_h",
    "Source Port": "orig_p",
    "Src Port": "orig_p",
    "Destination IP": "resp_h",
    "Dst IP": "resp_h",
    "Destination Port": "resp_p",
    "Dst Port": "resp_p",
    "Protocol": "protocol_num",
    "Timestamp": "raw_timestamp",
    "Flow Duration": "flow_duration_us",
    "Total Fwd Packets": "orig_pkts",
    "Tot Fwd Pkts": "orig_pkts",
    "Total Backward Packets": "resp_pkts",
    "Tot Bwd Pkts": "resp_pkts",
    "Total Length of Fwd Packets": "orig_bytes",
    "TotLen Fwd Pkts": "orig_bytes",
    "Total Length of Bwd Packets": "resp_bytes",
    "TotLen Bwd Pkts": "resp_bytes",
    "Fwd Packet Length Mean": "fwd_pkt_len_mean",
    "Fwd Pkt Len Mean": "fwd_pkt_len_mean",
    "Bwd Packet Length Mean": "bwd_pkt_len_mean",
    "Bwd Pkt Len Mean": "bwd_pkt_len_mean",
    "Flow Bytes/s": "flow_byts_s",
    "Flow Byts/s": "flow_byts_s",
    "Flow Packets/s": "flow_pkts_s",
    "Flow Pkts/s": "flow_pkts_s",
    "Flow IAT Mean": "iat_mean_us",
    "Flow IAT Std": "iat_std_us",
    "Flow IAT Max": "iat_max_us",
    "Flow IAT Min": "iat_min_us",
    "Fwd Header Length": "fwd_header_bytes",
    "Fwd Header Len": "fwd_header_bytes",
    "Bwd Header Length": "bwd_header_bytes",
    "Bwd Header Len": "bwd_header_bytes",
    "Min Packet Length": "pkt_len_min",
    "Pkt Len Min": "pkt_len_min",
    "Max Packet Length": "pkt_len_max",
    "Pkt Len Max": "pkt_len_max",
    "Packet Length Mean": "pkt_len_mean",
    "Pkt Len Mean": "pkt_len_mean",
    "Packet Length Std": "pkt_len_std",
    "Pkt Len Std": "pkt_len_std",
    "FIN Flag Count": "fin_flag_cnt",
    "FIN Flag Cnt": "fin_flag_cnt",
    "SYN Flag Count": "syn_flag_cnt",
    "SYN Flag Cnt": "syn_flag_cnt",
    "RST Flag Count": "rst_flag_cnt",
    "RST Flag Cnt": "rst_flag_cnt",
    "PSH Flag Count": "psh_flag_cnt",
    "PSH Flag Cnt": "psh_flag_cnt",
    "ACK Flag Count": "ack_flag_cnt",
    "ACK Flag Cnt": "ack_flag_cnt",
    "URG Flag Count": "urg_flag_cnt",
    "URG Flag Cnt": "urg_flag_cnt",
    "Down/Up Ratio": "down_up_ratio",
    "Init_Win_bytes_forward": "init_fwd_win_bytes",
    "Init Fwd Win Byts": "init_fwd_win_bytes",
    "Init_Win_bytes_backward": "init_bwd_win_bytes",
    "Init Bwd Win Byts": "init_bwd_win_bytes",
    "Label": "raw_label",
}


def _safe_num(df: DataFrame, col_name: str, target_type, default_val=0):
    """Làm sạch chuỗi Infinity/NaN/rỗng trước khi ép kiểu số."""
    if col_name not in df.columns:
        return F.lit(default_val).cast(target_type)
    cleaned = F.when(
        F.upper(F.trim(F.col(col_name).cast(StringType()))).isin("INFINITY", "-INFINITY", "NAN", "NULL", ""),
        None,
    ).otherwise(F.trim(F.col(col_name).cast(StringType())))
    casted = cleaned.cast(target_type)
    return F.coalesce(casted, F.lit(default_val).cast(target_type)) if default_val is not None else casted


def _safe_str(df: DataFrame, col_name: str, default_val=None):
    if col_name not in df.columns:
        return F.lit(default_val).cast(StringType())
    cleaned = F.when(F.trim(F.col(col_name)) == "", None).otherwise(F.trim(F.col(col_name)))
    return F.coalesce(cleaned, F.lit(default_val).cast(StringType())) if default_val is not None else cleaned


def _normalize_attack_category(raw_label_col):
    """Chuẩn hóa nhãn tấn công gốc sang danh mục chuẩn toàn hệ thống."""
    # Khử ký tự gạch ngang lỗi encoding Windows-1252 (\x96, \u2013, \u2014, \ufffd)
    norm = F.upper(
        F.regexp_replace(
            F.regexp_replace(raw_label_col, r"[\x96\u2013\u2014\ufffd]", "-"),
            r"\s+",
            " ",
        )
    )
    return (
        F.when(norm.isNull() | (norm == "") | (norm == "UNLABELED"), F.lit("UNLABELED"))
        .when(norm.isin("BENIGN", "NORMAL"), F.lit("BENIGN"))
        .when(norm.contains("WEB ATTACK") | norm.contains("XSS") | norm.contains("SQL INJECTION"), F.lit("WEB_ATTACK"))
        .when(norm.contains("DOS") | norm.contains("DDOS"), F.lit("DOS_DDOS"))
        .when(norm.contains("PATATOR") | norm.contains("BRUTE FORCE") | norm.contains("BRUTEFORCE"), F.lit("BRUTE_FORCE"))
        .when(norm.contains("PORTSCAN") | norm.contains("PORT SCAN"), F.lit("PORT_SCAN"))
        .when(norm.contains("BOT"), F.lit("BOTNET"))
        .when(norm.contains("INFILTRAT"), F.lit("INFILTRATION"))
        .when(norm.contains("HEARTBLEED"), F.lit("EXPLOIT"))
        .otherwise(F.lit("OTHER_ATTACK"))
    )


def run(
    spark: SparkSession,
    csv_path: str,
    schema_profile: str,
    capture_source: str,
) -> DataFrame:
    # Đọc với ISO-8859-1 để tránh lỗi ký tự Windows-1252 trong file WebAttacks ngày thứ Năm
    raw_df = (
        spark.read
        .option("header", "true")
        .option("encoding", "ISO-8859-1")
        .option("mode", "PERMISSIVE")
        .csv(csv_path)
    )

    # Khử khoảng trắng tên cột và đổi tên cột trùng lặp (ví dụ Fwd Header Length xuất hiện 2 lần)
    seen = set()
    unique_cols = []
    for idx, c in enumerate(raw_df.columns):
        clean_name = c.strip()
        if clean_name in seen:
            unique_cols.append(f"{clean_name}__dup_{idx}")
        else:
            seen.add(clean_name)
            unique_cols.append(clean_name)

    df = raw_df.toDF(*unique_cols).dropna(how="all")

    # Loại bỏ dòng header lặp lại ở giữa file CSV (nếu có)
    first_col = df.columns[0]
    df = df.filter(F.col(first_col).isNotNull() & (F.trim(F.col(first_col)) != first_col))

    # Ánh xạ sang tên cột chuẩn trung gian
    mapped_exprs = []
    mapped_targets = set()
    for c in df.columns:
        if c in COLUMN_ALIASES and COLUMN_ALIASES[c] not in mapped_targets:
            target = COLUMN_ALIASES[c]
            mapped_exprs.append(F.col(c).alias(target))
            mapped_targets.add(target)

    df = df.select(mapped_exprs)

    # Chuẩn hóa mốc thời gian (hỗ trợ cả 24h HH:mm / HH:mm:ss và 12h AM/PM)
    ts_str = _safe_str(df, "raw_timestamp")
    event_time_expr = F.coalesce(
        F.to_timestamp(ts_str, "d/M/yyyy H:mm:ss"),
        F.to_timestamp(ts_str, "d/M/yyyy H:mm"),
        F.to_timestamp(ts_str, "d/M/yyyy h:mm:ss a"),
        F.to_timestamp(ts_str, "d/M/yyyy h:mm a"),
        F.to_timestamp(ts_str),
    )

    # Chuẩn hóa giao thức từ mã số IANA sang tên chuẩn lowercase giống Zeek
    proto_raw = _safe_str(df, "protocol_num", "unknown")
    proto_expr = (
        F.when(proto_raw == "6", F.lit("tcp"))
        .when(proto_raw == "17", F.lit("udp"))
        .when(proto_raw == "1", F.lit("icmp"))
        .when(proto_raw == "0", F.lit("hopopt"))
        .otherwise(F.lower(proto_raw))
    )

    orig_h_expr = _safe_str(df, "orig_h")
    resp_h_expr = _safe_str(df, "resp_h")
    orig_p_expr = _safe_num(df, "orig_p", LongType(), None)
    resp_p_expr = _safe_num(df, "resp_p", LongType(), None)

    duration_s = _safe_num(df, "flow_duration_us", DoubleType(), 0.0) / F.lit(1_000_000.0)
    orig_bytes = _safe_num(df, "orig_bytes", LongType(), 0)
    resp_bytes = _safe_num(df, "resp_bytes", LongType(), 0)
    orig_pkts = _safe_num(df, "orig_pkts", LongType(), 0)
    resp_pkts = _safe_num(df, "resp_pkts", LongType(), 0)

    syn_cnt = _safe_num(df, "syn_flag_cnt", IntegerType(), 0)
    fin_cnt = _safe_num(df, "fin_flag_cnt", IntegerType(), 0)
    rst_cnt = _safe_num(df, "rst_flag_cnt", IntegerType(), 0)
    ack_cnt = _safe_num(df, "ack_flag_cnt", IntegerType(), 0)
    psh_cnt = _safe_num(df, "psh_flag_cnt", IntegerType(), 0)
    urg_cnt = _safe_num(df, "urg_flag_cnt", IntegerType(), 0)

    # Suy luận trạng thái kết nối tương đương Zeek conn_state từ cờ TCP
    conn_state_expr = (
        F.when((syn_cnt > 0) & (resp_pkts == 0), F.lit("S0"))
        .when(rst_cnt > 0, F.lit("RSTO"))
        .when((fin_cnt > 0) & (resp_pkts > 0), F.lit("SF"))
        .otherwise(F.lit("OTH"))
    )
    is_conn_failed_expr = F.when(conn_state_expr.isin("S0", "REJ", "RSTO", "RSTRH", "SH"), 1).otherwise(0)

    raw_label_cleaned = F.regexp_replace(
        F.regexp_replace(_safe_str(df, "raw_label", "UNLABELED"), r"[\x96\u2013\u2014\ufffd]", "-"),
        r"\s+",
        " ",
    )

    # Sinh uid 24 ký tự bất biến, chống trùng lặp kể cả khi thiếu giây (CIC-IDS2017 PortScan/DoS)
    flow_id_str = _safe_str(df, "flow_id", "")
    uid_hash_cols = [
        flow_id_str,
        F.coalesce(orig_h_expr, F.lit("")),
        F.coalesce(resp_h_expr, F.lit("")),
        F.coalesce(orig_p_expr.cast(StringType()), F.lit("")),
        F.coalesce(resp_p_expr.cast(StringType()), F.lit("")),
        proto_expr,
        F.coalesce(ts_str, F.lit("")),
        _safe_str(df, "flow_duration_us", "0"),
        _safe_str(df, "orig_pkts", "0"),
        _safe_str(df, "resp_pkts", "0"),
        _safe_str(df, "orig_bytes", "0"),
        _safe_str(df, "resp_bytes", "0"),
        _safe_str(df, "iat_mean_us", "0"),
        _safe_str(df, "iat_max_us", "0"),
        _safe_str(df, "iat_min_us", "0"),
        _safe_str(df, "pkt_len_max", "0"),
        _safe_str(df, "init_fwd_win_bytes", "-1"),
        raw_label_cleaned,
    ]
    dup_window = Window.partitionBy(*uid_hash_cols).orderBy(F.monotonically_increasing_id())
    df_with_occ = df.withColumn("_uid_occ", F.row_number().over(dup_window).cast(StringType()))

    uid_expr = F.substring(
        F.sha2(F.concat_ws("|", *uid_hash_cols, F.col("_uid_occ")), 256),
        1,
        24,
    )

    df_silver = (
        df_with_occ.withColumn("event_time", event_time_expr)
        .filter(F.col("event_time").isNotNull())
        .select(
            F.col("event_time"),
            uid_expr.alias("uid"),
            orig_h_expr.alias("orig_h"),
            resp_h_expr.alias("resp_h"),
            orig_p_expr.alias("orig_p"),
            resp_p_expr.alias("resp_p"),
            proto_expr.alias("proto"),
            F.lit("unknown").alias("service"),
            duration_s.alias("duration"),
            orig_bytes.alias("orig_bytes"),
            resp_bytes.alias("resp_bytes"),
            orig_pkts.alias("orig_pkts"),
            resp_pkts.alias("resp_pkts"),
            F.lit(0).cast(LongType()).alias("missed_bytes"),
            conn_state_expr.alias("conn_state"),
            is_conn_failed_expr.alias("is_conn_failed"),
            _safe_num(df, "fwd_pkt_len_mean", DoubleType(), 0.0).alias("fwd_pkt_len_mean"),
            _safe_num(df, "bwd_pkt_len_mean", DoubleType(), 0.0).alias("bwd_pkt_len_mean"),
            _safe_num(df, "down_up_ratio", DoubleType(), 0.0).alias("down_up_ratio"),
            (orig_pkts / (resp_pkts + F.lit(1.0))).alias("orig_to_resp_pkt_ratio"),
            _safe_num(df, "flow_byts_s", DoubleType(), 0.0).alias("flow_byts_s"),
            _safe_num(df, "flow_pkts_s", DoubleType(), 0.0).alias("flow_pkts_s"),
            syn_cnt.alias("syn_flag_cnt"),
            fin_cnt.alias("fin_flag_cnt"),
            rst_cnt.alias("rst_flag_cnt"),
            ack_cnt.alias("ack_flag_cnt"),
            psh_cnt.alias("psh_flag_cnt"),
            urg_cnt.alias("urg_flag_cnt"),
            # Nhóm thống kê vi mô gói tin (quy đổi IAT từ micro-giây sang giây giống Zeek)
            _safe_num(df, "pkt_len_min", LongType(), 0).alias("pkt_len_min"),
            _safe_num(df, "pkt_len_max", LongType(), 0).alias("pkt_len_max"),
            _safe_num(df, "pkt_len_mean", DoubleType(), 0.0).alias("pkt_len_mean"),
            _safe_num(df, "pkt_len_std", DoubleType(), 0.0).alias("pkt_len_std"),
            (_safe_num(df, "iat_min_us", DoubleType(), 0.0) / F.lit(1_000_000.0)).alias("iat_min"),
            (_safe_num(df, "iat_max_us", DoubleType(), 0.0) / F.lit(1_000_000.0)).alias("iat_max"),
            (_safe_num(df, "iat_mean_us", DoubleType(), 0.0) / F.lit(1_000_000.0)).alias("iat_mean"),
            (_safe_num(df, "iat_std_us", DoubleType(), 0.0) / F.lit(1_000_000.0)).alias("iat_std"),
            _safe_num(df, "init_fwd_win_bytes", LongType(), -1).alias("init_fwd_win_bytes"),
            _safe_num(df, "init_bwd_win_bytes", LongType(), -1).alias("init_bwd_win_bytes"),
            _safe_num(df, "fwd_header_bytes", LongType(), 0).alias("fwd_header_bytes"),
            _safe_num(df, "bwd_header_bytes", LongType(), 0).alias("bwd_header_bytes"),
            # Nhóm giao thức L7 (không có trong CICFlowMeter -> điền 0)
            F.lit(0).cast(LongType()).alias("dns_query_count"),
            F.lit(0).cast(IntegerType()).alias("is_dns_error"),
            F.lit(0).cast(IntegerType()).alias("dns_max_query_len"),
            F.lit(0).cast(LongType()).alias("http_req_count"),
            F.lit(0).cast(IntegerType()).alias("is_http_error"),
            F.lit(0).cast(IntegerType()).alias("http_max_uri_len"),
            F.lit(0).cast(IntegerType()).alias("is_obsolete_tls"),
            F.lit(0).cast(IntegerType()).alias("ssl_has_sni"),
            F.lit(0).cast(IntegerType()).alias("is_ssl_cert_invalid"),
            F.lit(0).cast(LongType()).alias("smb_file_ops_count"),
            F.lit(0).cast(LongType()).alias("smb_total_file_bytes"),
            F.lit(0).cast(IntegerType()).alias("smb_has_modify_op"),
            F.lit(0).cast(LongType()).alias("krb_req_count"),
            F.lit(0).cast(IntegerType()).alias("is_krb_failed"),
            F.lit(0).cast(LongType()).alias("ntlm_auth_count"),
            F.lit(0).cast(IntegerType()).alias("is_ntlm_failed"),
            # Metadata nguồn & nhãn chuẩn hóa
            F.lit("cicflowmeter").alias("source_tool"),
            F.lit(schema_profile).alias("schema_profile"),
            raw_label_cleaned.alias("raw_label"),
            _normalize_attack_category(raw_label_cleaned).alias("attack_category"),
            F.lit(capture_source).alias("capture_source"),
        )
    )

    return df_silver
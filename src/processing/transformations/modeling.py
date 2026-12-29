import pyspark.sql.functions as F
from pyspark.sql import DataFrame

PRIVATE_IP_REGEX = r"^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[0-1])\.)"
LOOPBACK_IP_REGEX = r"^(127\.|::1$)"
MULTICAST_IP_REGEX = r"^(22[4-9]\.|23[0-9]\.|255\.255\.255\.255|ff[0-9a-fA-F]{2}:)"
LOCAL_LINK_UNSPEC_REGEX = r"^(fe80:|169\.254\.|0\.0\.0\.0$|::$)"

FACT_FLOWS_COLUMNS = [
    # 1. Primary Key & Foreign Keys (7 cột)
    "uid",
    "time_key",
    "orig_h",
    "resp_h",
    "orig_port_proto_key",
    "resp_port_proto_key",
    "protocol_key",
    # 2. Degenerate Dimensions (4 cột - traffic_direction dùng làm Partition Key phụ)
    "event_time",
    "conn_state",
    "flow_size_category",
    "traffic_direction",
    # 3. L3/L4 Network Measures (21 cột — IP bytes = KPI chính; zeek_total_bytes = đối chiếu seq)
    "duration",
    "obs_duration",
    "orig_ip_bytes",
    "resp_ip_bytes",
    "total_ip_bytes",
    "total_payload_bytes",
    "orig_bytes",
    "resp_bytes",
    "zeek_total_bytes",
    "zeek_vs_payload_gap",
    "missed_bytes",
    "orig_pkts",
    "resp_pkts",
    "total_pkts",
    "is_conn_failed",
    "orig_psh_pkts",
    "resp_psh_pkts",
    "orig_urg_pkts",
    "resp_urg_pkts",
    "null_pkt_count",
    "xmas_pkt_count",
    # 4. Data Quality & Capture Anomaly Telemetry (20 cột)
    "orig_syn_count",
    "resp_synack_count",
    "orig_isn_change_count",
    "resp_isn_change_count",
    "synack_before_syn_count",
    "max_synack_lead_us",
    "neg_iat_count",
    "gt_1500_pkt_count",
    "dup_pkt_count",
    "dup_data_pkt_count",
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
    # 5. Core L7 Application Measures (20 cột)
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
    # 6. Enterprise L7 Application Measures (14 cột)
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
    # 7. Governance & Lineage (6 cột)
    "source_tool",
    "schema_profile",
    "batch_id",
    "pipeline_version",
    "capture_source",
    "capture_day",
]


def build_dimensions(df_silver: DataFrame) -> dict[str, DataFrame]:
    # 1. dim_time (Mức độ hạt: phút)
    dim_time = (
        df_silver
        .select(F.date_trunc("minute", F.col("event_time")).alias("time_key"))
        .filter(F.col("time_key").isNotNull())
        .distinct()
        .withColumn("time_id", F.date_format("time_key", "yyyyMMddHHmm"))
        .withColumn("date", F.to_date("time_key"))
        .withColumn("year", F.year("time_key"))
        .withColumn("month", F.month("time_key"))
        .withColumn("month_name", F.date_format("time_key", "MMMM"))
        .withColumn("day_of_month", F.dayofmonth("time_key"))
        .withColumn("hour", F.hour("time_key"))
        .withColumn("minute", F.minute("time_key"))
        .withColumn("day_of_week", F.date_format("time_key", "EEEE"))
        .withColumn("is_weekend", F.dayofweek("time_key").isin(1, 7))
        .withColumn("hour_bucket", F.format_string("%02d:00 - %02d:59", F.hour("time_key"), F.hour("time_key")))
    )

    # 2. dim_host (Role-Playing Dimension cho cả orig_h và resp_h)
    hosts_union = (
        df_silver.select(F.coalesce(F.col("orig_h"), F.lit("UNKNOWN")).alias("ip_address"))
        .union(df_silver.select(F.coalesce(F.col("resp_h"), F.lit("UNKNOWN")).alias("ip_address")))
        .distinct()
    )
    dim_host = (
        hosts_union
        .withColumn(
            "ip_version",
            F.when(F.col("ip_address") == "UNKNOWN", "Unknown")
            .when(F.col("ip_address").contains(":"), "IPv6")
            .otherwise("IPv4"),
        )
        .withColumn(
            "network_zone",
            F.when(F.col("ip_address") == "UNKNOWN", "Unknown")
            .when(F.col("ip_address").rlike(LOOPBACK_IP_REGEX), "Loopback")
            .when(F.col("ip_address").rlike(MULTICAST_IP_REGEX), "Multicast / Broadcast")
            .when(F.col("ip_address").rlike(PRIVATE_IP_REGEX) | F.col("ip_address").rlike(LOCAL_LINK_UNSPEC_REGEX), "Internal Private")
            .otherwise("External Public"),
        )
        .withColumn(
            "subnet_24",
            F.when(F.col("ip_address") == "UNKNOWN", F.lit("UNKNOWN"))
            .when(F.col("ip_address").contains(":"), F.lit("IPv6_Subnet"))
            .otherwise(F.concat(F.regexp_extract(F.col("ip_address"), r"^(\d+\.\d+\.\d+)\.\d+$", 1), F.lit(".0/24"))),
        )
    )

    # 3. dim_port (Role-Playing Dimension cho cả orig_p và resp_p)
    ports_union = (
        df_silver.select(F.coalesce(F.col("orig_p"), F.lit(-1)).alias("port"), "proto")
        .union(df_silver.select(F.coalesce(F.col("resp_p"), F.lit(-1)).alias("port"), "proto"))
        .filter(F.col("proto").isNotNull())
        .distinct()
    )
    dim_port = (
        ports_union
        .withColumn("port_proto_key", F.concat_ws("_", F.col("port"), F.col("proto")))
        .withColumn(
            "port_category",
            F.when(F.col("port") < 0, "Unknown")
            .when(F.col("port") <= 1023, "Well-Known (0-1023)")
            .when(F.col("port") <= 49151, "Registered (1024-49151)")
            .otherwise("Dynamic/Private (49152-65535)"),
        )
        .withColumn(
            "common_service",
            F.when(F.col("port") < 0, "Unknown")
            .when(F.col("proto").isin("icmp", "icmpv6"), "ICMP Control Message")
            .when(F.col("port") == 21, "FTP")
            .when(F.col("port") == 22, "SSH")
            .when(F.col("port") == 53, "DNS")
            .when((F.col("port") == 80) & (F.col("proto") == "tcp"), "HTTP")
            .when(F.col("port") == 88, "Kerberos")
            .when((F.col("port") == 135) & (F.col("proto").isin("tcp", "udp")), "DCE/RPC Endpoint Mapper")
            .when(F.col("port").isin(389, 636), "LDAP / LDAPS")
            .when((F.col("port") == 443) & (F.col("proto") == "tcp"), "HTTPS")
            .when((F.col("port") == 443) & (F.col("proto") == "udp"), "QUIC (HTTP/3)")
            .when(F.col("port") == 445, "SMB")
            .when(F.col("port") == 3389, "RDP")
            .when(F.col("port") == 8443, "HTTPS-Alt")
            .when(F.col("port").isin(5353, 5355, 1900), "Local Discovery (mDNS/LLMNR/SSDP)")
            .when(F.col("port") >= 49152, "Ephemeral / Client Port")
            .otherwise("Registered / Custom Service"),
        )
        .select("port_proto_key", "port", "proto", "port_category", "common_service")
        .orderBy("port", "proto")
    )

    # 4. dim_protocol
    dim_protocol = (
        df_silver
        .select("proto", "service")
        .distinct()
        .withColumn("protocol_key", F.concat_ws("_", F.col("proto"), F.col("service")))
        .withColumn("is_encrypted", F.col("service").rlike(r"(^|,)(ssl|tls|ssh|quic|ftps|sftp|ldaps)(,|$)"))
        .withColumn(
            "osi_layer",
            F.when(F.col("service") != "unknown", "Application (L7)")
            .when(F.col("proto").isin("tcp", "udp"), "Transport (L4)")
            .otherwise("Network (L3)"),
        )
        .withColumn(
            "layer_order",
            F.when(F.col("service") != "unknown", 7)
            .when(F.col("proto").isin("tcp", "udp"), 4)
            .otherwise(3),
        )
        .withColumn(
            "layer_description",
            F.when(F.col("service") != "unknown", "Application Layer protocols (HTTP, DNS, TLS, FTP, SSH, SMB, Kerberos, LDAP...)")
            .when(F.col("proto").isin("tcp", "udp"), "End-to-end transport protocols (TCP, UDP)")
            .otherwise("Network / Control protocols (ICMP, ARP, IGMP...)"),
        )
        .select("protocol_key", "proto", "service", "osi_layer", "layer_order", "layer_description", "is_encrypted")
    )

    return {
        "dim_time": dim_time,
        "dim_host": dim_host,
        "dim_port": dim_port,
        "dim_protocol": dim_protocol,
    }


def build_fact_flows(df_silver: DataFrame) -> DataFrame:
    """
    Xây dựng bảng Fact trung tâm duy nhất (gold.fact_flows) dùng total_ip_bytes làm KPI lưu lượng chính,
    giữ nguyên 1 trường is_conn_failed, đổi total_bytes cũ thành zeek_total_bytes để đối chiếu sai lệch seq.
    """
    orig_ip_clean = F.coalesce(F.col("orig_h"), F.lit("UNKNOWN"))
    resp_ip_clean = F.coalesce(F.col("resp_h"), F.lit("UNKNOWN"))
    orig_p_clean = F.coalesce(F.col("orig_p"), F.lit(-1))
    resp_p_clean = F.coalesce(F.col("resp_p"), F.lit(-1))

    local_scope_regex = f"({PRIVATE_IP_REGEX}|{LOOPBACK_IP_REGEX}|{MULTICAST_IP_REGEX}|{LOCAL_LINK_UNSPEC_REGEX})"
    orig_is_local = orig_ip_clean.rlike(local_scope_regex)
    resp_is_local = resp_ip_clean.rlike(local_scope_regex)

    df_fact = (
        df_silver
        .withColumn("orig_h", orig_ip_clean)
        .withColumn("resp_h", resp_ip_clean)
        .withColumn("time_key", F.date_trunc("minute", F.col("event_time")))
        .withColumn("orig_port_proto_key", F.concat_ws("_", orig_p_clean, F.col("proto")))
        .withColumn("resp_port_proto_key", F.concat_ws("_", resp_p_clean, F.col("proto")))
        .withColumn("protocol_key", F.concat_ws("_", F.col("proto"), F.col("service")))
        .withColumn("total_ip_bytes", F.coalesce(F.col("orig_ip_bytes"), F.lit(0)) + F.coalesce(F.col("resp_ip_bytes"), F.lit(0)))
        .withColumn("zeek_total_bytes", F.coalesce(F.col("orig_bytes"), F.lit(0)) + F.coalesce(F.col("resp_bytes"), F.lit(0)))
        .withColumn("total_pkts", F.coalesce(F.col("orig_pkts"), F.lit(0)) + F.coalesce(F.col("resp_pkts"), F.lit(0)))
        .withColumn(
            "flow_size_category",
            F.when(F.col("pkt_len_mean") < 128, "Small (<128B)")
            .when(F.col("pkt_len_mean") <= 1024, "Medium (128B-1KB)")
            .otherwise("Large (>1KB)"),
        )
        .withColumn(
            "traffic_direction",
            F.when(orig_is_local & resp_is_local, "local")
            .when(orig_is_local & (~resp_is_local), "outbound")
            .when((~orig_is_local) & resp_is_local, "inbound")
            .otherwise("external"),
        )
        .withColumn(
            "capture_day",
            F.regexp_replace(F.col("capture_source"), r"-WorkingHours$", ""),
        )
    )

    existing_cols = [c for c in FACT_FLOWS_COLUMNS if c in df_fact.columns]
    return df_fact.select(*existing_cols)
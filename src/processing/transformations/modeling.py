import pyspark.sql.functions as F

PRIVATE_IP_REGEX = r"^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[0-1])\.)"
LOOPBACK_IP_REGEX = r"^(127\.|::1$)"
MULTICAST_IP_REGEX = r"^(22[4-9]\.|23[0-9]\.|255\.255\.255\.255|ff[0-9a-fA-F]{2}:)"


def build_dimensions(df_silver):
    # 1. dim_time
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

    # 2. dim_host (bổ sung giá trị UNKNOWN nếu gặp nguồn ẩn danh IP)
    hosts_union = (
        df_silver.select(F.coalesce(F.col("orig_h"), F.lit("UNKNOWN")).alias("ip_address"))
        .union(df_silver.select(F.coalesce(F.col("resp_h"), F.lit("UNKNOWN")).alias("ip_address")))
        .distinct()
    )
    dim_host = (
        hosts_union
        .withColumn("ip_version",
            F.when(F.col("ip_address") == "UNKNOWN", "Unknown")
             .when(F.col("ip_address").contains(":"), "IPv6")
             .otherwise("IPv4")
        )
        .withColumn("network_zone",
            F.when(F.col("ip_address") == "UNKNOWN", "Unknown")
             .when(F.col("ip_address").rlike(LOOPBACK_IP_REGEX), "Loopback")
             .when(F.col("ip_address").rlike(MULTICAST_IP_REGEX), "Multicast / Broadcast")
             .when(F.col("ip_address").rlike(PRIVATE_IP_REGEX) | F.col("ip_address").startswith("fe80:"), "Internal Private")
             .otherwise("External Public")
        )
        .withColumn("subnet_24",
            F.when(F.col("ip_address") == "UNKNOWN", F.lit("UNKNOWN"))
             .when(F.col("ip_address").contains(":"), F.lit("IPv6_Subnet"))
             .otherwise(F.concat(F.regexp_extract(F.col("ip_address"), r"^(\d+\.\d+\.\d+)\.\d+$", 1), F.lit(".0/24")))
        )
    )

    # 3. dim_port
    ports_union = (
        df_silver.select(F.coalesce(F.col("orig_p"), F.lit(-1)).alias("port"), "proto")
        .union(df_silver.select(F.coalesce(F.col("resp_p"), F.lit(-1)).alias("port"), "proto"))
        .filter(F.col("proto").isNotNull())
        .distinct()
    )
    dim_port = (
        ports_union
        .withColumn("port_proto_key", F.concat_ws("_", F.col("port"), F.col("proto")))
        .withColumn("port_category",
            F.when(F.col("port") < 0, "Unknown")
             .when(F.col("port") <= 1023, "Well-Known (0-1023)")
             .when(F.col("port") <= 49151, "Registered (1024-49151)")
             .otherwise("Dynamic/Private (49152-65535)")
        )
        .withColumn("common_service",
            F.when(F.col("port") < 0, "Unknown")
             .when(F.col("port") == 53, "DNS")
             .when((F.col("port") == 80) & (F.col("proto") == "tcp"), "HTTP")
             .when((F.col("port") == 443) & (F.col("proto") == "tcp"), "HTTPS")
             .when((F.col("port") == 443) & (F.col("proto") == "udp"), "QUIC (HTTP/3)")
             .when(F.col("port") == 8443, "HTTPS-Alt")
             .when(F.col("port") == 445, "SMB")
             .when(F.col("port") == 88, "Kerberos")
             .when(F.col("port") == 22, "SSH")
             .when(F.col("port") == 3389, "RDP")
             .when(F.col("port").isin(5353, 5355, 1900), "Local Discovery (mDNS/LLMNR/SSDP)")
             .when(F.col("port") >= 49152, "Ephemeral / Client Port")
             .otherwise("Registered / Custom Service")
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
        .withColumn("is_encrypted", F.col("service").isin("ssl", "tls", "ssh", "quic"))
        .withColumn("osi_layer",
            F.when(F.col("service") != "unknown", "Application (L7)")
             .when(F.col("proto").isin("tcp", "udp"), "Transport (L4)")
             .otherwise("Network (L3)")
        )
        .withColumn("layer_order",
            F.when(F.col("service") != "unknown", 7)
             .when(F.col("proto").isin("tcp", "udp"), 4)
             .otherwise(3)
        )
        .withColumn("layer_description",
            F.when(F.col("service") != "unknown", "Application Layer protocols (HTTP, DNS, TLS, SMB, Kerberos...)")
             .when(F.col("proto").isin("tcp", "udp"), "End-to-end transport protocols (TCP, UDP)")
             .otherwise("Network / Control protocols (ICMP, ARP, IGMP...)")
        )
        .select("protocol_key", "proto", "service", "osi_layer", "layer_order", "layer_description", "is_encrypted")
    )

    return {
        "dim_time": dim_time,
        "dim_host": dim_host,
        "dim_port": dim_port,
        "dim_protocol": dim_protocol,
    }


def build_facts_by_direction(df_silver):
    orig_ip_clean = F.coalesce(F.col("orig_h"), F.lit("UNKNOWN"))
    resp_ip_clean = F.coalesce(F.col("resp_h"), F.lit("UNKNOWN"))
    orig_p_clean = F.coalesce(F.col("orig_p"), F.lit(-1))
    resp_p_clean = F.coalesce(F.col("resp_p"), F.lit(-1))

    df_tagged = (
        df_silver
        .withColumn("orig_h", orig_ip_clean)
        .withColumn("resp_h", resp_ip_clean)
        .withColumn("time_key", F.date_trunc("minute", F.col("event_time")))
        .withColumn("date_key", F.to_date("event_time"))
        .withColumn("hour", F.hour("event_time"))
        .withColumn("orig_port_proto_key", F.concat_ws("_", orig_p_clean, F.col("proto")))
        .withColumn("resp_port_proto_key", F.concat_ws("_", resp_p_clean, F.col("proto")))
        .withColumn("protocol_key", F.concat_ws("_", F.col("proto"), F.col("service")))
        .withColumn("total_bytes", F.col("orig_bytes") + F.col("resp_bytes"))
        .withColumn("total_pkts", F.col("orig_pkts") + F.col("resp_pkts"))
        .withColumn("flow_size_category",
            F.when(F.col("pkt_len_mean") < 128, "Small (<128B)")
             .when(F.col("pkt_len_mean") <= 1024, "Medium (128B-1KB)")
             .otherwise("Large (>1KB)")
        )
        .withColumn("orig_is_local", orig_ip_clean.rlike(PRIVATE_IP_REGEX) | orig_ip_clean.startswith("fe80:"))
        .withColumn("resp_is_local", resp_ip_clean.rlike(PRIVATE_IP_REGEX) | resp_ip_clean.startswith("fe80:"))
        .withColumn("traffic_direction",
            F.when(F.col("orig_is_local") & F.col("resp_is_local"), "local")
             .when(F.col("orig_is_local") & (~F.col("resp_is_local")), "outbound")
             .when((~F.col("orig_is_local")) & F.col("resp_is_local"), "inbound")
             .otherwise("external")
        )
    )

    return {
        "fact_inbound": df_tagged.filter(F.col("traffic_direction") == "inbound"),
        "fact_outbound": df_tagged.filter(F.col("traffic_direction") == "outbound"),
        "fact_local": df_tagged.filter(F.col("traffic_direction") == "local"),
        "fact_external": df_tagged.filter(F.col("traffic_direction") == "external"),
    }
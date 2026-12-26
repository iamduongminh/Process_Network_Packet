import pyspark.sql.functions as F


def run(df_conn):
    orig_ip_col = F.col("orig_ip_bytes") if "orig_ip_bytes" in df_conn.columns else F.lit(0)
    resp_ip_col = F.col("resp_ip_bytes") if "resp_ip_bytes" in df_conn.columns else F.lit(0)

    df_clean = (
        df_conn
        .filter(F.col("uid").isNotNull() & F.col("ts").isNotNull())
        .dropDuplicates(["uid"])
        .withColumn("duration_clean", F.greatest(F.coalesce(F.col("duration"), F.lit(0.0)).cast("double"), F.lit(0.0)))
        .withColumn("orig_bytes_clean", F.greatest(F.coalesce(F.col("orig_bytes"), F.lit(0)).cast("long"), F.lit(0)))
        .withColumn("resp_bytes_clean", F.greatest(F.coalesce(F.col("resp_bytes"), F.lit(0)).cast("long"), F.lit(0)))
        .withColumn("orig_ip_bytes_clean", F.greatest(F.coalesce(orig_ip_col, F.lit(0)).cast("long"), F.lit(0)))
        .withColumn("resp_ip_bytes_clean", F.greatest(F.coalesce(resp_ip_col, F.lit(0)).cast("long"), F.lit(0)))
        .withColumn("orig_pkts_clean", F.greatest(F.coalesce(F.col("orig_pkts"), F.lit(0)).cast("long"), F.lit(0)))
        .withColumn("resp_pkts_clean", F.greatest(F.coalesce(F.col("resp_pkts"), F.lit(0)).cast("long"), F.lit(0)))
        .withColumn("missed_bytes_clean", F.greatest(F.coalesce(F.col("missed_bytes"), F.lit(0)).cast("long"), F.lit(0)))
        .withColumn("history_clean", F.coalesce(F.col("history"), F.lit("")))
        .withColumn("service_clean", F.coalesce(F.col("service"), F.lit("unknown")))
        .withColumn("total_ip_bytes", F.col("orig_ip_bytes_clean") + F.col("resp_ip_bytes_clean"))
        .withColumn("zeek_total_bytes", F.col("orig_bytes_clean") + F.col("resp_bytes_clean"))
    )

    return (
        df_clean
        # Dùng lưu lượng IP vật lý (orig_ip_bytes / resp_ip_bytes) để tránh phóng đại bởi nhảy seq TCP
        .withColumn(
            "fwd_pkt_len_mean",
            F.when(F.col("orig_pkts_clean") == 0, 0.0)
            .otherwise(F.col("orig_ip_bytes_clean") / F.col("orig_pkts_clean")),
        )
        .withColumn(
            "bwd_pkt_len_mean",
            F.when(F.col("resp_pkts_clean") == 0, 0.0)
            .otherwise(F.col("resp_ip_bytes_clean") / F.col("resp_pkts_clean")),
        )
        .withColumn(
            "down_up_ratio",
            F.when(F.col("orig_ip_bytes_clean") == 0, 0.0)
            .otherwise(F.col("resp_ip_bytes_clean") / F.col("orig_ip_bytes_clean")),
        )
        .withColumn("orig_to_resp_pkt_ratio", F.col("orig_pkts_clean") / (F.col("resp_pkts_clean") + F.lit(1.0)))
        .withColumn(
            "flow_byts_s",
            F.when(F.col("duration_clean") <= 0, 0.0)
            .otherwise(F.col("total_ip_bytes") / F.col("duration_clean")),
        )
        .withColumn(
            "flow_pkts_s",
            F.when(F.col("duration_clean") <= 0, 0.0)
            .otherwise((F.col("orig_pkts_clean") + F.col("resp_pkts_clean")) / F.col("duration_clean")),
        )
        # Giữ nguyên đúng 1 trường is_conn_failed
        .withColumn("is_conn_failed", F.when(F.col("conn_state").isin("S0", "REJ", "RSTO", "RSTRH", "SH"), 1).otherwise(0))
        # Zeek history alphabet: s/S (SYN), h/H (SYN+ACK), a/A (ACK), f/F (FIN), r/R (RST)
        .withColumn("syn_flag_cnt", F.when(F.col("history_clean").rlike("[SsHh]"), 1).otherwise(0))
        .withColumn("fin_flag_cnt", F.when(F.col("history_clean").rlike("[Ff]"), 1).otherwise(0))
        .withColumn("rst_flag_cnt", F.when(F.col("history_clean").rlike("[Rr]"), 1).otherwise(0))
        .withColumn("ack_flag_cnt", F.when(F.col("history_clean").rlike("[AaHh]"), 1).otherwise(0))
        # Khởi tạo mặc định; enrichment.py sẽ cập nhật thật từ orig/resp_psh_pkts & orig/resp_urg_pkts trong flow_stats.log
        .withColumn("psh_flag_cnt", F.lit(0))
        .withColumn("urg_flag_cnt", F.lit(0))
    )
import os
from pyspark.sql.types import (
    StructType, StructField, StringType, DoubleType,
    LongType, IntegerType, ArrayType, BooleanType
)

# Định vị gốc dự án Process_Network_Packet/
BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))

ZEEK_FILTER_PATH = os.path.join(BASE_DIR, "src", "ingestion", "zeek", "zeek_filter.zeek")
BRONZE_DIR = os.path.join(BASE_DIR, "data", "lakehouse", "bronze")
SILVER_DIR = os.path.join(BASE_DIR, "data", "lakehouse", "silver")
GOLD_FEATURE_STORE_DIR = os.path.join(BASE_DIR, "data", "lakehouse", "gold", "feature_store")
GOLD_DATA_MODEL_DIR = os.path.join(BASE_DIR, "data", "lakehouse", "gold", "data_model")

def get_zeek_schemas():
    id_fields = [
        StructField("id.orig_h", StringType(), True),
        StructField("id.orig_p", IntegerType(), True),
        StructField("id.resp_h", StringType(), True),
        StructField("id.resp_p", IntegerType(), True),
    ]

    return {
        "conn": StructType([
            StructField("ts", DoubleType(), True),
            StructField("uid", StringType(), True),
            *id_fields,
            StructField("proto", StringType(), True),
            StructField("service", StringType(), True),
            StructField("duration", DoubleType(), True),
            StructField("orig_bytes", LongType(), True),
            StructField("resp_bytes", LongType(), True),
            StructField("orig_pkts", LongType(), True),
            StructField("resp_pkts", LongType(), True),
            StructField("history", StringType(), True),
            StructField("conn_state", StringType(), True),
            StructField("missed_bytes", LongType(), True),
        ]),
        "flow_stats": StructType([
            StructField("ts", DoubleType(), True),
            StructField("uid", StringType(), True),
            *id_fields,
            StructField("pkt_len_min", LongType(), True),
            StructField("pkt_len_max", LongType(), True),
            StructField("pkt_len_mean", DoubleType(), True),
            StructField("pkt_len_std", DoubleType(), True),
            StructField("iat_min", DoubleType(), True),
            StructField("iat_max", DoubleType(), True),
            StructField("iat_mean", DoubleType(), True),
            StructField("iat_std", DoubleType(), True),
            StructField("init_fwd_win_bytes", IntegerType(), True),
            StructField("init_bwd_win_bytes", IntegerType(), True),
            StructField("fwd_header_bytes", LongType(), True),
            StructField("bwd_header_bytes", LongType(), True),
        ]),
        "dns": StructType([
            StructField("ts", DoubleType(), True),
            StructField("uid", StringType(), True),
            *id_fields,
            StructField("proto", StringType(), True),
            StructField("query", StringType(), True),
            StructField("qtype_name", StringType(), True),
            StructField("rcode_name", StringType(), True),
            StructField("answers", ArrayType(StringType()), True),
        ]),
        "http": StructType([
            StructField("ts", DoubleType(), True),
            StructField("uid", StringType(), True),
            *id_fields,
            StructField("method", StringType(), True),
            StructField("host", StringType(), True),
            StructField("uri", StringType(), True),
            StructField("user_agent", StringType(), True),
            StructField("status_code", IntegerType(), True),
        ]),
        "ssl": StructType([
            StructField("ts", DoubleType(), True),
            StructField("uid", StringType(), True),
            *id_fields,
            StructField("version", StringType(), True),
            StructField("cipher", StringType(), True),
            StructField("server_name", StringType(), True),
            StructField("validation_status", StringType(), True),
        ]),
        "smb_files": StructType([
            StructField("ts", DoubleType(), True),
            StructField("uid", StringType(), True),
            *id_fields,
            StructField("action", StringType(), True),
            StructField("name", StringType(), True),
            StructField("size", LongType(), True),
        ]),
        "kerberos": StructType([
            StructField("ts", DoubleType(), True),
            StructField("uid", StringType(), True),
            *id_fields,
            StructField("request_type", StringType(), True),
            StructField("client", StringType(), True),
            StructField("service", StringType(), True),
            StructField("success", BooleanType(), True),
            StructField("error_msg", StringType(), True),
        ]),
        "ntlm": StructType([
            StructField("ts", DoubleType(), True),
            StructField("uid", StringType(), True),
            *id_fields,
            StructField("username", StringType(), True),
            StructField("hostname", StringType(), True),
            StructField("domainname", StringType(), True),
            StructField("success", BooleanType(), True),
        ]),
    }
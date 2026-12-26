import os
from pyspark.sql.types import (
    StructType,
    StructField,
    StringType,
    DoubleType,
    LongType,
    IntegerType,
    ArrayType,
    BooleanType,
)

# Định vị gốc dự án Process_Network_Packet/
BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))

ZEEK_FILTER_PATH = os.path.join(BASE_DIR, "src", "ingestion", "zeek", "zeek_filter.zeek")
BRONZE_DIR = os.path.join(BASE_DIR, "data", "lakehouse", "bronze")
SILVER_DIR = os.path.join(BASE_DIR, "data", "lakehouse", "silver")
GOLD_FEATURE_STORE_DIR = os.path.join(BASE_DIR, "data", "lakehouse", "gold", "feature_store")
GOLD_DATA_MODEL_DIR = os.path.join(BASE_DIR, "data", "lakehouse", "gold", "data_model")

# Phiên bản mô hình dữ liệu và ngưỡng phát hiện bất thường tập trung
DATA_MODEL_VERSION_DEFAULT = "dm_v2.0"
MTU_THRESHOLD_BYTES = 1500
DEFAULT_DEDUP_WINDOW_US = 0
DURATION_TRUNC_RATIO_THRESHOLD = 0.1
DURATION_TRUNC_DIFF_SEC_THRESHOLD = 0.1
START_TIME_SHIFT_SEC_THRESHOLD = 0.1

# Phân nhóm 16 luồng Zeek chuẩn của hệ thống NIDS
CORE_ZEEK_STREAMS = (
    "conn",
    "flow_stats",
    "dns",
    "http",
    "ssl",
    "files",
    "weird",
    "ftp",
    "ssh",
)

ENTERPRISE_ZEEK_STREAMS = (
    "smb_files",
    "smb_mapping",
    "dce_rpc",
    "kerberos",
    "ntlm",
    "ldap",
    "ldap_search",
)

ALL_ZEEK_STREAMS = CORE_ZEEK_STREAMS + ENTERPRISE_ZEEK_STREAMS


def get_zeek_schemas() -> dict[str, StructType]:
    id_fields = [
        StructField("id.orig_h", StringType(), True),
        StructField("id.orig_p", IntegerType(), True),
        StructField("id.resp_h", StringType(), True),
        StructField("id.resp_p", IntegerType(), True),
    ]

    return {
        # ==================== 9 LUỒNG CORE NIDS ====================
        "conn": StructType([
            StructField("ts", DoubleType(), True),
            StructField("uid", StringType(), True),
            *id_fields,
            StructField("proto", StringType(), True),
            StructField("service", StringType(), True),
            StructField("duration", DoubleType(), True),
            StructField("orig_bytes", LongType(), True),
            StructField("resp_bytes", LongType(), True),
            StructField("orig_ip_bytes", LongType(), True),
            StructField("resp_ip_bytes", LongType(), True),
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
            # Telemetry vật lý & dấu hiệu bất thường cấp gói tin
            StructField("fwd_ip_bytes", LongType(), True),
            StructField("bwd_ip_bytes", LongType(), True),
            StructField("fwd_payload_bytes", LongType(), True),
            StructField("bwd_payload_bytes", LongType(), True),
            StructField("first_pkt_ts", DoubleType(), True),
            StructField("last_pkt_ts", DoubleType(), True),
            StructField("obs_duration", DoubleType(), True),
            StructField("neg_iat_count", LongType(), True),
            StructField("orig_syn_count", LongType(), True),
            StructField("resp_synack_count", LongType(), True),
            StructField("orig_isn_change_count", LongType(), True),
            StructField("resp_isn_change_count", LongType(), True),
            StructField("synack_before_syn_count", LongType(), True),
            StructField("max_synack_lead_us", DoubleType(), True),
            StructField("gt_1500_pkt_count", LongType(), True),
            StructField("dup_pkt_count", LongType(), True),
            StructField("dup_data_pkt_count", LongType(), True),
            StructField("orig_psh_pkts", LongType(), True),
            StructField("resp_psh_pkts", LongType(), True),
            StructField("orig_urg_pkts", LongType(), True),
            StructField("resp_urg_pkts", LongType(), True),
            StructField("null_pkt_count", LongType(), True),
            StructField("xmas_pkt_count", LongType(), True),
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
        "files": StructType([
            StructField("ts", DoubleType(), True),
            StructField("fuid", StringType(), True),
            StructField("tx_hosts", ArrayType(StringType()), True),
            StructField("rx_hosts", ArrayType(StringType()), True),
            StructField("conn_uids", ArrayType(StringType()), True),
            StructField("source", StringType(), True),
            StructField("mime_type", StringType(), True),
            StructField("filename", StringType(), True),
            StructField("duration", DoubleType(), True),
            StructField("is_orig", BooleanType(), True),
            StructField("seen_bytes", LongType(), True),
            StructField("total_bytes", LongType(), True),
            StructField("missing_bytes", LongType(), True),
            StructField("timedout", BooleanType(), True),
            StructField("md5", StringType(), True),
            StructField("sha1", StringType(), True),
        ]),
        "weird": StructType([
            StructField("ts", DoubleType(), True),
            StructField("uid", StringType(), True),
            *id_fields,
            StructField("name", StringType(), True),
            StructField("addl", StringType(), True),
            StructField("notice", BooleanType(), True),
            StructField("peer", StringType(), True),
            StructField("source", StringType(), True),
        ]),
        "ftp": StructType([
            StructField("ts", DoubleType(), True),
            StructField("uid", StringType(), True),
            *id_fields,
            StructField("user", StringType(), True),
            StructField("command", StringType(), True),
            StructField("arg", StringType(), True),
            StructField("mime_type", StringType(), True),
            StructField("file_size", LongType(), True),
            StructField("reply_code", IntegerType(), True),
            StructField("reply_msg", StringType(), True),
        ]),
        "ssh": StructType([
            StructField("ts", DoubleType(), True),
            StructField("uid", StringType(), True),
            *id_fields,
            StructField("version", IntegerType(), True),
            StructField("auth_success", BooleanType(), True),
            StructField("auth_attempts", IntegerType(), True),
            StructField("direction", StringType(), True),
            StructField("client", StringType(), True),
            StructField("server", StringType(), True),
            StructField("cipher_alg", StringType(), True),
            StructField("mac_alg", StringType(), True),
        ]),
        # ==================== 7 LUỒNG ENTERPRISE / AD ====================
        "smb_files": StructType([
            StructField("ts", DoubleType(), True),
            StructField("uid", StringType(), True),
            *id_fields,
            StructField("action", StringType(), True),
            StructField("name", StringType(), True),
            StructField("size", LongType(), True),
        ]),
        "smb_mapping": StructType([
            StructField("ts", DoubleType(), True),
            StructField("uid", StringType(), True),
            *id_fields,
            StructField("path", StringType(), True),
            StructField("service", StringType(), True),
            StructField("native_file_system", StringType(), True),
            StructField("share_type", StringType(), True),
        ]),
        "dce_rpc": StructType([
            StructField("ts", DoubleType(), True),
            StructField("uid", StringType(), True),
            *id_fields,
            StructField("rtt", DoubleType(), True),
            StructField("named_pipe", StringType(), True),
            StructField("endpoint", StringType(), True),
            StructField("operation", StringType(), True),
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
        "ldap": StructType([
            StructField("ts", DoubleType(), True),
            StructField("uid", StringType(), True),
            *id_fields,
            StructField("message_id", IntegerType(), True),
            StructField("version", IntegerType(), True),
            StructField("opcode", ArrayType(StringType()), True),
            StructField("result", ArrayType(StringType()), True),
            StructField("diagnostic_message", ArrayType(StringType()), True),
            StructField("object", ArrayType(StringType()), True),
            StructField("argument", ArrayType(StringType()), True),
        ]),
        "ldap_search": StructType([
            StructField("ts", DoubleType(), True),
            StructField("uid", StringType(), True),
            *id_fields,
            StructField("message_id", IntegerType(), True),
            StructField("scope", ArrayType(StringType()), True),
            StructField("deref_aliases", ArrayType(StringType()), True),
            StructField("base_object", ArrayType(StringType()), True),
            StructField("result_count", LongType(), True),
            StructField("result", ArrayType(StringType()), True),
            StructField("diagnostic_message", ArrayType(StringType()), True),
            StructField("filter", StringType(), True),
            StructField("attributes", ArrayType(StringType()), True),
        ]),
    }
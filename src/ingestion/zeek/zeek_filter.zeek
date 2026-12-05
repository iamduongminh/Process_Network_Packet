@load base/protocols/conn
@load base/protocols/dns
@load base/protocols/http
@load base/protocols/ssl
@load base/protocols/ftp
@load base/protocols/ssh
@load base/protocols/smb
@load base/protocols/krb
@load base/protocols/ntlm
@load base/protocols/ldap
@load base/files/hash
@load base/frameworks/notice/weird

# Đảm bảo luôn xuất JSON phẳng và không bỏ sót gói tin lỗi checksum trên card mạng ảo
redef LogAscii::use_json = T;
redef ignore_checksums = T;

module NIDSFilter;

export {
    ## Bật/tắt 7 luồng giám sát mạng doanh nghiệp Windows/AD:
    ## (smb_files, smb_mapping, dce_rpc, kerberos, ntlm, ldap, ldap_search)
    ## Mặc định T để trích xuất trọn vẹn 16 luồng cho tập dữ liệu CIC-IDS-2017.
    const enable_enterprise_logs: bool = T &redef;
}

# ==============================================================================
# MODULE 1: ĐỊNH NGHĨA LUỒNG LOG THỐNG KÊ VI MÔ GÓI TIN (flow_stats.log)
# ==============================================================================
module FlowStats;

export {
    redef enum Log::ID += { LOG };

    type Info: record {
        ts:                 time    &log;
        uid:                string  &log;
        id:                 conn_id &log;
        pkt_len_min:        count   &log &default=0;
        pkt_len_max:        count   &log &default=0;
        pkt_len_mean:       double  &log &default=0.0;
        pkt_len_std:        double  &log &default=0.0;
        iat_min:            double  &log &default=0.0;
        iat_max:            double  &log &default=0.0;
        iat_mean:           double  &log &default=0.0;
        iat_std:            double  &log &default=0.0;
        init_fwd_win_bytes: int     &log &default=-1;
        init_bwd_win_bytes: int     &log &default=-1;
        fwd_header_bytes:   count   &log &default=0;
        bwd_header_bytes:   count   &log &default=0;
    };

    type FlowTracker: record {
        pkt_count:          count   &default=0;
        len_min:            count   &default=4294967295;
        len_max:            count   &default=0;
        len_mean:           double  &default=0.0;
        len_m2:             double  &default=0.0;

        last_ts:            time    &default=double_to_time(0.0);
        iat_count:          count   &default=0;
        iat_min:            double  &default=999999999.0;
        iat_max:            double  &default=0.0;
        iat_mean:           double  &default=0.0;
        iat_m2:             double  &default=0.0;

        init_fwd_win:       int     &default=-1;
        init_bwd_win:       int     &default=-1;
        fwd_hdr_len:        count   &default=0;
        bwd_hdr_len:        count   &default=0;
    };
}

global trackers: table[string] of FlowTracker &read_expire = 10 mins;

function update_tracker(tr: FlowTracker, pkt_ts: time, pkt_len: count)
{
    tr$pkt_count += 1;
    if ( pkt_len < tr$len_min ) tr$len_min = pkt_len;
    if ( pkt_len > tr$len_max ) tr$len_max = pkt_len;

    local delta_len = (pkt_len * 1.0) - tr$len_mean;
    tr$len_mean += delta_len / tr$pkt_count;
    tr$len_m2 += delta_len * ((pkt_len * 1.0) - tr$len_mean);

    if ( tr$pkt_count > 1 ) {
        local iat = interval_to_double(pkt_ts - tr$last_ts);
        if ( iat < 0.0 ) iat = 0.0;
        tr$iat_count += 1;
        if ( iat < tr$iat_min ) tr$iat_min = iat;
        if ( iat > tr$iat_max ) tr$iat_max = iat;

        local delta_iat = iat - tr$iat_mean;
        tr$iat_mean += delta_iat / tr$iat_count;
        tr$iat_m2 += delta_iat * (iat - tr$iat_mean);
    }
    tr$last_ts = pkt_ts;
}

event new_packet(c: connection, p: pkt_hdr)
{
    if ( ! p?$ip && ! p?$ip6 )
        return;

    local uid = c$uid;
    local tr: FlowTracker;
    if ( uid in trackers ) {
        tr = trackers[uid];
    } else {
        tr = FlowTracker();
        trackers[uid] = tr;
    }

    local pkt_len: count = 0;
    local hdr_len: count = 0;
    local is_orig = F;

    if ( p?$ip ) {
        pkt_len = p$ip$len;
        hdr_len = p$ip$hl;
        is_orig = (p$ip$src == c$id$orig_h);
    } else {
        pkt_len = p$ip6$len + 40;
        hdr_len = 40;
        is_orig = (p$ip6$src == c$id$orig_h);
    }

    if ( p?$tcp ) {
        hdr_len += p$tcp$hl;
        if ( is_orig && tr$init_fwd_win == -1 )
            tr$init_fwd_win = p$tcp$win;
        else if ( ! is_orig && tr$init_bwd_win == -1 )
            tr$init_bwd_win = p$tcp$win;
    } else if ( p?$udp ) {
        hdr_len += 8;
    }

    if ( is_orig )
        tr$fwd_hdr_len += hdr_len;
    else
        tr$bwd_hdr_len += hdr_len;

    update_tracker(tr, network_time(), pkt_len);
}

event connection_state_remove(c: connection)
{
    local uid = c$uid;
    if ( uid !in trackers )
        return;

    local tr = trackers[uid];
    delete trackers[uid];

    if ( tr$pkt_count == 0 )
        return;

    local len_std = (tr$pkt_count > 1) ? sqrt(tr$len_m2 / (tr$pkt_count - 1)) : 0.0;
    local iat_std = (tr$iat_count > 1) ? sqrt(tr$iat_m2 / (tr$iat_count - 1)) : 0.0;

    local rec: Info = [
        $ts                 = c$start_time,
        $uid                = uid,
        $id                 = c$id,
        $pkt_len_min        = tr$len_min,
        $pkt_len_max        = tr$len_max,
        $pkt_len_mean       = tr$len_mean,
        $pkt_len_std        = len_std,
        $iat_min            = (tr$iat_count > 0 ? tr$iat_min : 0.0),
        $iat_max            = tr$iat_max,
        $iat_mean           = tr$iat_mean,
        $iat_std            = iat_std,
        $init_fwd_win_bytes = tr$init_fwd_win,
        $init_bwd_win_bytes = tr$init_bwd_win,
        $fwd_header_bytes   = tr$fwd_hdr_len,
        $bwd_header_bytes   = tr$bwd_hdr_len
    ];

    Log::write(LOG, rec);
}

module GLOBAL;

# ==============================================================================
# MODULE 2: WHITELIST CHỐT CHẶN — CHỈ GIỮ ĐÚNG 16 LUỒNG (9 CORE + 7 ENTERPRISE)
# ==============================================================================
hook Log::log_stream_policy(rec: any, id: Log::ID)
{
    local is_core = (
        id == Conn::LOG ||
        id == FlowStats::LOG ||
        id == DNS::LOG ||
        id == HTTP::LOG ||
        id == SSL::LOG ||
        id == Files::LOG ||
        id == Weird::LOG ||
        id == FTP::LOG ||
        id == SSH::LOG
    );

    local is_enterprise = F;
    if ( NIDSFilter::enable_enterprise_logs ) {
        if ( id == SMB::FILES_LOG || id == KRB::LOG || id == NTLM::LOG )
            is_enterprise = T;
        @ifdef ( SMB::MAPPING_LOG )
            if ( id == SMB::MAPPING_LOG ) is_enterprise = T;
        @endif
        @ifdef ( DCE_RPC::LOG )
            if ( id == DCE_RPC::LOG ) is_enterprise = T;
        @endif
        @ifdef ( LDAP::LOG )
            if ( id == LDAP::LOG ) is_enterprise = T;
        @endif
        @ifdef ( LDAP::SEARCH_LOG )
            if ( id == LDAP::SEARCH_LOG ) is_enterprise = T;
        @endif
    }

    if ( ! is_core && ! is_enterprise ) {
        break;
    }
}

# ==============================================================================
# MODULE 3: TẮT LUỒNG RÁC & ĐĂNG KÝ FILTER CỘT KHỚP VỚI configs/pipeline_config.py
# ==============================================================================
event zeek_init() &priority=-5
{
    # 1. Tắt tận gốc 8 luồng nhiễu nền & chẩn đoán nội bộ
    @ifdef ( OCSP::LOG )         Log::disable_stream(OCSP::LOG);         @endif
    @ifdef ( NTP::LOG )          Log::disable_stream(NTP::LOG);          @endif
    @ifdef ( X509::LOG )         Log::disable_stream(X509::LOG);         @endif
    @ifdef ( Analyzer::LOG )     Log::disable_stream(Analyzer::LOG);     @endif
    @ifdef ( PacketFilter::LOG ) Log::disable_stream(PacketFilter::LOG); @endif
    @ifdef ( PE::LOG )           Log::disable_stream(PE::LOG);           @endif
    @ifdef ( MQTT::CONNECT_LOG ) Log::disable_stream(MQTT::CONNECT_LOG); @endif
    @ifdef ( WebSocket::LOG )    Log::disable_stream(WebSocket::LOG);    @endif

    # 2. Tắt 7 luồng Enterprise nếu cờ enable_enterprise_logs = F
    if ( ! NIDSFilter::enable_enterprise_logs ) {
        Log::disable_stream(SMB::FILES_LOG);
        Log::disable_stream(KRB::LOG);
        Log::disable_stream(NTLM::LOG);
        @ifdef ( SMB::MAPPING_LOG ) Log::disable_stream(SMB::MAPPING_LOG); @endif
        @ifdef ( DCE_RPC::LOG )     Log::disable_stream(DCE_RPC::LOG);     @endif
        @ifdef ( LDAP::LOG )        Log::disable_stream(LDAP::LOG);        @endif
        @ifdef ( LDAP::SEARCH_LOG ) Log::disable_stream(LDAP::SEARCH_LOG); @endif
    }

    # 3. Tạo stream flow_stats.log
    Log::create_stream(FlowStats::LOG, [$columns=FlowStats::Info, $path="flow_stats"]);

    # 4. Đăng ký filter cột cho 8 luồng Core chuẩn của Zeek
    local f_conn: Log::Filter = [
        $name = "raw-conn",
        $path = "conn",
        $include = set("ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
                       "proto", "service", "duration", "orig_bytes", "resp_bytes",
                       "orig_pkts", "resp_pkts", "history", "conn_state", "missed_bytes")
    ];
    Log::remove_filter(Conn::LOG, "default");
    Log::add_filter(Conn::LOG, f_conn);

    local f_dns: Log::Filter = [
        $name = "raw-dns",
        $path = "dns",
        $include = set("ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
                       "proto", "query", "qtype_name", "rcode_name", "answers")
    ];
    Log::remove_filter(DNS::LOG, "default");
    Log::add_filter(DNS::LOG, f_dns);

    local f_http: Log::Filter = [
        $name = "raw-http",
        $path = "http",
        $include = set("ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
                       "method", "host", "uri", "user_agent", "status_code")
    ];
    Log::remove_filter(HTTP::LOG, "default");
    Log::add_filter(HTTP::LOG, f_http);

    local f_ssl: Log::Filter = [
        $name = "raw-ssl",
        $path = "ssl",
        $include = set("ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
                       "version", "cipher", "server_name", "validation_status")
    ];
    Log::remove_filter(SSL::LOG, "default");
    Log::add_filter(SSL::LOG, f_ssl);

    local f_files: Log::Filter = [
        $name = "raw-files",
        $path = "files",
        $include = set("ts", "fuid", "tx_hosts", "rx_hosts", "conn_uids", "source",
                       "mime_type", "filename", "duration", "is_orig",
                       "seen_bytes", "total_bytes", "missing_bytes", "timedout", "md5", "sha1")
    ];
    Log::remove_filter(Files::LOG, "default");
    Log::add_filter(Files::LOG, f_files);

    local f_weird: Log::Filter = [
        $name = "raw-weird",
        $path = "weird",
        $include = set("ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
                       "name", "addl", "notice", "peer", "source")
    ];
    Log::remove_filter(Weird::LOG, "default");
    Log::add_filter(Weird::LOG, f_weird);

    local f_ftp: Log::Filter = [
        $name = "raw-ftp",
        $path = "ftp",
        $include = set("ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
                       "user", "command", "arg", "mime_type", "file_size", "reply_code", "reply_msg")
    ];
    Log::remove_filter(FTP::LOG, "default");
    Log::add_filter(FTP::LOG, f_ftp);

    local f_ssh: Log::Filter = [
        $name = "raw-ssh",
        $path = "ssh",
        $include = set("ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
                       "version", "auth_success", "auth_attempts", "direction",
                       "client", "server", "cipher_alg", "mac_alg")
    ];
    Log::remove_filter(SSH::LOG, "default");
    Log::add_filter(SSH::LOG, f_ssh);

    # 5. Đăng ký filter cột cho 7 luồng Enterprise
    if ( NIDSFilter::enable_enterprise_logs ) {
        local f_smb: Log::Filter = [
            $name = "raw-smb",
            $path = "smb_files",
            $include = set("ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
                           "action", "name", "size")
        ];
        Log::remove_filter(SMB::FILES_LOG, "default");
        Log::add_filter(SMB::FILES_LOG, f_smb);

        @ifdef ( SMB::MAPPING_LOG )
            local f_smb_map: Log::Filter = [
                $name = "raw-smb-mapping",
                $path = "smb_mapping",
                $include = set("ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
                               "path", "service", "native_file_system", "share_type")
            ];
            Log::remove_filter(SMB::MAPPING_LOG, "default");
            Log::add_filter(SMB::MAPPING_LOG, f_smb_map);
        @endif

        @ifdef ( DCE_RPC::LOG )
            local f_dcerpc: Log::Filter = [
                $name = "raw-dcerpc",
                $path = "dce_rpc",
                $include = set("ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
                               "rtt", "named_pipe", "endpoint", "operation")
            ];
            Log::remove_filter(DCE_RPC::LOG, "default");
            Log::add_filter(DCE_RPC::LOG, f_dcerpc);
        @endif

        local f_krb: Log::Filter = [
            $name = "raw-krb",
            $path = "kerberos",
            $include = set("ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
                           "request_type", "client", "service", "success", "error_msg")
        ];
        Log::remove_filter(KRB::LOG, "default");
        Log::add_filter(KRB::LOG, f_krb);

        local f_ntlm: Log::Filter = [
            $name = "raw-ntlm",
            $path = "ntlm",
            $include = set("ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
                           "username", "hostname", "domainname", "success")
        ];
        Log::remove_filter(NTLM::LOG, "default");
        Log::add_filter(NTLM::LOG, f_ntlm);

        @ifdef ( LDAP::LOG )
            local f_ldap: Log::Filter = [
                $name = "raw-ldap",
                $path = "ldap",
                $include = set("ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
                               "message_id", "version", "opcode", "result",
                               "diagnostic_message", "object", "argument")
            ];
            Log::remove_filter(LDAP::LOG, "default");
            Log::add_filter(LDAP::LOG, f_ldap);
        @endif

        @ifdef ( LDAP::SEARCH_LOG )
            local f_ldap_search: Log::Filter = [
                $name = "raw-ldap-search",
                $path = "ldap_search",
                $include = set("ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
                               "message_id", "scope", "deref_aliases", "base_object",
                               "result_count", "result", "diagnostic_message", "filter", "attributes")
            ];
            Log::remove_filter(LDAP::SEARCH_LOG, "default");
            Log::add_filter(LDAP::SEARCH_LOG, f_ldap_search);
        @endif
    }
}
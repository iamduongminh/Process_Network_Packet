import hashlib
import ipaddress
import json
import os
import shutil
import struct
import subprocess
import tempfile
from collections import Counter, OrderedDict
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

PCAP_MAGIC_INFO = {
    b"\xd4\xc3\xb2\xa1": ("<", 1_000),  # little-endian, microseconds
    b"\xa1\xb2\xc3\xd4": (">", 1_000),  # big-endian, microseconds
    b"\x4d\x3c\xb2\xa1": ("<", 1),      # little-endian, nanoseconds
    b"\xa1\xb2\x3c\x4d": (">", 1),      # big-endian, nanoseconds
}
PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"


def _str_to_bool(val: Optional[str], default: bool = False) -> bool:
    if val is None:
        return default
    return val.strip().lower() in ("1", "true", "yes", "on")


def _parse_packet_meta(
    pkt: bytes, linktype: int
) -> Tuple[Optional[str], Optional[str], str, int, bool, bool, bool]:
    """Extract lightweight metadata solely for dedup_stats.json."""
    if linktype != 1 or len(pkt) < 14:
        return (None, None, "other", 0, False, False, False)

    eth_type = struct.unpack_from("!H", pkt, 12)[0]
    offset = 14
    for _ in range(2):  # handle up to QinQ VLAN tags
        if eth_type in (0x8100, 0x88A8) and len(pkt) >= offset + 4:
            eth_type = struct.unpack_from("!H", pkt, offset + 2)[0]
            offset += 4
        else:
            break

    if eth_type == 0x0800 and len(pkt) >= offset + 20:
        ver_ihl = pkt[offset]
        if (ver_ihl >> 4) != 4:
            return (None, None, "other", 0, False, False, False)
        ip_hl = (ver_ihl & 0x0F) * 4
        if ip_hl < 20 or len(pkt) < offset + ip_hl:
            return (None, None, "other", 0, False, False, False)
        ip_len = struct.unpack_from("!H", pkt, offset + 2)[0]
        ip_id = struct.unpack_from("!H", pkt, offset + 4)[0]
        proto_num = pkt[offset + 9]
        src_ip = ".".join(str(b) for b in pkt[offset + 12 : offset + 16])
        dst_ip = ".".join(str(b) for b in pkt[offset + 16 : offset + 20])
        is_zero_ipid = ip_id == 0
        l4_off = offset + ip_hl

        if proto_num == 6 and len(pkt) >= l4_off + 20:
            tcp_hl = ((pkt[l4_off + 12] >> 4) & 0x0F) * 4
            tcp_flags = pkt[l4_off + 13]
            payload_len = (
                max(0, ip_len - ip_hl - tcp_hl)
                if ip_len > 0
                else max(0, len(pkt) - l4_off - tcp_hl)
            )
            is_syn_only = bool((tcp_flags & 0x02) and not (tcp_flags & 0x10))
            is_rst = bool(tcp_flags & 0x04)
            return (src_ip, dst_ip, "tcp", payload_len, is_syn_only, is_rst, is_zero_ipid)
        if proto_num == 17 and len(pkt) >= l4_off + 8:
            payload_len = (
                max(0, ip_len - ip_hl - 8)
                if ip_len > 0
                else max(0, len(pkt) - l4_off - 8)
            )
            return (src_ip, dst_ip, "udp", payload_len, False, False, is_zero_ipid)
        if proto_num == 1:
            return (src_ip, dst_ip, "icmp", 0, False, False, is_zero_ipid)
        return (src_ip, dst_ip, f"ip_{proto_num}", 0, False, False, is_zero_ipid)

    if eth_type == 0x86DD and len(pkt) >= offset + 40:
        ip6_len = struct.unpack_from("!H", pkt, offset + 4)[0]
        next_hdr = pkt[offset + 6]
        src_ip = str(ipaddress.IPv6Address(pkt[offset + 8 : offset + 24]))
        dst_ip = str(ipaddress.IPv6Address(pkt[offset + 24 : offset + 40]))
        l4_off = offset + 40
        if next_hdr == 6 and len(pkt) >= l4_off + 20:
            tcp_hl = ((pkt[l4_off + 12] >> 4) & 0x0F) * 4
            tcp_flags = pkt[l4_off + 13]
            payload_len = max(0, ip6_len - tcp_hl)
            is_syn_only = bool((tcp_flags & 0x02) and not (tcp_flags & 0x10))
            is_rst = bool(tcp_flags & 0x04)
            return (src_ip, dst_ip, "tcp", payload_len, is_syn_only, is_rst, False)
        if next_hdr == 17 and len(pkt) >= l4_off + 8:
            return (src_ip, dst_ip, "udp", max(0, ip6_len - 8), False, False, False)
        return (src_ip, dst_ip, f"ip6_{next_hdr}", 0, False, False, False)

    return (None, None, "other", 0, False, False, False)


def deduplicate_libpcap(
    input_pcap: str,
    output_pcap: Optional[str],
    window_us: int,
    audit_only: bool = False,
) -> Dict[str, Any]:
    """Stream-deduplicate exact cloned frames inside a short time window."""
    if window_us <= 0:
        raise ValueError("window_us must be > 0 when invoking deduplicate_libpcap.")

    window_ns = int(window_us) * 1_000
    evict_horizon_ns = max(window_ns * 4, 10_000_000)

    total_pkts = 0
    kept_pkts = 0
    detected_dups = 0
    dropped_empty_dups = 0
    dropped_data_dups = 0
    dropped_syn_dups = 0
    dropped_rst_dups = 0
    dropped_non_tcp_dups = 0
    dropped_zero_ipid_dups = 0
    ip_counter: Counter = Counter()
    pair_counter: Counter = Counter()
    seen: "OrderedDict[Tuple[int, int, bytes], int]" = OrderedDict()
    max_ts_ns: Optional[int] = None

    write_file = (not audit_only) and (output_pcap is not None)
    f_out = open(output_pcap, "wb", buffering=1 << 20) if write_file else None
    try:
        with open(input_pcap, "rb", buffering=1 << 20) as f_in:
            ghdr = f_in.read(24)
            if len(ghdr) < 24:
                raise ValueError(f"Truncated libpcap global header: {input_pcap}")
            magic = ghdr[:4]
            if magic not in PCAP_MAGIC_INFO:
                raise ValueError(f"Unsupported libpcap magic: {magic.hex()}")
            endian, sub_to_ns = PCAP_MAGIC_INFO[magic]
            _, _, _, _, _, linktype = struct.unpack(f"{endian}HHiiII", ghdr[4:24])
            linktype_base = linktype & 0x0FFFFFFF

            if f_out is not None:
                f_out.write(ghdr)

            pkthdr_struct = struct.Struct(f"{endian}IIII")
            pkthdr_size = pkthdr_struct.size
            read_in = f_in.read
            write_out = f_out.write if f_out is not None else None
            blake2b = hashlib.blake2b

            while True:
                phdr = read_in(pkthdr_size)
                if not phdr:
                    break
                if len(phdr) < pkthdr_size:
                    raise ValueError(f"Truncated packet header at pkt {total_pkts} in {input_pcap}")
                ts_sec, ts_sub, incl_len, orig_len = pkthdr_struct.unpack(phdr)
                pkt_data = read_in(incl_len)
                if len(pkt_data) < incl_len:
                    raise ValueError(f"Truncated packet payload at pkt {total_pkts} in {input_pcap}")

                total_pkts += 1
                ts_ns = ts_sec * 1_000_000_000 + ts_sub * sub_to_ns
                if max_ts_ns is None or ts_ns > max_ts_ns:
                    max_ts_ns = ts_ns

                while seen:
                    _, oldest_ts = next(iter(seen.items()))
                    if max_ts_ns - oldest_ts > evict_horizon_ns:
                        seen.popitem(last=False)
                    else:
                        break

                key = (incl_len, orig_len, blake2b(pkt_data, digest_size=16).digest())
                prev_ts = seen.get(key)
                is_dup = (prev_ts is not None) and (abs(ts_ns - prev_ts) <= window_ns)

                if is_dup:
                    detected_dups += 1
                    src_ip, dst_ip, l4_proto, payload_len, is_syn_only, is_rst, is_zero_ipid = (
                        _parse_packet_meta(pkt_data, linktype_base)
                    )
                    if payload_len > 0:
                        dropped_data_dups += 1
                    else:
                        dropped_empty_dups += 1
                    if is_zero_ipid:
                        dropped_zero_ipid_dups += 1
                    if l4_proto != "tcp":
                        dropped_non_tcp_dups += 1
                    else:
                        if is_rst:
                            dropped_rst_dups += 1
                        if is_syn_only:
                            dropped_syn_dups += 1
                    if src_ip and dst_ip:
                        ip_counter[src_ip] += 1
                        ip_counter[dst_ip] += 1
                        pair_counter[f"{src_ip} -> {dst_ip}"] += 1
                    seen.move_to_end(key)
                    if not write_file:
                        kept_pkts += 1
                else:
                    seen[key] = ts_ns
                    seen.move_to_end(key)
                    kept_pkts += 1
                    if write_out is not None:
                        write_out(phdr)
                        write_out(pkt_data)
    finally:
        if f_out is not None:
            f_out.close()

    return {
        "enabled": True,
        "audit_only": bool(audit_only),
        # Khi audit_only=True, file PCAP đưa vào Zeek không bị khử trùng nên dedup_window_us thực tế = 0
        "dedup_window_us": 0 if audit_only else int(window_us),
        "audit_window_us": int(window_us),
        "total_packets": total_pkts,
        "kept_packets": kept_pkts,
        "dropped_packets": detected_dups if not audit_only else 0,
        "detected_duplicates": detected_dups,
        "dropped_empty_dups": dropped_empty_dups,
        "dropped_data_dups": dropped_data_dups,
        "dropped_syn_dups": dropped_syn_dups,
        "dropped_rst_dups": dropped_rst_dups,
        "dropped_non_tcp_dups": dropped_non_tcp_dups,
        "dropped_zero_ipid_dups": dropped_zero_ipid_dups,
        "top_ips": dict(ip_counter.most_common(15)),
        "top_pairs": dict(pair_counter.most_common(15)),
    }


def _convert_pcapng_to_libpcap(input_pcapng: str, output_pcap: str) -> None:
    editcap_bin = shutil.which("editcap")
    if not editcap_bin:
        raise RuntimeError("editcap is not installed; cannot convert PCAPNG for binary deduplication.")
    with open(input_pcapng, "rb") as f_in, open(output_pcap, "wb") as f_out:
        res = subprocess.run(
            [editcap_bin, "-F", "pcap", "-", "-"],
            stdin=f_in,
            stdout=f_out,
            stderr=subprocess.PIPE,
            check=False,
        )
    if res.returncode != 0:
        err_text = res.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"editcap failed (exit={res.returncode}): {err_text}")


def extract_pcap_to_bronze(
    pcap_path: str,
    output_dir: str,
    zeek_filter_path: str,
    enable_enterprise_logs: bool = True,
    dedup_window_us: Optional[int] = None,
    dedup_audit_only: Optional[bool] = None,
) -> Dict[str, Any]:
    """
    Khử trùng khung tin (tuỳ chọn), chạy Zeek với zeek_filter.zeek qua stdin (-r -) để tránh lỗi AppArmor,
    ghi các file *.log JSON cùng dedup_stats.json vào output_dir và trả về từ điển thống kê khử trùng.
    """
    zeek_bin = shutil.which("zeek")
    if not zeek_bin:
        raise RuntimeError(
            "Không tìm thấy lệnh 'zeek' trong PATH. "
            "Nếu trước đây bạn chạy Zeek qua Docker container, hãy khôi phục pcap_extractor.py gốc bằng: "
            "git show HEAD:src/ingestion/zeek/pcap_extractor.py"
        )

    abs_pcap = os.path.abspath(pcap_path)
    abs_filter = os.path.abspath(zeek_filter_path)
    out_path = Path(output_dir)
    out_path.mkdir(parents=True, exist_ok=True)

    # Dọn log và thống kê cũ để tránh trộn dữ liệu khi chạy --force
    for stale in out_path.glob("*.log"):
        stale.unlink()
    stale_dedup = out_path / "dedup_stats.json"
    if stale_dedup.exists():
        stale_dedup.unlink()

    window_us = (
        int(dedup_window_us)
        if dedup_window_us is not None
        else int(os.getenv("PCAP_DEDUP_WINDOW_US", "0"))
    )
    audit_only = (
        bool(dedup_audit_only)
        if dedup_audit_only is not None
        else _str_to_bool(os.getenv("PCAP_DEDUP_AUDIT_ONLY"), default=False)
    )

    with open(abs_pcap, "rb") as f_magic:
        magic = f_magic.read(4)

    dedup_stats: Dict[str, Any] = {
        "enabled": False,
        "audit_only": audit_only,
        "dedup_window_us": 0,
        "audit_window_us": max(window_us, 0),
        "reason": "disabled_by_config",
    }

    temp_files = []
    zeek_input_pcap = abs_pcap

    try:
        if window_us > 0:
            dedup_src = abs_pcap
            if magic == PCAPNG_MAGIC:
                if shutil.which("editcap"):
                    fd_conv, conv_path = tempfile.mkstemp(prefix="zeek_conv_", suffix=".pcap")
                    os.close(fd_conv)
                    temp_files.append(conv_path)
                    print("  [Dedup] Converting PCAPNG -> libpcap via editcap for deduplication...")
                    _convert_pcapng_to_libpcap(abs_pcap, conv_path)
                    dedup_src = conv_path
                    dedup_stats_converted = True
                else:
                    print(
                        "  [Dedup] WARNING: PCAPNG requires 'editcap' for binary deduplication; "
                        "skipping dedup and feeding original PCAPNG to Zeek."
                    )
                    dedup_stats["reason"] = "pcapng_requires_editcap_for_dedup"
                    dedup_src = ""
                    dedup_stats_converted = False
            elif magic in PCAP_MAGIC_INFO:
                dedup_stats_converted = False
            else:
                raise ValueError(f"Unsupported capture magic bytes: {magic.hex()}")

            if dedup_src:
                mode_label = "AUDIT-ONLY" if audit_only else "DROP"
                print(f"  [Dedup] Scanning frames ({mode_label}, window=±{window_us} us)...")
                out_dedup_path: Optional[str] = None
                if not audit_only:
                    fd_dedup, out_dedup_path = tempfile.mkstemp(prefix="zeek_dedup_", suffix=".pcap")
                    os.close(fd_dedup)
                    temp_files.append(out_dedup_path)

                dedup_stats = deduplicate_libpcap(
                    input_pcap=dedup_src,
                    output_pcap=out_dedup_path,
                    window_us=window_us,
                    audit_only=audit_only,
                )
                if dedup_stats_converted:
                    dedup_stats["converted_from_pcapng"] = True

                print(
                    f"  [Dedup] total={dedup_stats['total_packets']:,}, "
                    f"detected_dups={dedup_stats['detected_duplicates']:,}, "
                    f"dropped={dedup_stats['dropped_packets']:,}, "
                    f"kept={dedup_stats['kept_packets']:,} "
                    f"(empty={dedup_stats['dropped_empty_dups']:,}, "
                    f"data={dedup_stats['dropped_data_dups']:,}, "
                    f"syn={dedup_stats['dropped_syn_dups']:,}, "
                    f"rst={dedup_stats['dropped_rst_dups']:,}, "
                    f"zero_ipid={dedup_stats['dropped_zero_ipid_dups']:,})"
                )
                if (not audit_only) and out_dedup_path is not None:
                    zeek_input_pcap = out_dedup_path

        # Ghi dedup_stats.json trước khi chạy Zeek để BronzeGovernance tự tải lên MinIO
        with open(stale_dedup, "w", encoding="utf-8") as f_stats:
            json.dump(dedup_stats, f_stats, indent=2)

        ent_flag = "T" if enable_enterprise_logs else "F"
        cmd = [
            zeek_bin,
            "-C",
            "-r",
            "-",
            abs_filter,
            f"NIDSFilter::enable_enterprise_logs={ent_flag}",
        ]
        # Đọc PCAP qua stdin để tránh profile AppArmor chặn Zeek mở file trực tiếp
        with open(zeek_input_pcap, "rb") as f_pcap:
            res = subprocess.run(
                cmd,
                stdin=f_pcap,
                cwd=str(out_path),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
            )
        if res.returncode != 0:
            err_text = res.stderr.decode("utf-8", errors="replace").strip()
            raise RuntimeError(f"Zeek failed (exit={res.returncode}): {err_text}")

        return dedup_stats
    finally:
        for tmp_path in temp_files:
            if os.path.exists(tmp_path):
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
import os
import gzip
import shutil
import subprocess

PCAP_MAGICS = {
    b"\xa1\xb2\xc3\xd4", b"\xd4\xc3\xb2\xa1",  # standard libpcap (us)
    b"\xa1\xb2\x3c\x4d", b"\x4d\x3c\xb2\xa1",  # nanosecond libpcap (ns)
}
PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"
GZIP_MAGIC = b"\x1f\x8b"

def sanitize_pcap(pcap_path: str, work_dir: str) -> str:
    """Kiểm tra Magic Bytes và tự động chuẩn hóa về định dạng libpcap chuẩn"""
    if not os.path.exists(pcap_path) or os.path.getsize(pcap_path) < 24:
        raise ValueError(f"File PCAP không tồn tại hoặc quá nhỏ (rỗng/hỏng header): {pcap_path}")

    with open(pcap_path, "rb") as f:
        header = f.read(4)

    target_pcap = pcap_path

    # 1. Giải nén nếu là file .gz
    if header.startswith(GZIP_MAGIC):
        decompressed_path = os.path.join(work_dir, "decompressed.pcap")
        with gzip.open(pcap_path, "rb") as f_in, open(decompressed_path, "wb") as f_out:
            shutil.copyfileobj(f_in, f_out)
        target_pcap = decompressed_path
        with open(target_pcap, "rb") as f:
            header = f.read(4)

    # 2. Chuyển đổi sang libpcap chuẩn nếu là PCAPNG hoặc định dạng lạ
    if header == PCAPNG_MAGIC or header not in PCAP_MAGICS:
        if shutil.which("editcap") is None:
            raise RuntimeError(
                f"File {os.path.basename(pcap_path)} không phải libpcap chuẩn (Magic: {header.hex()}). "
                "Cài đặt 'wireshark-common' (editcap) để tự động chuyển đổi."
            )
        sanitized_path = os.path.join(work_dir, "sanitized_libpcap.pcap")
        subprocess.run(["editcap", "-F", "libpcap", target_pcap, sanitized_path], check=True)
        return sanitized_path

    return target_pcap

def extract_pcap_to_bronze(pcap_path: str, bronze_output_dir: str, zeek_script_path: str) -> str:
    if os.path.exists(bronze_output_dir):
        shutil.rmtree(bronze_output_dir)
    os.makedirs(bronze_output_dir, exist_ok=True)

    # Tiền kiểm & chuẩn hóa định dạng trước khi đưa vào Zeek
    valid_pcap = sanitize_pcap(pcap_path, bronze_output_dir)

    # Dùng cờ -C để bỏ qua lỗi TCP checksum offloading
    cmd = ["zeek", "-C", "-r", os.path.abspath(valid_pcap), os.path.abspath(zeek_script_path)]
    print(f"[Bronze] Đang bóc tách gói tin bằng Zeek: {os.path.basename(pcap_path)} ...")
    subprocess.run(cmd, cwd=bronze_output_dir, check=True)

    # Xóa file tạm trung gian (nếu có) để tầng Bronze chỉ giữ lại các file .log
    for tmp_name in ("decompressed.pcap", "sanitized_libpcap.pcap"):
        tmp_file = os.path.join(bronze_output_dir, tmp_name)
        if os.path.exists(tmp_file):
            os.remove(tmp_file)

    return bronze_output_dir
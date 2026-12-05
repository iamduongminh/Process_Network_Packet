#!/usr/bin/env bash
set -euo pipefail

PROJECT_ROOT="/home/dminh14/Documents/source_code/Process_Network_Packet"
DEFAULT_PCAP_DIR="${PROJECT_ROOT}/data/raw/CIC-IDS-2017/pcap"
OUT_BASE="${PROJECT_ROOT}/data/raw/reference/zeek"
FILTER_SCRIPT="${PROJECT_ROOT}/src/ingestion/zeek/zeek_filter.zeek"

MODE="both"              # default | filtered | both
ENTERPRISE_FLAG="T"      # T | F
SINGLE_PCAP=""

usage() {
  cat <<EOF
Cách dùng: bash tests/zeek_benchmark.sh [TÙY CHỌN]

Tùy chọn:
  --mode <default|filtered|both>   Chế độ chạy (mặc định: both)
  --pcap <đường_dẫn_file.pcap>     Chạy riêng 1 file PCAP (mặc định: chạy cả 5 ngày CIC-IDS-2017)
  --no-enterprise                  Tắt 7 luồng Enterprise AD (NIDSFilter::enable_enterprise_logs=F)
  --out-dir <thư_mục_đích>         Thư mục xuất kết quả (mặc định: data/raw/reference/zeek)
  -h, --help                       Hiển thị hướng dẫn 
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --mode)
      MODE="$2"
      shift 2
      ;;
    --pcap)
      SINGLE_PCAP="$2"
      shift 2
      ;;
    --no-enterprise)
      ENTERPRISE_FLAG="F"
      shift
      ;;
    --out-dir)
      OUT_BASE="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "[ERROR] Tham số không hợp lệ: $1"
      usage
      exit 1
      ;;
  esac
done

if [[ "$MODE" != "default" && "$MODE" != "filtered" && "$MODE" != "both" ]]; then
  echo "[ERROR] --mode phải là 'default', 'filtered' hoặc 'both' (nhận được: $MODE)"
  exit 1
fi

declare -a PCAP_PATHS=()
if [[ -n "$SINGLE_PCAP" ]]; then
  PCAP_PATHS=("$SINGLE_PCAP")
else
  for day in Monday Tuesday Wednesday Thursday Friday; do
    PCAP_PATHS+=("${DEFAULT_PCAP_DIR}/${day}-WorkingHours.pcap")
  done
fi

mkdir -p "$OUT_BASE"

run_one() {
  local run_type="$1"
  local pcap_path="$2"
  local out_dir="$3"
  local time_report="${out_dir}/time_report.txt"

  rm -rf "$out_dir"
  mkdir -p "$out_dir"

  echo "-----------------------------------------------------------------"
  echo "[${run_type^^}] File: $(basename "$pcap_path") -> ${out_dir}"

  if [[ "$run_type" == "default" ]]; then
    /usr/bin/time -v -o "$time_report" \
      zeek -C -r "$pcap_path" "Log::default_logdir=${out_dir}"
  else
    /usr/bin/time -v -o "$time_report" \
      zeek -C -r "$pcap_path" "$FILTER_SCRIPT" \
      "NIDSFilter::enable_enterprise_logs=${ENTERPRISE_FLAG}" \
      "Log::default_logdir=${out_dir}"
  fi

  # Xóa các file .log 0 byte (nếu có)
  find "$out_dir" -maxdepth 1 -type f -name "*.log" -size 0 -delete

  grep -E "Elapsed \(wall clock\)|User time|System time|Percent of CPU|Maximum resident set size|File system inputs|File system outputs|Exit status" "$time_report" || true

  local log_count total_lines dir_size
  log_count=$(find "$out_dir" -maxdepth 1 -type f -name "*.log" | wc -l)
  total_lines=$(cat "${out_dir}"/*.log 2>/dev/null | wc -l || echo 0)
  dir_size=$(du -sh "$out_dir" | awk '{print $1}')
  echo "  -> Số file .log: ${log_count} | Tổng dòng log: ${total_lines} | Dung lượng thư mục: ${dir_size}"
}

for pcap_path in "${PCAP_PATHS[@]}"; do
  if [[ ! -f "$pcap_path" ]]; then
    echo "[SKIP] Không tìm thấy file: $pcap_path"
    continue
  fi

  stem="$(basename "${pcap_path%.pcap}")"
  echo "================================================================="
  echo "BENCHMARK PCAP: ${stem}.pcap (mode=${MODE}, enterprise_logs=${ENTERPRISE_FLAG})"

  if [[ "$MODE" == "default" || "$MODE" == "both" ]]; then
    run_one "default" "$pcap_path" "${OUT_BASE}/${stem}_default"
  fi

  if [[ "$MODE" == "filtered" || "$MODE" == "both" ]]; then
    run_one "filtered" "$pcap_path" "${OUT_BASE}/${stem}_filtered"
  fi
done

echo "================================================================="
echo "Hoàn tất benchmark. Tổng hợp dung lượng tại ${OUT_BASE}:"
du -sh "${OUT_BASE}"/* 2>/dev/null || true
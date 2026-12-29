#!/usr/bin/env bash
set -euo pipefail

PROJECT_ROOT="/home/dminh14/Documents/source_code/Process_Network_Packet"
PCAP_DIR="${PROJECT_ROOT}/data/raw/CIC-IDS-2017/pcap"
SMOKE_PCAP_DIR="${SMOKE_PCAP_DIR:-${HOME}/pcap_debug}"
ZEEK_SCRIPT="${PROJECT_ROOT}/src/ingestion/zeek/zeek_filter.zeek"
PYTHON_BIN="${PROJECT_ROOT}/.venv/bin/python"
LOG_DIR="${PROJECT_ROOT}/logs"

# Đồng bộ phiên bản mô hình (bronze_governance + storage_manager) & cửa sổ khử trùng
export DATA_MODEL_VERSION="${DATA_MODEL_VERSION:-dm_v2.0}"
export PCAP_DEDUP_WINDOW_US="${PCAP_DEDUP_WINDOW_US:-${DEDUP_WINDOW_US:-0}}"

# RUN_MODE: full | smoke | both
RUN_MODE="${RUN_MODE:-full}"
FORCE_APPEND="${FORCE_APPEND:-0}"

if [[ ! -x "$PYTHON_BIN" ]]; then
  PYTHON_BIN="python3"
fi

format_duration() {
  local s="$1"
  printf "%02d:%02d:%02d" "$((s / 3600))" "$(((s % 3600) / 60))" "$((s % 60))"
}

run_day() {
  local day="$1"
  local mode="$2"
  shift 2
  local extra_args=("$@")

  local ts_tag log_file start_ts end_ts elapsed rc
  ts_tag="$(date +%Y%m%d_%H%M%S)"
  mkdir -p "$LOG_DIR"
  log_file="${LOG_DIR}/cic2017_${day}_${ts_tag}.log"

  start_ts="$(date +%s)"
  echo "=== [Timer] START ${day} (mode=${mode}, extra=${extra_args[*]:-none}) at $(date '+%F %T') | log=${log_file} ==="

  set +e
  "$PYTHON_BIN" -m src.processing.batch_pipeline \
    --pcap "${PCAP_DIR}/${day}-WorkingHours.pcap" \
    --mode "$mode" \
    "${extra_args[@]}" 2>&1 | tee "$log_file"
  rc="${PIPESTATUS[0]}"
  set -e

  end_ts="$(date +%s)"
  elapsed=$((end_ts - start_ts))
  echo "=== [Timer] END ${day} | rc=${rc} | elapsed=$(format_duration "$elapsed") (${elapsed}s) ==="
  return "$rc"
}

run_smoke_test() {
  echo "=== [Smoke Test] Kiểm tra zeek_filter.zeek trên các tệp .pcap mẫu ==="
  if ! command -v zeek >/dev/null 2>&1; then
    echo "  [Skip] Chưa thấy lệnh 'zeek' trong PATH; bỏ qua smoke-test cục bộ."
    return 0
  fi

  local tmp_root
  tmp_root="$(mktemp -d)"
  trap "rm -rf '${tmp_root}'; trap - RETURN" RETURN

  local samples=(
    "wed_35224_35138.pcap"
    "thu_40693.pcap"
    "thu_56810.pcap"
    "tue_52548.pcap"
    "thu_1815_bg.pcap"
    "thu_g2_165_sample.pcap"
    "thu_46932.pcap"
  )

  local tested=0
  for sample in "${samples[@]}"; do
    local fpath="${SMOKE_PCAP_DIR}/${sample}"
    if [[ ! -f "$fpath" ]]; then
      echo "  [Skip] Không thấy mẫu: ${fpath}"
      continue
    fi
    local out_dir="${tmp_root}/${sample%.pcap}"
    mkdir -p "$out_dir"
    echo "  -> Đang kiểm thử ${sample}..."
    (cd "$out_dir" && zeek -C -r - "$ZEEK_SCRIPT" < "$fpath")

    "$PYTHON_BIN" - "$out_dir" "$sample" <<'PY'
import json, pathlib, sys
out_dir = pathlib.Path(sys.argv[1])
sample = sys.argv[2]
conn_path = out_dir / "conn.log"
fs_path = out_dir / "flow_stats.log"
assert conn_path.exists() and fs_path.exists(), f"{sample}: thiếu conn.log hoặc flow_stats.log"
conn_rows = [json.loads(line) for line in conn_path.read_text().splitlines() if line.strip()]
fs_rows = [json.loads(line) for line in fs_path.read_text().splitlines() if line.strip()]
req_conn = {"orig_ip_bytes", "resp_ip_bytes"}
req_fs = {
    "fwd_ip_bytes", "bwd_ip_bytes", "fwd_payload_bytes", "bwd_payload_bytes",
    "first_pkt_ts", "last_pkt_ts", "obs_duration", "neg_iat_count",
    "orig_syn_count", "resp_synack_count", "orig_isn_change_count",
    "resp_isn_change_count", "synack_before_syn_count", "max_synack_lead_us",
    "gt_1500_pkt_count", "dup_pkt_count", "dup_data_pkt_count",
    "orig_psh_pkts", "resp_psh_pkts", "orig_urg_pkts", "resp_urg_pkts",
    "null_pkt_count", "xmas_pkt_count",
}
if conn_rows:
    missing_c = req_conn - set(conn_rows[0].keys())
    assert not missing_c, f"{sample}: conn.log thiếu {sorted(missing_c)}"
if fs_rows:
    missing_f = req_fs - set(fs_rows[0].keys())
    assert not missing_f, f"{sample}: flow_stats.log thiếu {sorted(missing_f)}"
print(f"     OK ({sample}): conn={len(conn_rows)} rows, flow_stats={len(fs_rows)} rows")
PY
    tested=$((tested + 1))
  done

  echo "=== [Smoke Test] Hoàn tất (${tested} mẫu) ==="
}

cd "$PROJECT_ROOT"

if [[ "$RUN_MODE" == "smoke" ]]; then
  run_smoke_test
  exit 0
fi

if [[ "$RUN_MODE" == "both" ]]; then
  run_smoke_test
fi

PIPELINE_START="$(date +%s)"
echo "=== Cấu hình chạy: DATA_MODEL_VERSION=${DATA_MODEL_VERSION}, PCAP_DEDUP_WINDOW_US=${PCAP_DEDUP_WINDOW_US}, SPARK_DRIVER_MEMORY=${SPARK_DRIVER_MEMORY:-4g} ==="

# 0. Đảm bảo hạ tầng Docker đang hoạt động
docker compose -f deploy/docker-compose.yml up -d

# 1. File đầu tiên (Monday): overwrite để khởi tạo lại schema mới
run_day "Monday" "overwrite" --force

# 2. 3 ngày tiếp theo (Tuesday, Wednesday, Thursday): append nối tiếp dữ liệu
extra_flags=()
if [[ "$FORCE_APPEND" == "1" ]]; then
  extra_flags+=(--force)
fi

for day in Tuesday Wednesday Thursday; do
  run_day "$day" "append" "${extra_flags[@]}"
done

# 3. File cuối cùng (Friday): append + nén gộp file nhỏ (compaction) + kiểm tra metadata
run_day "Friday" "append" "${extra_flags[@]}" --maintain --inspect-metadata

PIPELINE_END="$(date +%s)"
TOTAL_ELAPSED=$((PIPELINE_END - PIPELINE_START))
echo "=== [Timer] TOTAL 5-day pipeline elapsed=$(format_duration "$TOTAL_ELAPSED") (${TOTAL_ELAPSED}s) ==="
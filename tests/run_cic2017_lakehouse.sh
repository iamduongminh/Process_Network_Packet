#!/usr/bin/env bash
set -euo pipefail

PROJECT_ROOT="/home/dminh14/Documents/source_code/Process_Network_Packet"
PCAP_DIR="${PROJECT_ROOT}/data/raw/CIC-IDS-2017/pcap"
PYTHON_BIN="${PROJECT_ROOT}/.venv/bin/python"

if [[ ! -x "$PYTHON_BIN" ]]; then
  PYTHON_BIN="python3"
fi

cd "$PROJECT_ROOT"

# 0. Đảm bảo hạ tầng Docker đang hoạt động
docker compose -f deploy/docker-compose.yml up -d

# 1. File đầu tiên (Monday): overwrite để khởi tạo lại schema 16 luồng mới
"$PYTHON_BIN" -m src.processing.batch_pipeline \
  --pcap "${PCAP_DIR}/Monday-WorkingHours.pcap" \
  --mode overwrite \
  --force

# 2. 3 ngày tiếp theo (Tuesday, Wednesday, Thursday): append nối tiếp dữ liệu
for day in Tuesday Wednesday Thursday; do
  "$PYTHON_BIN" -m src.processing.batch_pipeline \
    --pcap "${PCAP_DIR}/${day}-WorkingHours.pcap" \
    --mode append
done

# 3. File cuối cùng (Friday): append + nén gộp file nhỏ (compaction) + kiểm tra metadata
"$PYTHON_BIN" -m src.processing.batch_pipeline \
  --pcap "${PCAP_DIR}/Friday-WorkingHours.pcap" \
  --mode append \
  --maintain \
  --inspect-metadata
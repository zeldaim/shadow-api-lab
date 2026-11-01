#!/usr/bin/env bash
# 시뮬레이션 한 번 실행 (Git Bash): 미러링 시작 → 트래픽 · 스캔 → 미러링 종료 → Zeek → 판정 보고서
set -euo pipefail
cd "$(dirname "$0")"
export MSYS_NO_PATHCONV=1

RUN_DIR="./runs/$(date +%Y%m%d-%H%M%S)"
export RUN_DIR
mkdir -p "$RUN_DIR/zeek"
echo "결과 폴더: $RUN_DIR"

docker compose up -d api sniffer
sleep 3
docker compose run --rm traffic
docker compose run --rm scanner
sleep 2
docker compose stop sniffer          # tcpdump 종료 → pcap 마무리
docker compose run --rm zeek
docker compose down

python analyze.py \
  --http-log "$RUN_DIR/zeek/http.log" \
  --scan "$RUN_DIR/scan.json" \
  --inventory inventory/shop-api_inventory.ndjson \
  --inventory inventory/deprecated.ndjson \
  --exclude-ua lab-scanner \
  -o "$RUN_DIR/report.md" > /dev/null

echo "보고서: $RUN_DIR/report.md"

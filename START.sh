#!/usr/bin/env bash
# Shadow/Zombie API 랩 — 처음부터 끝까지 한 번에.
#   ① 가짜 쇼핑몰 띄움 → ② 미러링 시작 → ③ 트래픽·스캔 → ④ Zeek → ⑤ 판정 → ⑥ 대시보드+보고서 생성
#   마지막에 Streamlit 실시간 대시보드까지 띄운다.
#
# 쓰는 법 (Git Bash): bash START.sh
# 멈추는 법:          bash STOP.sh
set -euo pipefail
cd "$(dirname "$0")"
export MSYS_NO_PATHCONV=1

echo "────────────────────────────────────────"
echo " Shadow/Zombie API 랩 시작"
echo "────────────────────────────────────────"

# 1~5: 시뮬레이션(미러링→트래픽→스캔→Zeek→판정)을 run_sim.sh 가 한다
echo "[1/3] 시뮬레이션 (미러링·트래픽·스캔·Zeek·판정)"
bash run_sim.sh

# 가장 최근 run 폴더
RUN_DIR="$(ls -td ./runs/*/ | head -1)"
echo "  최근 run: $RUN_DIR"

# 6: 대시보드 HTML + 규칙 보고서 생성
echo "[2/3] 대시보드·보고서 생성"
SBOM="sbom/summary.md"   # SBOM 요약이 있으면 자동 연결 (없으면 건너뜀)
SBOM_ARG=""; [ -f "$SBOM" ] && SBOM_ARG="--sbom-summary $SBOM"
python dashboard.py \
  --http-log "$RUN_DIR/zeek/http.log" \
  --scan "$RUN_DIR/scan.json" \
  --inventory inventory/shop-api_inventory.ndjson \
  --inventory inventory/deprecated.ndjson \
  $SBOM_ARG \
  --exclude-ua lab-scanner \
  --title "Shadow API 통합 대시보드" \
  -o "$RUN_DIR"

# 7: 실시간 대시보드 (Streamlit) — 이미 떠 있으면 건너뜀
echo "[3/3] 실시간 대시보드"
if curl -s -o /dev/null http://localhost:8501/ 2>/dev/null; then
  echo "  이미 떠 있음: http://localhost:8501"
else
  nohup python -m streamlit run app_dashboard.py \
    --server.headless true --server.port 8501 --browser.gatherUsageStats false \
    > /tmp/streamlit.log 2>&1 &
  sleep 10
  echo "  띄움: http://localhost:8501"
fi

echo "────────────────────────────────────────"
echo " 완료"
echo "  · 한 장 보고서(HTML): $RUN_DIR/dashboard.html   (더블클릭)"
echo "  · 규칙 보고서(MD)   : $RUN_DIR/report.md"
echo "  · 실시간 대시보드    : http://localhost:8501"
echo "────────────────────────────────────────"

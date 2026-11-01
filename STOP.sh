#!/usr/bin/env bash
# 랩 전부 멈추기: 시뮬레이션 컨테이너 + Streamlit
cd "$(dirname "$0")"
export MSYS_NO_PATHCONV=1

echo "시뮬레이션 컨테이너 내리는 중..."
docker compose down 2>/dev/null || true

echo "Streamlit 멈추는 중..."
# 8501 포트를 쓰는 streamlit 프로세스 종료 (Windows)
taskkill //F //FI "WINDOWTITLE eq streamlit*" 2>/dev/null || true
pkill -f "streamlit run app_dashboard" 2>/dev/null || true

echo "멈춤 완료. (crAPI 는 따로: cd crapi && docker compose -p crapi down)"

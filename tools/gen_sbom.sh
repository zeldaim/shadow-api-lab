#!/usr/bin/env bash
# SBOM 생성 + 취약점 대조 (트랙 C — CycloneDX 중심)
#
# 흐름: 컨테이너 이미지 --(Syft)--> CycloneDX BOM --(Grype)--> 취약점 목록
#        그리고 BOM 을 Dependency-Track 에 올리면 지속 감시가 된다.
#
# 사용:
#   bash tools/gen_sbom.sh crapi/crapi-identity:latest           # 이미지 하나
#   bash tools/gen_sbom.sh crapi/crapi-identity:latest runs/sbom # 출력 폴더 지정
#
# 필요 도구(한 번 설치):
#   Syft:  curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sh -s -- -b /usr/local/bin
#   Grype: curl -sSfL https://raw.githubusercontent.com/anchore/grype/main/install.sh | sh -s -- -b /usr/local/bin
#   (대안) Trivy 올인원 / cdxgen(CycloneDX 공식 생성기)
set -euo pipefail

IMAGE="${1:?사용법: bash tools/gen_sbom.sh <이미지> [출력폴더]}"
OUT="${2:-runs/sbom}"
mkdir -p "$OUT"
SAFE=$(echo "$IMAGE" | tr '/:' '__')

echo "[1/2] Syft 로 CycloneDX SBOM 생성: $IMAGE"
# CycloneDX(JSON) = OWASP 표준. SPDX 가 필요하면 -o spdx-json 도 함께.
# 스펙 버전을 @1.5 로 고정: 최신 Syft 는 1.7 로 뽑는데 Dependency-Track 4.12 는
# 1.6 까지만 읽어 업로드가 400 난다. 1.5 는 DT·대부분 도구가 다 지원(내용 동일).
CDX_SPEC="${CDX_SPEC:-1.5}"
syft "$IMAGE" -o "cyclonedx-json@${CDX_SPEC}=$OUT/${SAFE}.cdx.json"

echo "[2/2] Grype 로 취약점 대조 (생성한 SBOM 을 그대로 입력)"
grype "sbom:$OUT/${SAFE}.cdx.json" -o table | tee "$OUT/${SAFE}.vuln.txt"

# 대시보드 연동: JSON 으로도 뽑아 summary.md 생성 (부품 취약점이 대시보드에 뜨게)
echo "[+] 대시보드용 summary.md 생성"
grype "sbom:$OUT/${SAFE}.cdx.json" -o json > "$OUT/${SAFE}.grype.json"
python3 "$(dirname "$0")/summarize_grype.py" "$OUT/${SAFE}.grype.json" \
        -o "$OUT/summary.md" --image "$IMAGE" || echo "(summary 생성 실패 — python3 확인)"

echo
echo "완료:"
echo "  SBOM(CycloneDX): $OUT/${SAFE}.cdx.json"
echo "  취약점 표:       $OUT/${SAFE}.vuln.txt"
echo "  대시보드 요약:   $OUT/summary.md   ← app_dashboard.py 의 'SBOM summary.md' 경로에 지정"
echo
echo "다음: 이 .cdx.json 을 Dependency-Track 에 올리면 지속 감시 + 대시보드."
echo "  1) docker compose -f tools/docker-compose.dtrack.yml up -d"
echo "  2) http://localhost:8082 접속 → 로그인(admin/admin) → 프로젝트 생성"
echo "  3) 프로젝트에 BOM 업로드 (UI 또는 API /api/v1/bom)"

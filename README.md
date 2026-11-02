# Shadow / Zombie API 탐지 시뮬레이션

명세(인벤토리) + 능동 스캔 + 트래픽 미러링(Zeek)으로 Shadow · Zombie API를 판정하는 흐름을 로컬에서 끝까지 돌려 본다.
실습망(pfSense)에서는 **미러링 위치와 스캐너 위치만** 바꾸면 같은 분석을 그대로 쓴다.

## 구성

```
[traffic: 정상 5 · 옛 앱 1 · 공격자 1] ─┐
[scanner: 토큰 없이 / 토큰 들고]  ──────┼─▶ [api: 8000 쇼핑몰 · 9000 옛 관리 서버]
                                         │        │ (같은 네트워크를 엿봄 = 미러링)
                                         │   [sniffer: tcpdump] → capture.pcap → [zeek] → http.log
                                         └──────────────────────────────────────────────┐
inventory/ (명세 16 + deprecated 3) ─────────────▶ analyze.py ◀── scan.json ◀───────────┘
                                                        └─▶ report.md
```

| 파일 | 역할 |
|---|---|
| `app/mock_api.py` | 가짜 쇼핑몰 (팀 쇼핑몰 경로 구조 흉내, 실제 DB · 명령 실행 없음) |
| `app/traffic.py` | 정상 · 옛 앱 · 공격자 트래픽 |
| `app/scanner.py` | 능동 스캔 (ffuf · kiterunner 대신 시뮬레이션용) |
| `inventory/shop-api_inventory.ndjson` | 팀 `openapi.yaml`로 만든 명세 목록 (v2 16개) |
| `inventory/deprecated.ndjson` | v2로 대체된 옛 API (v1 2개, v0 1개) → Zombie 판정 기준 |
| `analyze.py` | Zeek http.log + 스캔 + 인벤토리 → 판정 보고서 |
| `run_sim.sh` | 전체 실행 |

## 실행

```bash
# Docker Desktop 켜고, Git Bash에서
bash run_sim.sh
# → runs/<시각>/report.md
```

## 대시보드 (데모 — 샘플 데이터 포함)

`sample/` + `sbom/summary.md` 가 들어있어 **바로 화면을 볼 수 있다**(스크린샷용):

```bash
pip install streamlit anthropic        # 대시보드 + (선택) LLM
streamlit run app_dashboard.py
```
사이드바 경로를 샘플로 지정:
- http.log → `sample/zeek/http.log`
- scan.json → `sample/scan.json`
- 인벤토리 폴더 → `inventory`
- SBOM summary.md → `sbom/summary.md`

→ KPI(Shadow·Zombie·부품 Critical) · 위험순위(BOLA 열거 `max_ids` 포함) · 규칙기반 보고서가 뜬다.
**LLM 보고서**: `ANTHROPIC_API_KEY` 를 환경변수로 넣으면 "LLM 보고서 생성(Claude)" 버튼으로 경영진용 보고서를 만들고 `.md` 로 받는다 (자동 갱신돼도 유지).

실제 SBOM 요약은 `bash tools/gen_sbom.sh <이미지>` → `runs/sbom/summary.md` 를 위 'SBOM summary.md' 경로에 지정하면 된다.

## 판정 규칙

| 인벤토리 | 분류 |
|---|---|
| active | documented |
| deprecated | **zombie** |
| 없음 | **shadow** |

| 스캔 | 미러링 | 상태 |
|---|---|---|
| O | X | 잠든 — 열려만 있음 → 제거 권고 |
| O | O | 활동 중 — 누가 쓰는지 먼저 확인 |
| X | O | 미러링으로만 발견 — 다른 포트 · 단어 목록 밖 |

## 확인된 것 (2026-11-01 실행)

- v1 `/users/{id}`: 활동 중 Zombie, 한 출처가 고유 ID 25개 조회 (BOLA 열거)
- v0 `/products`: 잠든 Zombie
- `/api/v2/debug/config`: v2 접두사 안의 Shadow → 접두사 하드코딩으로는 놓침
- 9000번 `/api/legacy/*`: 스캐너는 못 찾고 **미러링만** 찾음
- 토큰 없이 스캔하면 v1 아래 없는 경로 10개가 401로 '있음'처럼 보임 → 토큰 들고 재스캔으로 제거
- 한계: 시뮬레이션 사용자가 한 컨테이너에서 나가 출처 IP가 1개 → IP + User-Agent로 구분. 실환경은 사용자 키(토큰 주인)로 묶어야 함

## 문서

- [docs/scanning-journey.md](docs/scanning-journey.md) — **📌 총정리**: 4차원 스캐닝 · 미국 표준(NTIA/CycloneDX/VEX) · SBOM 경영진 대시보드 전 과정
- [docs/api-security-map.md](docs/api-security-map.md) — API 보안 전체 지도 (스캐닝·미러링·SBOM·명세의 범위 구분, 그림 포함)
- [docs/scanning-behind-pfsense.md](docs/scanning-behind-pfsense.md) — 방화벽(pfSense) 뒤에서의 스캐닝: 스캐너 위치가 Shadow 탐지 결과를 결정
- [docs/team-one-source-shadow.md](docs/team-one-source-shadow.md) — **실제 쇼핑몰(team_one) 소스 기준 Shadow 판정**: 코드 라우트 18 ⊖ 명세 16 = Shadow 2 (v1 BOLA·RCE)
- [docs/sbom-dependency-graph.md](docs/sbom-dependency-graph.md) — SBOM 부품 의존성 그래프: DT vs Grafana, Syft vs cdxgen, 취약 부품 경로(`tools/sbom_graph.py`)
- [docs/tool-comparison-method.md](docs/tool-comparison-method.md) — 웹앱 API 도구 비교법 (디스커버리·Nuclei·미러링·CycloneDX 4트랙, 표준 비교법·점검표)
- [tools/README.md](tools/README.md) — 스캐닝 도구 비교 하네스
- `VM_구축_가이드.md` — VM에서 처음부터 끝까지 실습

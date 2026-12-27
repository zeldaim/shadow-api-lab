# Shadow / Zombie API 탐지 시뮬레이션

[![ci](https://github.com/zeldaim/shadow-api-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/zeldaim/shadow-api-lab/actions/workflows/ci.yml)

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

CI 는 모든 `.py` 문법 검사와 비밀값 검사(gitleaks)만 한다. 탐지 흐름은 crAPI · 스캐너 · Zeek 가 떠 있어야 돌아서 자동 시험이 아직 없다.
(2026-12-27: `crapi/app/traffic_crapi.py` 가 커밋 때 100줄에서 잘려 있던 것을 문법 검사로 찾아 끝부분을 복원했다 — 복원한 부분은 아직 crAPI 에서 다시 돌려 보지 않았다.)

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

## 만든 기록 — 트래픽 기반 API 발견 (커밋 시각, 한국 시간)

상용 API 보안 플랫폼(Salt Security · Noname 등)이 쓰는 **트래픽 미러링 기반 API 발견**을 직접 구현한 것이 이 레포의 출발점이다. 날짜는 커밋이 증명한다.

| 시각 | 커밋 | 내용 |
|---|---|---|
| 2026-11-01 17:29 | [`cd827f1`](https://github.com/zeldaim/shadow-api-lab/commit/cd827f1) | 명세 · 능동 스캔 · **미러링(tcpdump → Zeek http.log)** 을 합쳐 Shadow · Zombie 를 판정하는 파이프라인 (`analyze.py`, `app/traffic.py`) |
| 2026-11-01 17:46 | [`92d5cc7`](https://github.com/zeldaim/shadow-api-lab/commit/92d5cc7) | 스캐닝 도구 비교 하네스 |
| 2026-11-01 19:18 | [`7242f2c`](https://github.com/zeldaim/shadow-api-lab/commit/7242f2c) | 도구 비교법 — 트랙 D 미러링: "tcpdump → Zeek → analyze 는 상용 플랫폼이 파는 것을 직접 구현한 것" |
| 2026-11-01 21:15 | [`6b64079`](https://github.com/zeldaim/shadow-api-lab/commit/6b64079) | Kiterunner 결과 → 같은 판정기 입력으로 |
| 2026-11-03 ~ | [api-security-supply-chain `standardize/inventory/`](https://github.com/zeldaim/api-security-supply-chain/tree/main/standardize/inventory) | 이어서 **4출처 자산 인벤토리**: 선언 명세 · 설정 · 로그 관측 · 블랙박스 스캔(soft-404 보정, 초당 10건 제한) → CycloneDX 1.6 하나로 + 승인 · 되돌리기 · 매일 실행 |

**트래픽에서 API 를 찾는 세 방식 — 무엇이 다른가**

| | 네트워크 미러링 (이 레포) | 프록시 기록 → 명세 생성 (예: mitmproxy2swagger) | 능동 스캔 (`app/scanner.py`, ffuf · Kiterunner) |
|---|---|---|---|
| 어디서 보나 | 스위치 미러 · 패킷 캡처 — 트래픽 경로를 바꾸지 않음 | 트래픽이 프록시를 지나가게 해야 함 (HTTPS 면 복호화) | 밖에서 직접 요청 |
| 찾는 것 | 실제로 쓰이는 API · 다른 포트 · 내부 east-west | 실제로 쓰이는 API + 요청 · 응답 모양(스키마) | 열려 있지만 아무도 안 쓰는 API |
| 놓치는 것 | 트래픽에 안 나온 API | 트래픽에 안 나온 API · 프록시를 안 지나간 트래픽 | 단어 목록 밖 경로 · 다른 포트 |
| 이 레포에서 확인 | 9000번 `/api/legacy/*` 는 **미러링만** 찾음 | — | 잠든 Zombie(v0 `/products`)는 **스캔만** 찾음 |

→ 한 방식만으로는 빈칸이 생긴다. 그래서 판정기는 처음부터 **스캔 × 미러링 교차**로 잠든 · 활동 중 · 미러링으로만 발견을 나눈다 (위 "판정 규칙").

## 문서

- [docs/scanning-journey.md](docs/scanning-journey.md) — **📌 총정리**: 4차원 스캐닝 · 미국 표준(NTIA/CycloneDX/VEX) · SBOM 경영진 대시보드 전 과정
- [docs/api-security-map.md](docs/api-security-map.md) — API 보안 전체 지도 (스캐닝·미러링·SBOM·명세의 범위 구분, 그림 포함)
- [docs/scanning-behind-pfsense.md](docs/scanning-behind-pfsense.md) — 방화벽(pfSense) 뒤에서의 스캐닝: 스캐너 위치가 Shadow 탐지 결과를 결정
- [정리예정/2026-11-03_api-bom-중복/](정리예정/2026-11-03_api-bom-중복/README.md) — ⏸ **정리예정 트랙** (본 트랙과 분리 보관): 실제 작업은 `zeldaim/shadow_api_monitoring` api-bom/graph
- [docs/tool-comparison-method.md](docs/tool-comparison-method.md) — 웹앱 API 도구 비교법 (디스커버리·Nuclei·미러링·CycloneDX 4트랙, 표준 비교법·점검표)
- [tools/README.md](tools/README.md) — 스캐닝 도구 비교 하네스
- `VM_구축_가이드.md` — VM에서 처음부터 끝까지 실습

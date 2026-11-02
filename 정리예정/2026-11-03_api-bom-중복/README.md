# ⏸ 정리예정 트랙 — 2026-11-03 api-bom 중복 작업 (분리 보관)

> **상태: 정리예정.** 본 트랙(mock 실습 · `app_dashboard.py`)과 **완전히 분리**해 둔 자료다. 본 트랙 코드는 이 폴더를 import 하지 않는다.
> **실제(정식) 작업 위치**: [`zeldaim/shadow_api_monitoring` → `api-bom/graph/`](https://github.com/zeldaim/shadow_api_monitoring/tree/main/api-bom/graph)
> · 문서 `api-bom/docs/06_관계그래프_대시보드.md` (commit 59d8d03)

## 왜 따로 있나

2026-11-03 에 API-BOM(어제 만든 소스 기준선 + nuclei) 이 `shadow_api_monitoring` 에 이미 있는 줄 모르고
이 레포에서 같은 일을 다시 했다. 자료는 버리지 않고 여기로 옮겨 둔다 (원래 커밋: `bba7fbc`, `276de21`).

| 여기 있는 것 | 하는 일 | 정식 쪽에서 대응하는 것 |
|---|---|---|
| `tools/routes_from_source.py` | PHP 라우트 ⊖ openapi.yaml → Shadow (서버 없이) | `api-bom/tools/source_to_baseline.py extract` (+ 사람 승인 기준선) |
| `results/team_one_source/` | 위 결과 (코드 18 · 명세 16 · Shadow 2, `truth.txt`) | `api-bom/baseline/baseline.csv` · `baseline.cdx.json` |
| `tools/sbom_graph.py` | SBOM 부품 의존성 그래프 (`--focus` 취약 경로) | `api-bom/graph/build_relations.py` (API-BOM↔SBOM↔VEX 까지 연결) |
| `docs/sbom-dependency-graph.md` | DT vs Grafana · Syft vs cdxgen · team_one SBOM 실측 (source 0 관계 / image 174 관계) | `api-bom/docs/06` |
| `docs/team-one-source-shadow.md` | 소스 판정 방법 · 변이 테스트 · 소스 vs 스캔 | `api-bom/docs/01` |
| `sample/sbom/team_one-image.cdx.json` | team_one 이미지 SBOM 사본 | `api-bom/inputs/team_one_ab6c390/.../sbom-image.cdx.json` |

## 정리할 때 볼 것

- 정식 쪽에 **없는** 것만 골라 옮기고 나머지는 지운다 (지우기 전 확인).
  - 후보: `docs/sbom-dependency-graph.md` 의 **Syft vs cdxgen** 설명 + "source SBOM 관계 0 = 앱 의존성이 php-jwt 1개라서" 실측
  - 후보: `routes_from_source.py` 의 **변이 테스트**(deprecated → Zombie, 명세만 → 유령 명세) 아이디어
- 문서 안의 경로(`tools/sbom_graph.py`, `sample/sbom/...`)는 **옮기기 전 기준**이다.
- 본 트랙 `app_dashboard.py` 의 SBOM 그래프 섹션은 분리하면서 **원래대로 되돌렸다** (bba7fbc 이전 상태).

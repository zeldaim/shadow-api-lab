# 실제 쇼핑몰(team_one) 소스 기준 Shadow 판정

> 2026-11-03. 지금까지 스캐닝 실습은 mock(`app/mock_api.py`)으로 했다. 진짜 대상은 Git 의 팀 쇼핑몰(`team_one/web/src`)인데
> 서버가 안 도는 상태라 **소스 코드에서 라우트를 뽑아 명세와 비교**했다 (화이트박스).
> 오늘 만든 SBOM 그래프(`docs/sbom-dependency-graph.md`)는 처음부터 실제 쇼핑몰 이미지 SBOM 이었다 (mock 아님).

## 1. 방법

```
코드 라우트 (public/api/**/index.php)   ⊖   openapi.yaml   =   Shadow
  = 실제로 서비스되는 것                     = 문서화된 것
```

| 코드 | 명세 | 판정 |
|---|---|---|
| O | O (active) | documented |
| O | O (deprecated) | Zombie |
| O | X | **Shadow** |
| X | O | 유령 명세 (문서만 있고 구현 없음) |

`tools/routes_from_source.py` 가 읽는 패턴:
- v2: `$router->add('GET', '/api/v2/products/{id}', [...], true)` — `true` = 인증 필요
- v1: `$method === 'GET' && preg_match('#^/api/v1/users/([^/]+)$#', ...)`, `$path === '/api/v1/diagnostics/ping'`
- 경로 파라미터 `{product_id}`·`([^/]+)` → `{id}` (analyze.py·openapi_to_inventory.py 와 같은 규칙)

```bash
python tools/routes_from_source.py <team_one>/web/src -o results/team_one_source
```

## 2. 결과 (team_one 커밋 ab6c390)

- 코드 라우트 **18** · 명세 operation **16**
- **Shadow 2** · Zombie 0 · documented 16 · 유령 명세 0

| 분류 | 엔드포인트 | 코드 위치 | 왜 위험한가 |
|---|---|---|---|
| 🔴 Shadow | `GET /api/v1/users/{id}` | `public/api/v1/index.php:77` | 토큰만 보고 소유권 검사 없음 → 남의 개인정보 (BOLA, OWASP API #1) |
| 🔴 Shadow | `GET /api/v1/diagnostics/ping` | `public/api/v1/index.php:79` | `host` 파라미터 명령어 주입 (RCE) |

v2 16개는 명세와 **1:1 일치** (교차검증: `router->add(` 16줄 = 명세 메서드 16줄).

전체 표: `results/team_one_source/report.md` · 코드 라우트 목록: `routes.json` · 정답지: `truth.txt`

## 3. 검증

명세를 일부러 바꾼 사본으로 4가지 판정이 다 동작하는지 확인 (변이 테스트):
- `GET /api/v2/orders/me` 에 `deprecated: true` → **Zombie 1** ✅
- 명세에만 `GET /api/v2/ghost` 추가 → **유령 명세 1** ✅
- 원본: Shadow 2 (v1 BOLA·RCE) = 팀 설계 의도(`public/api/v1/index.php` 주석)와 일치 ✅

## 4. 소스 판정 vs 스캔 판정 — 둘 다 필요한 이유

| | 소스(화이트박스) | 스캔(블랙박스, 내 담당 트랙) |
|---|---|---|
| 필요한 것 | 소스 코드 | 돌아가는 서버 |
| 알 수 있는 것 | 코드에 **라우트가 있다** | 밖에서 **실제로 열려 있다** |
| 놓치는 것 | 배포 상태·WAF·Apache IP 제한(`V1_ALLOWED_NET`) | 단어 목록 밖 경로, POST 전용 |
| 역할 | **정답지** | 공격자 시점 확인 |

→ 서버가 돌면 스캔 결과를 `truth.txt` 로 채점 (`tools/compare_scan.py`, 정밀도/재현율).

## 5. 서버가 돌 때 스캔하면 예상되는 것 (소스에서 읽은 동작)

- v1 은 **라우팅 전에 토큰부터 검사** → 토큰 없이 스캔하면 `/api/v1/아무거나` 전부 401 = '있음'처럼 보임 (스캔 함정). 토큰 들고 재스캔해야 진짜 2개만 남음 → scanner.py 의 noauth/auth 2-pass 가 바로 이걸 위한 것.
- v1 은 Apache 에서 `V1_ALLOWED_NET` 밖이면 **403** → 허용 대역 밖에서 스캔하면 v1 전체가 403 (역시 '있음'처럼 보임).
- v2 는 경로 먼저 매칭 → 없는 경로 404, 있는데 메서드 틀리면 405, 인증 필요하면 401.
- 앞단 WAF(ModSecurity) 를 거치면 차단 403 이 섞임 → 완전한 감사는 서버 안에서 `127.0.0.1:8080`(WAF 뒤 origin) 직접 (`docs/scanning-behind-pfsense.md` §7).
- 로그인: `POST /api/v2/login` `{"email","password"}` → `access_token`.

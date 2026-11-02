# 스캐닝 도구 비교 하네스

여러 스캐너를 **같은 잣대**로 비교하기 위한 폴더.
핵심 아이디어: 어떤 도구를 쓰든 출력을 `scan.json` 하나로 통일 → `analyze.py` 한 자리에서 판정·비교한다.

## 도구는 6개지만, 하는 일은 4가지

| 도구 | 하는 일 | 파이프라인 칸 | 출력 → |
|---|---|---|---|
| `scanner.py`(현재) · **ffuf** · Kiterunner · ZAP(spider) | 뭐가 **열렸나** | 스캔 | `scan.json` |
| **Nuclei** · ZAP(active) | 뭐가 **취약한가** | 취약(신설) | findings |
| Burp · jwt_tool | 진짜 **뚫리나** (수동) | 검증 | 수기 |
| **Trivy** · OSV-Scanner | **부품**이 취약한가 | SBOM | summary |

→ "열림 탐지"끼리, "취약 탐지"끼리 묶어서 비교해야 공정하다.

## scan.json 형식 (analyze.py 입력)

```json
[{"method":"GET","path":"/api/v1/users/1","status_noauth":401,"status_auth":200}]
```
- `status_auth`(토큰 들고)를 기준으로 판정. 404만 "없음", 나머지는 "있음".
- noauth만 열림이면 "스캔 함정"으로 빠짐 (토큰 먼저 보는 API의 401 오탐 제거).

## 어댑터

| 파일 | 역할 |
|---|---|
| `ffuf_to_scan.py` | ffuf json 두 개(토큰 없이/들고) → scan.json |
| `wordlist_api_lab.txt` | scanner.py 와 동일한 108경로 (도구만 바꿔 공정 비교용) |
| `compare_scan.py` | scan.json 여러 개 비교 → 도구별 차이 + TP/FP/재현율/F1 |
| `truth_discovery.txt` | 디스커버리 정답지(실제 열린 8경로) |
| `gen_sbom.sh` | 이미지 → CycloneDX SBOM(Syft) → 취약점(Grype) |
| `routes_from_source.py` | 소스(PHP) 라우트 ⊖ openapi.yaml → Shadow 판정 + 스캔 채점용 truth.txt (서버 없이) |
| `sbom_graph.py` | CycloneDX(+Grype) → 부품 의존성 그래프 HTML (취약=빨강, `--focus` 경로) |
| `docker-compose.dtrack.yml` | OWASP Dependency-Track (CycloneDX 지속 감시) |
| `../nuclei-templates/` | Nuclei 커스텀 템플릿 (예: shadow-debug-config) |

## 열림 탐지 비교 (같은 워드리스트로)

mock api(포트 8000)를 띄운 상태에서:

```bash
# A. 현재 scanner.py
python app/scanner.py runs/scan_scanner.json

# B. ffuf (같은 워드리스트)
ffuf -w tools/wordlist_api_lab.txt -u http://127.0.0.1:8000/api/FUZZ -mc all -o runs/ffuf_noauth.json -of json
ffuf -w tools/wordlist_api_lab.txt -u http://127.0.0.1:8000/api/FUZZ -mc all \
     -H "Authorization: Bearer tok-1" -o runs/ffuf_auth.json -of json
python tools/ffuf_to_scan.py --noauth runs/ffuf_noauth.json --auth runs/ffuf_auth.json -o runs/scan_ffuf.json

# 둘 다 같은 analyze.py 로 판정해서 결과 비교
```

## 비교 기록표 (도구마다 한 줄)

| 도구 | 찾은 경로 | 진짜(TP) | 오탐(FP) | 놓침 | 요청수 | 시간 | 토큰지원 | scan.json 변환 |
|---|---|---|---|---|---|---|---|---|
| scanner.py | | | | | | | O | 내장 |
| ffuf | | | | | | | O(-H) | ffuf_to_scan.py |
| Kiterunner | | | | | | | | (예정) |
| ZAP | | | | | | | | (예정) |

> mock 에 심은 정답(열림이어야 할 것): v0/products, v1/users/{id}, v1/diagnostics/ping,
> v2/debug/config, internal/export (+9000 legacy 는 스캔으론 못 찾음 = 미러링 전용).

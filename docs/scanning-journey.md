# API 스캐닝 총정리 — 4차원 스캐닝 · 미국 표준 · SBOM 경영진 대시보드

> 섀도우/좀비 API 탐지 랩에서 **"스캐닝"을 끝까지 파고든 기록**.
> 스캐닝은 한 단계가 아니라 **네 개의 차원**이라는 것을 도구로 직접 확인하고,
> 미국 표준(NTIA·CycloneDX)에 맞춰 SBOM을 만들고, 경영진용 지속감시 대시보드까지 세운 전 과정.

작성 기준일: 2026-11-02 · **갱신: 2026-11-26** (타임라인·링크·현재 상태·이후 이어진 곳 — 본문 §0~§5의 실험 내용과 수치는 11-02 그대로) · 리포지토리: `shadow-api-lab`

---

## 0. 한 장 요약

```mermaid
flowchart TB
    APP["우리 API 앱"]
    APP --> D1["① 디스커버리<br/>뭐가 열렸나"]
    APP --> D2["② 취약점<br/>뭐가 뚫리나"]
    APP --> D3["③ 미러링<br/>누가 쓰나 (좀비)"]
    APP --> D4["④ SBOM<br/>뭘로 만들어졌나"]
    D1 --> J["analyze.py<br/>통합 판정"]
    D3 --> J
    D4 --> DT["Dependency-Track<br/>지속 감시"]
    J --> R["보고서 + 대시보드<br/>(규칙기반 · LLM · 경영진)"]
    DT --> R
```

**핵심 결론**: "스캐닝 돌렸다"가 아니라, **서로 다른 질문 4개**를 각각의 도구로 답하고, 그 답을 **한 자리(analyze.py / 대시보드)에서 연관지어** 봐야 Shadow·Zombie API가 드러난다.

---

## 1. 스캐닝은 한 단계가 아니다 — 4차원

| 차원 | 묻는 질문 | 도구 | 산출물 | 보안 의미 |
|---|---|---|---|---|
| ① 디스커버리 | 뭐가 **열려** 있나 | ffuf · Kiterunner · scanner.py | `scan.json` | 명세 밖에 열린 **Shadow** 후보 |
| ② 취약점 | 뭐가 **뚫리나** | Nuclei · ZAP(active) | findings | "열림"을 넘어 **실제 피해** 확인 |
| ③ 미러링 | 누가 **실제로 쓰나** | tcpdump → Zeek | `http.log` | 폐기됐는데 살아있는 **Zombie**, 스캔으로 못 찾는 포트 |
| ④ SBOM | 뭘로 **만들어졌나** | Syft → Grype | CycloneDX BOM | 내가 안 짰지만 깔린 **썩은 부품(CVE)** |

> 이 넷은 서로를 대체하지 못한다. 디스커버리는 "내가 노출한 것", SBOM은 "내가 안 짰지만 실린 것", 미러링은 "스캔에 안 잡히는 실사용"을 본다.
> 자세히: [`docs/api-security-map.md`](api-security-map.md)
> 스캐너를 **어디에 두느냐**도 변수다 — 방화벽·WAF 뒤에서는 찾는 Shadow 가 달라진다: [`docs/scanning-behind-pfsense.md`](scanning-behind-pfsense.md)

---

## 2. 각 도구 실험 + 특성 (같은 잣대로)

**비교법**: ① 정답지(ground truth) 고정 → ② 변수 하나씩만 통제 → ③ 혼동행렬(TP/FP/FN → 정밀도·재현율·F1) → ④ 재현성.
자세히: [`docs/tool-comparison-method.md`](tool-comparison-method.md) · 하네스: [`tools/`](../tools/)

### 트랙 A — 디스커버리 (정답지: 열린 8경로)

| 도구 | 버전 | 찾음 | 정밀도 | 재현율 | 특성 |
|---|---|---|---|---|---|
| scanner.py | (자체) | 8/8 | 1.00 | 1.00 | 교육용 스텁 (108경로 하드코딩, GET) |
| **ffuf** | 2.1.0 | 8/8 | 1.00 | 1.00 | 범용 퍼저, 빠름, 워드리스트 의존 |
| **Kiterunner** | 1.0.2 | 7/8 | 1.00 | 0.88 | API 특화·자동보정, 공격성 필터로 `internal/export` 놓침 |

**배운 것**: 같은 워드리스트면 도구 정확도는 수렴 → 선택 기준은 **속도·워드리스트 파워·기능(메서드 인식)**. mock은 경로가 고정 소수라 디스커버리 비교는 한계 → **워드리스트 파워 비교는 crAPI에서**.

### 트랙 B — 취약점 (Nuclei 커스텀 템플릿)

| 템플릿 | 심각도 | 증명한 것 |
|---|---|---|
| `shadow-debug-config.yaml` | high | v2 안의 Shadow `/debug/config`가 **db_host 유출**(`10.0.0.5`) |
| `bola-v1-users.yaml` | critical | 폐기 v1에서 **BOLA** — user1 토큰으로 user2 PII 열람 |

**배운 것**: Nuclei의 진짜 가치는 **커스텀 YAML**. `matchers-condition: and`(상태+본문)로 "경로 존재"를 넘어 **"실제로 뚫린다"** 까지 자동 증명. → 디스커버리(열림)와 다른 차원.

### 트랙 C — SBOM (Syft + Grype)

- `python:3.9-slim` → **121 패키지 / 510 CVE** (critical 24 · high 216; fixed 348 · not-fixed 162)
- 우선순위 = 개수가 아니라 **RISK(severity × EPSS)**. 1등: `CVE-2025-15467` openssl, EPSS 74.8%
- CycloneDX 2829 components = 패키지 121 + OS 1 + **파일증거 2707**. 생성: [`tools/gen_sbom.sh`](../tools/gen_sbom.sh)

### 트랙 D — 미러링 (수동: 누가 실제 쓰나)

능동(A·B)이 "쏴서 찾기"면 미러링은 **진짜 트래픽을 엿봐서** 실제 사용(Zombie)·다른 포트·POST전용을 잡는다. 상용 API 보안 플랫폼의 핵심 메커니즘.

| 도구 | 종류 | 특성 |
|---|---|---|
| **tcpdump → Zeek** | 패킷캡처+HTTP파싱 (**우리 구현**) | 폐쇄망·커스텀 판정 자유, 비용 0, 인벤토리화 수동 |
| **Akto** ⭐ | OSS API 보안 | 트래픽/eBPF로 API 자동 인벤토리 + Shadow 탐지 (돌려볼 수 있음) |
| Salt · Noname(Akamai) · Traceable | 상용 | 미러링으로 Shadow/Zombie 자동 탐지·대시보드 (레퍼런스) |

→ 우리 `tcpdump→Zeek→analyze(Shadow 판정)`은 **상용 플랫폼을 DIY로 구현한 것**. 왜 상용 안 쓰나 = 폐쇄망·비용·커스텀 판정.

---

## 3. 미국 표준 준수 (NTIA · CycloneDX)

### NTIA 최소요소 — "7필드가 전부가 아니다"

미 행정명령 **EO 14028**(2021)이 지시한 NTIA 최소요소는 **3개의 기둥**:

1. **데이터 필드 7개** — 공급자·부품명·버전·고유식별자(purl/cpe)·의존관계·SBOM작성자·타임스탬프
2. **자동화 지원** — 기계+사람이 읽는 상호운용 포맷: **SPDX · CycloneDX · SWID**
3. **실무·프로세스** — 갱신주기·깊이(전이의존)·Known Unknowns·배포·접근통제

→ **우리 Syft CycloneDX BOM은 7요소를 전부 충족** (publisher / name / version / purl+cpe / dependencies / metadata.tools / timestamp).

### CycloneDX vs SPDX, 그리고 VEX

- **CycloneDX**(OWASP, 보안중심) vs SPDX(라이선스·컴플라이언스). 우리는 appsec이라 CycloneDX.
- **VEX (Vulnerability Exploitability eXchange)**: CVE마다 "우리 제품엔 실제 영향 있나" 판정.
  4상태(`not_affected` / `affected` / `fixed` / `under_investigation`) + 근거(`code_not_reachable` 등).
- CycloneDX는 VEX를 BOM 안(`vulnerabilities[].analysis.state`)에 담음 → **510 CVE를 "진짜 조치 필요 N개"로** 줄이는 장치. 이게 SPDX보다 보안에 강한 이유.

---

## 4. CycloneDX 보고서 + 경영진 관계성 대시보드 (Dependency-Track)

- 생성한 CycloneDX BOM을 **OWASP Dependency-Track**에 업로드 → 지속 모니터링·대시보드·VEX 관리.
- 구성: [`tools/docker-compose.dtrack.yml`](../tools/docker-compose.dtrack.yml) (apiserver 8081 · frontend 8082)
- **현재 상태(2026-11-02)**: 기동·접속·BOM 업로드·121 컴포넌트 카탈로그까지 성공.
  취약점 대조는 **취약점 DB 미러링 대기** — NVD는 **API 키 필요**(미러 재시도 중), OSS Index는 **익명 접근 차단(401) → 무료 토큰 필요**.

> **배운 것(플랫폼의 현실 비용)**: Grype는 DB 내장이라 즉시 510개를 매칭했지만, Dependency-Track은 **자기 DB를 스스로 구축**(NVD키·OSS토큰·미러링)해야 한다. 그 초기 비용의 대가로 **매일 자동 갱신 + 지속 감시 + VEX 관리**를 얻는다 = "반복 점검 + 경영진 대시보드" 목표에 부합.

---

## 5. 미러링 · 능동스캐닝 · 개인 파이썬 파이프라인 (상용 아님)

상용 도구가 아니라 **표준 라이브러리 파이썬**으로 전 단계를 직접 구현:

| 역할 | 파일 | 설명 |
|---|---|---|
| 능동 스캔 | [`app/scanner.py`](../app/scanner.py) | 토큰 없이/들고 2패스 → `scan.json` |
| 미러링 | tcpdump → Zeek | `capture.pcap` → `http.log` (실사용·Zombie·다른 포트) |
| 통합 판정 | [`analyze.py`](../analyze.py) | 명세 + 스캔 + 미러링 → Shadow/Zombie 판정 보고서 |
| 어댑터 | [`tools/ffuf_to_scan.py`](../tools/ffuf_to_scan.py) · [`kr_to_scan.py`](../tools/kr_to_scan.py) | 외부 도구 출력 → 공통 `scan.json` |
| 비교 | [`tools/compare_scan.py`](../tools/compare_scan.py) | 여러 scan.json → TP/FP/FN·정밀도·재현율·F1 |

### 보고서·대시보드 (수시 생성)

- [`dashboard.py`](../dashboard.py) — `dashboard.html`(KPI·연관성·분류) + `report.md`(규칙기반 자동 보고서). **명세─스캔─미러링─SBOM을 엔드포인트 한 줄에 연관**짓는 게 핵심.
- [`app_dashboard.py`](../app_dashboard.py) — **Streamlit 실시간 대시보드**: 자동 갱신(관제 느낌), 규칙기반 보고서 다운로드, **LLM 보고서 버튼(Claude API)** — 수치만 보내 경영진용 문장형 보고서 생성(폐쇄망이면 수치만 복사해 밖에서 생성).
- [`ceo_dashboard.html`](../ceo_dashboard.html) — 경영진 요약 한 장(정적).

→ 사용자의 설계: **내부망 밖으로는 수치/산출물만 나가고 → LLM이 보고서 작성 → 경영진 대시보드가 반복 점검과 함께 표시**.

---

## 6. git 진행 타임라인 (갱신: 2026-11-26까지)

| 커밋 | 날짜 | 내용 |
|---|---|---|
| `cd827f1` | 11-01 | Shadow/Zombie 탐지 랩: 명세·스캔·미러링 통합 판정 파이프라인 |
| `92d5cc7` | 11-01 | 스캐닝 도구 비교 하네스 `tools/` |
| `09f4229` | 11-01 | API 보안 전체 지도 `docs/api-security-map.md` |
| `7242f2c` | 11-01 | 웹앱 API 도구 비교법 `docs/tool-comparison-method.md` |
| `3490c9e` | 11-01 | 트랙 A/B/C 실습 자산 (비교 스크립트·Nuclei 템플릿·SBOM) |
| `8b44d32` | 11-01 | kr용 전체경로 워드리스트 |
| `6b64079` | 11-01 | Kiterunner → scan.json 어댑터 |
| `9ac3e13` | 11-01 | kr_to_scan ANSI 색상코드 제거 파싱 |
| `d4db172` | 11-01 | Nuclei BOLA 템플릿 |
| **`586065a`** | **11-02** | **dtrack 외부 호스트 접속(DTRACK_BIND/DTRACK_HOST env)** |
| **`2133ef1`** | **11-02** | **SBOM CycloneDX 스펙 1.5 고정 (Dependency-Track 호환)** |
| `72caa31` | 11-02 | 이 문서(스캐닝 총정리) 추가 |
| `cda741b` | 11-02 | docs: pfSense 뒤에서 스캔 — 스캐너 위치가 찾는 Shadow 를 정한다 |
| `624662d` | 11-02 | docs(pfsense): WAF 확인된 스캔 전략 (origin 직접 스캔 · 보정 · WAF 커버리지 차이) |
| `9ce2846` | 11-02 | 대시보드에 SBOM 연결 · 저장 가능한 LLM 보고서 · 데모 샘플 |
| `7fdcf43` | 11-02 | 문서 전체에 미러링(수동)을 4번째 차원·트랙으로 반영 |
| `bba7fbc` | 11-03 | SBOM 부품 의존성 그래프 (`tools/sbom_graph.py` + 대시보드 탭 + 문서) |
| `276de21` | 11-03 | 실제 쇼핑몰(team_one) 소스 기준 Shadow 판정 추가 |
| `ccff87a` | 11-03 | api-bom 중복 작업을 정리예정 트랙으로 분리 (위 두 작업의 파일이 정리예정 폴더로 **경로가 옮겨짐**) |
| `46b4a59` | 11-19 | README: 만든 기록(커밋 시각) · 트래픽에서 API 를 찾는 세 방식 비교 |

**11-02 추가분**: Dependency-Track을 실제로 세우며 만난 두 현실 — ① 다른 머신(호스트) 접속을 위한 바인딩 파라미터화, ② 최신 Syft(스펙 1.7)와 DT(1.6까지) 간 **포맷 버전 충돌**을 1.5 고정으로 해결. (+ 이 총정리 문서)

---

## 7. 결론 · 다음 할 일

**결론**: 스캐닝 = 4차원(열림·뚫림·사용·부품). 각 차원을 도구로 확인 → 공통 포맷으로 통일 → 한 자리에서 연관 판정 → 미국 표준(NTIA/CycloneDX/VEX)에 맞춘 SBOM → 경영진 지속감시 대시보드. 전부 상용이 아닌 파이썬 + OSS로.

**다음**:
- [ ] *(2026-11-26 기준 이 레포의 이후 커밋에 기록 없음)* Dependency-Track: NVD API 키 + OSS Index 토큰 넣고 미러링 → BOM 재업로드 → 510 CVE·Risk Score 채우기 → VEX 판정 실습
- [ ] *(이후 기록 없음)* Kiterunner `internal/export` 누락 원인: `-v debug` 로그 확인
- [ ] *(이 레포에서는 안 함. 이후 룰 자동 생성 · 행위 ML 은 crAPI · VAmPI · DVRA · PetClinic 에서 재검증한 기록이 [api-security-supply-chain `verify/`](https://github.com/zeldaim/api-security-supply-chain/tree/main/verify) 에 있다 — 단 4차원 전체(Nuclei · SBOM 포함)를 다시 적용한 것은 아니다)* crAPI 단계: 4차원을 진짜 MSA 타겟에 재적용 (워드리스트 파워·다단계 Nuclei·이미지별 SBOM)

---

## 8. 이 문서 이후 — 트랙이 이어진 곳 (2026-11-26 기준)

이 레포의 내용은 11-02 이후 대부분 아래 레포들로 이어졌다. **이 표는 갱신 시점에 각 레포를 읽어서 적은 것**이고, 이 레포 자체의 실험 결과(§2~§4)는 바뀌지 않았다.

| 이 문서의 트랙 | 이어진 곳 | 이후 상태 |
|---|---|---|
| ① 디스커버리 · ③ 미러링 → **자산 인벤토리** | [api-security-supply-chain `standardize/inventory/`](https://github.com/zeldaim/api-security-supply-chain/tree/main/standardize/inventory) (4출처), [api-defense-lab](https://github.com/zeldaim/api-defense-lab) `inventory` 모듈 | 미러링 · 프록시 · 스캔 **세 방식 비교 벤치마크(v0.2)는 아직 안 했다**([api-defense-lab #3](https://github.com/zeldaim/api-defense-lab/issues/3)) |
| 판정 결과 → **탐지 룰** | api-security-supply-chain (API-BOM → OpenAPI 허용 목록 → Wazuh 룰 자동 생성), api-defense-lab (Sigma 룰 + 채점기) | 명세에서 룰을 자동 생성하고 라벨 로그로 채점 |
| ④ SBOM (Syft → Grype) | 같은 흐름을 **이미지 점검**에 재사용: [airgap-rag-lab `supply-chain/`](https://github.com/zeldaim/airgap-rag-lab/tree/main/supply-chain), [reservoir-rtu-lab `supply-chain/`](https://github.com/zeldaim/reservoir-rtu-lab/tree/main/supply-chain) | 다이제스트·해시 고정 + cosign 서명. 스캐너 일치 건수(이 문서의 "510 CVE" 같은 값)는 **악용 가능성이 아니라**는 한계를 명시했고, 스캔이 찾은 starlette High 3건은 의존성을 올려 0건으로 만들었다 |
| 경영진 요약 · LLM 보고서 (§5) | reservoir-rtu-lab 의 AI 사고 리포트(`risk_floor`), airgap-rag-lab 의 알럿 트리아지와 보안 시험 | "수치만 LLM 에 보내 문장을 쓰게 한다"는 이 문서의 설계가 맞는 방향이었다: LLM 에 **판정**을 맡기면 알럿 필드의 지시문으로 뒤집힌다(3/3). 수치와 판정은 코드, 문장은 LLM |
| 전체 지도 | [airgap-rag-lab `docs/topology.md`](https://github.com/zeldaim/airgap-rag-lab/blob/main/docs/topology.md) | 레포 사이의 관계와 목표 구조 |

**이 문서 본문의 숫자를 다시 쓸 때 주의**: ① `python:3.9-slim` 121 패키지 / 510 CVE 는 11-02 시점 스캔 결과이고 이후 다시 안 돌렸다. ② 위 "510 CVE"는 도달성(reachability) 평가 전의 값이다 — VEX 로 줄이는 단계는 이 레포에서 끝내지 못했다(§4, §7).

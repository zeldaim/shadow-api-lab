# 웹앱 API 보안 도구 — 무엇을, 왜, 어떻게 비교하나

> 전제: 우리는 **웹 애플리케이션 REST API**(mock 쇼핑몰 → OWASP crAPI). 스코프 = API 스캐닝 + 미러링 + SBOM.
> 비중: 멘토가 짚은 **Nuclei**(취약점)와 **CycloneDX**(SBOM 표준, "DX")에 둔다.
> 핵심 원칙: 비교는 **트랙별로** 한다. 트랙이 다르면 잣대가 다르다. 한 표에 다 섞으면 틀린 비교다.

---

## 0. 네 트랙 한눈에

```mermaid
flowchart LR
    T["웹앱 API 보안"] --> A["트랙 A<br/>디스커버리(능동)<br/>뭐가 열렸나"]
    T --> B["트랙 B<br/>취약점 스캔(능동)<br/>뭐가 취약한가 ⭐Nuclei"]
    T --> D["트랙 D<br/>미러링(수동)<br/>누가 실제 쓰나"]
    T --> C["트랙 C<br/>SBOM<br/>뭘로 만들었나 ⭐CycloneDX"]
    A --> AO["→ scan.json"]
    B --> BO["→ findings"]
    D --> DO["→ http.log → Zombie"]
    C --> CO["→ CycloneDX BOM → 취약점"]
```

> 능동(A·B)은 "내가 요청을 쏴서" 찾고, 수동(D 미러링)은 "실제 트래픽을 엿봐서" 찾는다. C(SBOM)는 부품 축. 넷은 서로 못 대체한다.

---

## 1. 트랙 A — 디스커버리 (뭐가 열렸나 → `scan.json`)

| 도구 | 종류 | 웹앱에서 쓰는 이유 | 한계 |
|---|---|---|---|
| **ffuf** | 범용 퍼저(fuzzer) | 빠르고 단순, 워드리스트만 주면 됨 | API 특화 아님(범용 단어) |
| **Kiterunner** | **API 특화** 디스커버리 | Assetnote의 실제 API 라우트 사전(`routes-large.kite`), 메서드·경로 패턴 인식 → API에서 더 잘 찾음 | 설치·사전 용량 큼 |
| ZAP (spider) | DAST 내장 크롤러 | OpenAPI 임포트로 명세 기반 크롤 | 무겁고 느림 |

> 핵심 비교: **ffuf vs Kiterunner** = "범용 vs API특화". 같은 타깃에 둘 다 돌려 재현율을 비교한다.

## 2. 트랙 B — 취약점 스캔 (뭐가 취약한가 → findings) ⭐ Nuclei

| 도구 | 종류 | 비교 포인트 |
|---|---|---|
| **Nuclei** ⭐ | YAML 템플릿 스캐너 | 커뮤니티 템플릿 수천 개 + **커스텀 템플릿 작성**. CI 친화(JSON). `-im openapi`로 명세 기반 API 스캔. 인증 지원 |
| **OWASP ZAP** | 풀 DAST | active scan 깊음. `zap-api-scan.py`로 OpenAPI 기반 점검. 자동화 프레임워크 |
| Nikto | 웹서버 스캐너 | 서버 설정용, API보다 약함(참고만) |

**Nuclei에 비중을 두는 이유**: 진짜 가치는 **커스텀 템플릿**이다. 내 랩의 고유 위험을 YAML로 코드화해 자동화할 수 있다 —
예) "v2 접두사 안에 숨은 `debug/config`", "폐기된 v2 OTP 무차별 대입(속도제한 없음)", "v1 BOLA".
→ 이게 "자동 스캔"을 **우리 도메인에 맞춤**으로 만드는 길. 멘토가 짚은 이유.

> 핵심 비교: **Nuclei vs ZAP** = "템플릿 경량·확장 vs 포괄 DAST". crAPI challenge를 정답지로 정밀도·재현율 비교.

## 3. 트랙 C — SBOM (뭘로 만들었나) ⭐ CycloneDX

세 층으로 나눠서 본다. 섞으면 혼란.

### 3-1. 형식 표준 (양식)

| 표준 | 성격 | 우리에게 |
|---|---|---|
| **CycloneDX** ⭐ (OWASP) | **보안 중심** — 취약점·VEX·서비스(SaaSBOM)·ML-BOM 표현 | API/appsec에 적합 → **채택** |
| SPDX (Linux Foundation, ISO/IEC 5962) | 라이선스·컴플라이언스 중심 | 법무·공급망 규정 제출용 |

> CycloneDX는 **라이브러리뿐 아니라 서비스/API도 표현(SaaSBOM)** 가능 → API 카탈로그 작업과 연결점.

### 3-2. 생성 도구 (SBOM 만들기)

| 도구 | 비교 포인트 |
|---|---|
| **Syft** (Anchore) | 컨테이너 이미지·소스 → CycloneDX/SPDX. 표준적 |
| **cdxgen** (CycloneDX 공식) | 다국어 깊은 의존성 해석, CycloneDX 네이티브, evidence |
| **Trivy** | 생성+스캔 올인원 |

### 3-3. 취약점 대조 + 지속 감시 (SBOM 소비)

| 도구 | 비교 포인트 |
|---|---|
| **Grype** (Anchore) | Syft와 짝, SBOM/이미지 취약점 대조 |
| **Trivy** | 올인원(이미지/FS/SBOM) |
| **OSV-Scanner** (Google) | OSV.dev DB, 락파일에 강함 |
| **OWASP Dependency-Track** ⭐ | **CycloneDX 전용 플랫폼**. API로 BOM 업로드 → **지속 모니터링·대시보드·알림·정책**. "반복 취약점 점검 + 경영진 대시보드" 계획과 직결 |

```mermaid
flowchart LR
    IMG["컨테이너 이미지/소스"] --> GEN["cdxgen / Syft / Trivy"]
    GEN --> BOM["CycloneDX BOM (표준 양식)"]
    BOM --> SCAN["Grype / Trivy / OSV-Scanner"]
    BOM --> DT["Dependency-Track<br/>지속 감시·대시보드 ⭐"]
    SCAN --> VULN["취약 부품 목록 (CVE/KEV)"]
    DT --> VULN
```

---

## 3-D. 트랙 D — 미러링 (수동: 누가 실제 쓰나 → `http.log`)

능동(A·B)이 "내가 쏴서 찾는" 것이라면, 미러링은 **오가는 진짜 트래픽을 복사해 관찰**한다. 스캔이 못 보는 **실제 사용(Zombie)·다른 포트·POST전용·내부 east-west**를 잡는다. (상용 API 보안 플랫폼의 핵심 메커니즘이 바로 이 수동 발견이다.)

| 도구 | 종류 | 쓰는 이유 | 한계 |
|---|---|---|---|
| **tcpdump → Zeek** | 패킷캡처 + HTTP 파싱 (**우리 구현**) | 폐쇄망·커스텀 판정에 자유, 완전 투명, 비용 0 | 직접 조립·유지, 인벤토리화 수동 |
| **Akto** ⭐ | OSS API 보안 플랫폼 | 트래픽/eBPF로 **API 자동 인벤토리 + Shadow 탐지**, 돌려볼 수 있음 | 설치·설정 필요 |
| Salt · Noname(Akamai) · Traceable · Cequence | **상용** API 보안 | 미러링으로 Shadow/Zombie 자동 탐지·대시보드·알림 | 라이선스·비용, 폐쇄망 반입 어려움(레퍼런스) |

> 핵심 비교: **tcpdump+Zeek(DIY) vs Akto(OSS) vs 상용** = "직접 구현 vs 제품".
> 우리가 만든 `tcpdump→Zeek→analyze(Shadow 판정)`은 **Salt·Noname이 파는 것을 직접 구현한 것** — "왜 상용 안 쓰나 = 폐쇄망·비용·커스텀 판정"이 선택 근거가 된다.

---

## 4. 표준화된 비교법 (느낌이 아니라 숫자로)

도구 비교가 공정하려면 **① 정답지 ② 변수 통제 ③ 숫자 지표 ④ 재현성** 네 가지가 필요하다.

### 4-1. 정답지(ground truth)를 먼저 고정

| 트랙 | 정답지 |
|---|---|
| 디스커버리 | mock 랩에 심은 정답(v0/products, v1/users/{id}, v1/diagnostics/ping, v2/debug/config, internal/export) / crAPI는 `crapi-openapi-spec.json`의 엔드포인트 목록 |
| 취약점 | **crAPI 공식 challenge 목록** (crAPI는 취약점이 문서화돼 있음) |
| 미러링 | 실제로 **호출된** Zombie/Shadow (traffic.py가 심은 정상·옛앱·공격자 호출) = 실사용 정답 |
| SBOM | 이미지 안의 실제 매니페스트(`package.json`, `go.mod`, `pom.xml`, `requirements.txt`) = 진짜 부품 목록 |

### 4-2. 변수 통제 (같은 조건)

- 같은 타깃(**버전·커밋 고정**), 실행 사이 상태 리셋
- 같은 워드리스트(디스커버리), 같은 토큰, 같은 네트워크 위치, 같은 속도제한
- 한 번에 **한 변수만** 바꾼다 (도구만 바꿔 비교 → 도구 차이; 워드리스트만 바꿔 → 사전 차이)

### 4-3. 혼동행렬 → 숫자 지표

```
TP = 도구가 찾음 ∧ 정답에 있음
FP = 도구가 찾음 ∧ 정답에 없음   (오탐)
FN = 정답에 있음 ∧ 도구가 놓침   (미탐)

정밀도(Precision) = TP / (TP + FP)
재현율(Recall)    = TP / (TP + FN)
F1 = 2 · 정밀도 · 재현율 / (정밀도 + 재현율)
```

### 4-4. 트랙별 핵심 지표 (잣대가 다름)

| 트랙 | 핵심 지표 |
|---|---|
| 디스커버리 | 재현율, FP 수, 보낸 요청수, 소요 시간 |
| 취약점 | 정밀도·재현율(challenge 대비), FP율, **커스텀 규칙 가능?**, CI 연동 |
| 미러링 | 실사용 탐지(Zombie 재현율), **자동 인벤토리화 여부**, 배치 위치(SPAN/eBPF/사이드카), 폐쇄망 적합성, 소란도(0) |
| SBOM | 부품 완전성(전이 의존성 포함?), CVE 재현율, KEV 커버리지, **형식 유효성**(CycloneDX 스키마 검증 통과?), 라이선스 탐지 |

### 4-5. 재현성

- 도구 **버전**·명령어·시드·타깃 커밋을 전부 기록
- 타이밍은 **N회(예: 3회) 평균**
- 가능하면 **스크립트화**(한 명령으로 전부 재실행)

---

## 5. 비교 점검표 (scorecard) — 그대로 채우면 됨

### 트랙 A. 디스커버리 (정답지: mock 랩 심은 정답 5개 + legacy 2개는 미러링 전용)

| 도구 | 버전 | 찾음 | TP | FP | FN | 재현율 | 요청수 | 시간 | 토큰지원 | scan.json 변환 |
|---|---|---|---|---|---|---|---|---|---|---|
| scanner.py | | | | | | | | | O | 내장 |
| ffuf | | | | | | | | | O(-H) | ffuf_to_scan.py |
| Kiterunner | | | | | | | | | | (예정) |
| ZAP spider | | | | | | | | | | (예정) |

### 트랙 B. 취약점 (정답지: crAPI challenge 목록)

| 도구 | 버전 | 탐지 | TP | FP | 정밀도 | 재현율 | 커스텀규칙 | CI출력 | 인증 |
|---|---|---|---|---|---|---|---|---|---|
| Nuclei | | | | | | | O(YAML) | JSON | O |
| ZAP active | | | | | | | 스크립트 | XML/JSON | O |

### 트랙 C. SBOM (정답지: 이미지 매니페스트)

| 도구 | 버전 | 부품수 | 완전성 | CVE탐지 | KEV | 형식 | CycloneDX검증 | 지속감시 |
|---|---|---|---|---|---|---|---|---|
| Syft(+Grype) | | | | | | CycloneDX | | X |
| cdxgen | | | | | | CycloneDX | | X |
| Trivy | | | | | | 둘다 | | X |
| OSV-Scanner | | | | | | | | X |
| Dependency-Track | | | | | | CycloneDX入 | | **O** |

### 트랙 D. 미러링 (정답지: 실제 호출된 Zombie/Shadow)

| 도구 | 버전 | 실사용탐지 | 자동인벤토리 | 배치 | 폐쇄망 | 소란도 | 비고 |
|---|---|---|---|---|---|---|---|
| tcpdump+Zeek | (구현) | Zombie/Shadow 실호출 | 수동(analyze.py) | SPAN/캡처 | ◎ | 0 | DIY |
| Akto | | | O(자동) | eBPF/미러 | ○ | 0 | OSS, 미실행 |
| 상용(Salt/Noname/Traceable) | | | O(자동) | 인라인/미러 | △ | 0 | 레퍼런스 |

---

## 6. 트랙 밖 (스코프 참고)

- **SAST**(소스 정적분석): Checkmarx(상용) / **Semgrep·Bandit**(FOSS) — 실행 중인 앱이 아니라 **소스코드**를 본다. 다른 축이라 이번 비교엔 넣지 않음(소스 있으면 별도 트랙).
- **수동 검증**: Burp Suite, jwt_tool — 자동 스캔이 가린 **비즈니스 로직 결함**을 사람이 확인. 비교가 아니라 마지막 손검증 단계.

## 출처 (재확인 권장)

- OWASP CycloneDX 명세 / OWASP Dependency-Track 문서
- NTIA SBOM 최소 요소
- OWASP API Security Top 10 (2023)
- Assetnote Kiterunner / ProjectDiscovery Nuclei 공식 문서
- velog "2025 API 침투테스트 도구 가이드"(도구 지형도, ⚠️ 출처 없는 수치 주의)

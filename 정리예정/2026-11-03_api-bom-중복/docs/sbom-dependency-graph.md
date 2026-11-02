# SBOM 부품 의존성 그래프 — Dependency-Track · Syft vs cdxgen · 그래프 도구 선택

> 2026-11-03 정리. 질문: "관계 그래프가 CycloneDX 도구(Dependency-Track)에서 예쁘게 나오나, 아니면 Grafana·Kibana 가 필요한가?"

## 1. 결론

- **Grafana·Kibana 는 필요 없다.** 관계 그래프는 Dependency-Track(DT) 이 기본 제공하고, 포트폴리오용 "예쁜" 그래프는 기존 Streamlit 대시보드에 탭으로 넣었다 (`tools/sbom_graph.py`).
- Grafana 는 나중에 "주간 취약점 추이" 같은 **시계열**이 필요할 때 DT REST API 에 붙이는 정도. Kibana 는 ELK 미채택 + 그래프 용도 아님.

## 2. Dependency-Track 이 보여주는 것

| 하고 싶은 것 | DT 에서 | 비고 |
|---|---|---|
| 종속성 관계 | ✅ 프로젝트 → **Dependency Graph** 탭 | 펼쳐보는 **트리**. 실무용, 예쁘진 않음 |
| 이 부품 누가 끌고 왔나 | ✅ 컴포넌트 → Show in dependency graph | |
| Risk Score | ✅ 프로젝트별 Inherited Risk Score, EPSS | |
| VEX | ✅ Audit 탭에서 CVE 별 state/justification → CycloneDX VEX 내보내기·가져오기 | |
| BOM-Link | ⚠️ 그래프로는 안 그림 | **부모/자식 프로젝트**로 표현 |

**BOM-Link** = `urn:cdx:<serialNumber>/<version>#<bom-ref>` — "다른 BOM 파일의 특정 부품" 주소.
쓰는 곳: ① VEX 를 SBOM 과 **따로** 관리할 때 VEX 가 SBOM 부품을 가리킴(DT 가 VEX 내보낼 때 자동 사용) ② source SBOM ↔ image SBOM 연결.
DT 에선 `team_one`(부모) 아래 `team_one-source` / `team_one-image`(자식).

## 3. Syft vs cdxgen — 같은 lock 파일을 왜 다르게 보나

| | Syft (Anchore) | cdxgen (OWASP CycloneDX) |
|---|---|---|
| 목적 | "뭐가 들어있나" **재고 조사** → Grype 매칭용 | "누가 누구를 끌고 왔나" **의존성 트리** |
| 관계 | 파일에 적혀 있으면 기록 (deb `Depends:` 등) | lock + 매니페스트 해석 → 루트 → 직접 → 간접 |
| 직접/간접 구분 | 약함 | `composer.json` require 기준 |
| 강한 곳 | 컨테이너 이미지 (OS 패키지까지) | 소스 레포, 라이브러리 많은 npm/Maven |

비유: Syft = 창고 재고 목록, cdxgen = 부품 조립도.

## 4. 우리 데이터로 확인한 사실 (team_one `docs/sbom/results/2026-10-30/`)

| 파일 | 부품 | 관계(dependencies) |
|---|---|---|
| `sbom-source.cdx.json` | 5 (php-jwt 1 + GitHub Actions 4) | **0** |
| `sbom-image.cdx.json` | 191 (deb 187) | **174** (예 `apache2 → apache2-bin → libapr1…`) |

- 소스 SBOM 이 빈약한 건 **Syft 탓이 아니라** 앱 외부 라이브러리가 `firebase/php-jwt` **1개뿐**이라서. cdxgen 을 써도 `shop-php → php-jwt` 선 하나.
- **그릴 가치가 있는 그래프는 이미지 SBOM** (Apache·OpenSSL·libc 가 어떻게 엮였나). Git 의 Syft 결과로 충분 → 워크플로 유지, 웹서버에서 따로 돌릴 필요 없음.
- cdxgen 은 비교 실험용(선택). 해도 결론은 "의존성 1개라 차이 없음" = 그 자체가 문서화할 결론.

## 5. 만든 것 — `tools/sbom_graph.py`

- 입력: CycloneDX JSON (+ 선택: Grype JSON)
- 노드 색 = 최고 심각도 (Critical 빨강 / High 주황 / Medium 노랑 / Low 회색 / 취약 없음 연회색), 크기 = CVE 수
- 루트 = `metadata.component`(이미지 `shop-web`), 부모 없는 부품을 루트에 연결
- `--focus <부품>` : 그 부품 + 루트까지 상위 경로만 → **"취약한 openssl 누가 끌고 왔나"**
- `--only-vuln` : 취약 부품 전부 + 상위 경로 (libc6 처럼 모두가 의존하는 부품이 취약하면 거의 다 남음 → focus 가 더 유용)

```bash
python tools/sbom_graph.py sample/sbom/team_one-image.cdx.json \
    --grype sample/sbom/team_one-image.grype.json -o runs/sbom_graph.html --focus libssl1.1
```

대시보드: `streamlit run app_dashboard.py` → "부품 의존성 그래프 (SBOM)" 섹션 (부품 선택 박스 + 취약 경로 토글).

검증(가짜 Grype 4건으로): 전체 191 부품·565 관계 / `--focus libssl1.1` → 29 부품·44 관계, libssl1.1 Critical, 부모 `apache2-bin·libcurl4·openssl·libkrb5-3…` 정확.

## 6. 색칠하려면 (Grype 는 VM 에 있음)

`sample/sbom/team_one-image.grype.json` 이 아직 없음 → 지금 그래프는 색 없이 관계만. VM 에서:

```bash
grype sbom:team_one-image.cdx.json -o json --file team_one-image.grype.json
```
→ 결과를 `sample/sbom/` 에 넣으면 대시보드에 자동 색칠.

## 7. 다음 순서

1. DT 에 NVD API 키 + OSS Index 토큰 → 취약점 DB 미러링 (Score/VEX 의 전제)
2. BOM 재업로드 → Risk Score
3. 상위 CVE VEX 지정 (`not_affected` + `code_not_present` 등) → VEX 내보내기 (BOM-Link 자동)
4. 부모/자식 프로젝트 (source / image)
5. ✅ 그래프 탭 (이 문서)

"""Grype 결과(JSON) → 대시보드용 summary.md.

app_dashboard.py / dashboard.py 의 parse_sbom_summary 가 읽는 형식으로 뽑는다:
  - 심각도 표 (Critical | High | Medium | Low | Negligible | 합계)
  - 악용 확인(KEV) 건수
  - DB 기준 시각
→ 이게 있어야 대시보드의 "부품 Critical" 카드·위험점수·LLM 보고서에 SBOM 이 녹는다.

사용:
  grype "sbom:runs/sbom/img.cdx.json" -o json > runs/sbom/img.grype.json
  python3 tools/summarize_grype.py runs/sbom/img.grype.json -o sbom/summary.md --image python:3.9-slim
"""
import argparse
import collections
import datetime
import json
import os

SEV = ["Critical", "High", "Medium", "Low", "Negligible"]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("grype_json", help="grype -o json 출력")
    ap.add_argument("-o", "--out", default="sbom/summary.md")
    ap.add_argument("--image", default="SBOM", help="대상 이미지 이름(표시용)")
    a = ap.parse_args()

    data = json.load(open(a.grype_json, encoding="utf-8"))
    matches = data.get("matches", []) or []

    cnt = collections.Counter()
    kev = 0
    for m in matches:
        v = m.get("vulnerability", {}) or {}
        sev = (v.get("severity") or "Unknown").capitalize()
        cnt[sev if sev in SEV else "Negligible"] += 1   # Unknown 은 Negligible 로 합산
        if v.get("knownExploited") or v.get("kev"):     # 버전별 스키마 상이, 없으면 0
            kev += 1
    total = len(matches)

    # DB 기준 시각 (Grype 버전별 위치 다름)
    db = (data.get("descriptor", {}) or {}).get("db", {}) or {}
    built = db.get("built") or (db.get("status", {}) or {}).get("built") or ""
    built = str(built).split("T")[0] if built else datetime.date.today().isoformat()

    rows = [cnt.get(s, 0) for s in SEV]  # Crit High Med Low Neg
    out = []
    out.append(f"# SBOM 취약점 요약 — {a.image}\n")
    out.append("| Critical | High | Medium | Low | Negligible | 합계 |")
    out.append("|---|---|---|---|---|---|")
    out.append(f"| {rows[0]} | {rows[1]} | {rows[2]} | {rows[3]} | {rows[4]} | {total} |\n")
    out.append(f"- 악용 확인(KEV) **{kev}**건")
    out.append(f"- DB 기준 시각 | {built} (Grype) |\n")

    tops = [m for m in matches
            if (m.get("vulnerability", {}) or {}).get("severity") in ("Critical", "High")][:10]
    if tops:
        out.append("## 상위 취약 (참고)\n")
        out.append("| CVE | 심각도 | 패키지 | 설치버전 | 수정버전 |")
        out.append("|---|---|---|---|---|")
        for m in tops:
            v = m.get("vulnerability", {}) or {}
            art = m.get("artifact", {}) or {}
            fix = ",".join((v.get("fix", {}) or {}).get("versions", []) or []) or "-"
            out.append(f"| {v.get('id','')} | {v.get('severity','')} | "
                       f"{art.get('name','')} | {art.get('version','')} | {fix} |")

    os.makedirs(os.path.dirname(a.out) or ".", exist_ok=True)
    with open(a.out, "w", encoding="utf-8") as f:
        f.write("\n".join(out) + "\n")
    print(f"[summary] matches {total} "
          f"(C{rows[0]}/H{rows[1]}/M{rows[2]}/L{rows[3]}/N{rows[4]}) KEV{kev} -> {a.out}", flush=True)


if __name__ == "__main__":
    main()

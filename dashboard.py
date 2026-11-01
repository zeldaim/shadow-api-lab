"""통합 대시보드 + 자동 보고서 생성기.

analyze.py 가 쓰는 같은 입력(명세 인벤토리 · 스캔 · Zeek http.log) + SBOM 요약을 받아
  1) dashboard.html  — 한 장짜리 대시보드 (KPI 카드 · 연관성 · 분류표). 더블클릭으로 열림
  2) report.md       — 규칙 기반 자동 보고서 (요약 · 위험순위 · 권고)
를 만든다.

연관성(이게 핵심): 명세 ─ 스캔 ─ 미러링 ─ SBOM 을 엔드포인트 한 줄에 모은다.
  명세에 있나 · 스캔에 열렸나 · 실제 호출됐나 · 그 서비스가 취약한 부품 위인가.

표준 라이브러리만 사용. analyze.py 의 헬퍼를 그대로 재사용한다.

사용법:
    python dashboard.py --http-log <http.log> --scan <scan.json>
                        --inventory <ndjson> [--inventory <ndjson> ...]
                        [--sbom-summary <summary.md>] [--exclude-ua lab-scanner]
                        [--title "Shadow API 통합 대시보드"] [-o <out_dir>]
"""
import argparse
import collections
import datetime
import html
import json
import os
import re

import sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # -I 모드에서도 같은 폴더의 analyze 를 찾게
import analyze  # noqa: E402  (normalize, is_api, load_inventory, load_zeek_http, FOUND)

SEV_ORDER = ["Critical", "High", "Medium", "Low"]


# ---------- 데이터 모으기 (analyze.py 와 같은 규칙) ----------
def build_rows(http_log, scan_path, inv_paths, exclude_ua):
    inv = analyze.load_inventory(inv_paths)
    http = analyze.load_zeek_http(http_log, exclude_ua)
    scan = json.load(open(scan_path, encoding="utf-8"))

    obs = collections.defaultdict(lambda: {"n": 0, "src": set(), "ports": set(), "ua": set(),
                                           "ids": collections.defaultdict(set)})
    non_api = 0
    for r in http:
        uri = r.get("uri", "-")
        if not analyze.is_api(uri):
            non_api += 1
            continue
        key = f"{r.get('method')} {analyze.normalize(uri)}"
        o = obs[key]
        o["n"] += 1
        o["src"].add(r.get("id.orig_h"))
        o["ports"].add(r.get("id.resp_p"))
        o["ua"].add(r.get("user_agent"))
        who = (r.get("id.orig_h") or "") + " " + (r.get("user_agent") or "")
        for i in re.findall(r"/(" + analyze.UUID_RE + r"|\d+)(?=/|$|\?)", uri):
            o["ids"][who].add(i)

    scanned, trap = {}, []
    for s in scan:
        key = f"{s['method']} {analyze.normalize(s['path'])}"
        if s["status_auth"] in analyze.FOUND:
            scanned[key] = s
        elif s["status_noauth"] in analyze.FOUND:
            trap.append(s)

    rows = []
    for k in sorted(set(obs) | set(scanned) | set(inv)):
        meta = inv.get(k, {})
        status = meta.get("status")
        cls = {"active": "documented", "deprecated": "zombie"}.get(status, "shadow")
        o, sc = obs.get(k), scanned.get(k)
        if cls == "documented":
            state = "사용 중" if o else ("열림·호출없음" if sc else "관측 안 됨")
        elif o and sc:
            state = "활동 중"
        elif sc:
            state = "잠든"
        elif o:
            state = "미러링만"
        else:
            state = "명세에만"
        max_ids = max((len(v) for v in o["ids"].values()), default=0) if o else 0
        rows.append({
            "key": k, "cls": cls, "state": state,
            "n": o["n"] if o else 0, "src": len(o["src"]) if o else 0,
            "ports": ",".join(sorted(p for p in o["ports"] if p)) if o else "",
            "scan": (f"{sc['status_noauth']}/{sc['status_auth']}" if sc else ""),
            "max_ids": max_ids, "service": meta.get("service", ""),
            "replaced_by": meta.get("replaced_by", ""),
        })
    return rows, inv, http, scan, trap, non_api


def parse_sbom_summary(path):
    """summarize_grype.py 의 summary.md 에서 심각도 숫자와 DB 기준 시각만 뽑는다."""
    if not path or not os.path.exists(path):
        return None
    txt = open(path, encoding="utf-8").read()
    sev = {}
    m = re.search(r"\|\s*(\d+)\s*\|\s*(\d+)\s*\|\s*(\d+)\s*\|\s*(\d+)\s*\|\s*\d+\s*\|\s*(\d+)\s*\|",
                  txt)  # Critical High Medium Low (Negligible) 합계
    if m:
        sev = dict(zip(SEV_ORDER, (int(m.group(i)) for i in range(1, 5))))
    kev = re.search(r"악용 확인.*?\*\*(\d+)", txt)
    db = re.search(r"DB 기준 시각 \| ([^\|]+?) \(", txt) or re.search(r"기준\s*\*\*([^*]+)\*\*", txt)
    return {"sev": sev, "kev": int(kev.group(1)) if kev else None,
            "db": db.group(1).strip() if db else None}


# ---------- 위험 점수 (규칙 기반) ----------
def risk(row, sbom):
    """노출 × 인증공백 × 활동 × 부품취약도 를 단순 가중합으로."""
    s = 0
    if row["cls"] == "zombie":
        s += 40
    elif row["cls"] == "shadow":
        s += 35
    if row["state"] in ("활동 중", "미러링만"):
        s += 25
    elif row["state"] == "잠든":
        s += 10
    if row["scan"].startswith(("401", "403")) and row["scan"].endswith(("200", "201")):
        s += 15  # 토큰만 있으면 통과 (인가 공백 가능성)
    if row["max_ids"] >= 10:
        s += 20  # ID 열거 (BOLA 징후)
    if sbom and sbom["sev"].get("Critical"):
        s += 10  # 그 아래 런타임에 Critical 취약점이 있음
    return min(s, 100)


# ---------- HTML ----------
def render_html(title, rows, inv, http, scan, trap, non_api, sbom, generated):
    cnt = collections.Counter(r["cls"] for r in rows)
    n_api_obs = len(http) - non_api
    ranked = sorted([r for r in rows if r["cls"] != "documented"],
                    key=lambda r: risk(r, sbom), reverse=True)

    def badge(cls):
        return {"zombie": "z", "shadow": "s", "documented": "d"}[cls]

    cards = [
        ("명세 엔드포인트", len(inv), "OpenAPI 로 선언된 API"),
        ("관측(미러링)", f"{n_api_obs}", "실제 호출된 API 요청"),
        ("스캔 경로", len(scan), "능동 스캔한 경로"),
        ("Shadow", cnt.get("shadow", 0), "명세에 없음"),
        ("Zombie", cnt.get("zombie", 0), "폐기됐는데 살아있음"),
    ]
    if sbom and sbom["sev"]:
        cards.append(("부품 Critical", sbom["sev"].get("Critical", 0),
                      f"KEV {sbom['kev']}" if sbom.get("kev") is not None else "이미지 취약점"))

    card_html = "\n".join(
        f'<div class="card"><div class="cv">{html.escape(str(v))}</div>'
        f'<div class="ct">{html.escape(t)}</div><div class="cs">{html.escape(s)}</div></div>'
        for t, v, s in cards)

    def row_tr(r):
        rk = risk(r, sbom)
        tone = "hi" if rk >= 60 else ("mid" if rk >= 35 else "lo")
        return (f'<tr><td><span class="b {badge(r["cls"])}">{r["cls"]}</span></td>'
                f'<td class="mono">{html.escape(r["key"])}</td><td>{html.escape(r["state"])}</td>'
                f'<td class="num">{r["n"]}</td><td class="num">{r["max_ids"] or ""}</td>'
                f'<td class="mono">{html.escape(r["scan"])}</td>'
                f'<td><div class="bar {tone}"><i style="width:{rk}%"></i><b>{rk}</b></div></td></tr>')

    risk_rows = "\n".join(row_tr(r) for r in ranked) or '<tr><td colspan="7">없음</td></tr>'

    # 연관성: 각 축이 무엇을 기여하는지
    assoc = f"""
    <div class="flow">
      <div class="node">명세<small>{len(inv)}</small></div><div class="arr">→</div>
      <div class="node">스캔<small>{len(scan)}</small></div><div class="arr">+</div>
      <div class="node">미러링<small>{n_api_obs}</small></div><div class="arr">+</div>
      <div class="node">SBOM<small>{(sbom['sev'].get('Critical','-') if sbom and sbom['sev'] else '-')}C</small></div>
      <div class="arr">=</div>
      <div class="node res">위험순위</div>
    </div>"""

    trap_html = ""
    if trap:
        items = ", ".join(f'<code>{html.escape(t["path"])}</code>' for t in trap[:10])
        trap_html = (f'<div class="warn"><b>스캔 함정 {len(trap)}개</b> — 토큰 없이는 "있음"으로 '
                     f'보이지만 토큰 들면 404. 토큰 들고 재스캔으로 제거함.<br>{items}</div>')

    sbom_note = ""
    if sbom and sbom.get("db"):
        sbom_note = f'<p class="muted">SBOM 취약점 DB 기준: {html.escape(sbom["db"])}</p>'

    return f"""<!doctype html><html lang="ko"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{html.escape(title)}</title>
<style>
:root{{--bg:#0f1420;--card:#19202e;--line:#2a3344;--tx:#e6ebf2;--mut:#8a97ab;--hi:#ff5a6a;--mid:#ffb74d;--lo:#4db6ac;--z:#ff5a6a;--s:#ffb74d;--d:#4db6ac}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--tx);font-family:system-ui,"Malgun Gothic",sans-serif;padding:24px}}
h1{{font-size:20px;margin:0 0 4px}}.muted{{color:var(--mut);font-size:12px;margin:2px 0}}
.cards{{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin:18px 0}}
.card{{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:14px}}
.cv{{font-size:30px;font-weight:700}}.ct{{font-size:13px;margin-top:2px}}.cs{{color:var(--mut);font-size:11px}}
.flow{{display:flex;align-items:center;gap:10px;flex-wrap:wrap;background:var(--card);border:1px solid var(--line);border-radius:12px;padding:16px;margin:14px 0}}
.node{{background:#222c3e;border:1px solid var(--line);border-radius:10px;padding:10px 16px;text-align:center;font-weight:600}}
.node small{{display:block;color:var(--mut);font-weight:400}}.node.res{{background:#3a2330;border-color:var(--hi);color:var(--hi)}}
.arr{{color:var(--mut);font-size:18px}}
table{{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:12px;overflow:hidden;font-size:13px}}
th,td{{padding:9px 10px;border-bottom:1px solid var(--line);text-align:left}}th{{color:var(--mut);font-weight:600;font-size:11px}}
.mono{{font-family:ui-monospace,Consolas,monospace;font-size:12px}}.num{{text-align:right}}
.b{{padding:2px 8px;border-radius:20px;font-size:11px;font-weight:700;color:#0f1420}}.b.z{{background:var(--z)}}.b.s{{background:var(--s)}}.b.d{{background:var(--d)}}
.bar{{position:relative;background:#222c3e;border-radius:6px;height:18px;overflow:hidden}}.bar i{{position:absolute;left:0;top:0;bottom:0}}
.bar b{{position:relative;padding-left:6px;font-size:11px;line-height:18px}}.bar.hi i{{background:var(--hi)}}.bar.mid i{{background:var(--mid)}}.bar.lo i{{background:var(--lo)}}
.warn{{background:#2a2416;border:1px solid var(--mid);border-radius:10px;padding:12px;font-size:12px;margin:14px 0}}
code{{background:#222c3e;padding:1px 5px;border-radius:4px;font-size:11px}}
h2{{font-size:15px;margin:22px 0 8px}}
</style></head><body>
<h1>{html.escape(title)}</h1>
<p class="muted">생성 {html.escape(generated)} · 자동 생성 (규칙 기반)</p>
<div class="cards">{card_html}</div>
<h2>연관성 — 네 축을 모아 위험을 매긴다</h2>
{assoc}
<h2>위험 순위 (Shadow · Zombie)</h2>
<table><thead><tr><th>분류</th><th>엔드포인트</th><th>상태</th><th>호출</th><th>최대ID</th><th>스캔(무인증/인증)</th><th>위험도</th></tr></thead>
<tbody>{risk_rows}</tbody></table>
{trap_html}
{sbom_note}
</body></html>"""


# ---------- 규칙 기반 보고서 ----------
def render_report(title, rows, inv, http, scan, trap, non_api, sbom, generated):
    cnt = collections.Counter(r["cls"] for r in rows)
    ranked = sorted([r for r in rows if r["cls"] != "documented"],
                    key=lambda r: risk(r, sbom), reverse=True)
    o = []
    w = o.append
    w(f"# {title} — 자동 보고서\n")
    w(f"- 생성: {generated} (규칙 기반)")
    w(f"- 명세 {len(inv)} · 관측(API) {len(http)-non_api} · 스캔 {len(scan)}")
    w(f"- **Shadow {cnt.get('shadow',0)} · Zombie {cnt.get('zombie',0)}**")
    if sbom and sbom["sev"]:
        w(f"- 이미지 취약점 Critical {sbom['sev'].get('Critical')} / High {sbom['sev'].get('High')}"
          + (f" · KEV {sbom['kev']}" if sbom.get('kev') is not None else "")
          + (f" (DB {sbom['db']})" if sbom.get('db') else ""))
    w("\n## 위험 순위\n")
    w("| 순위 | 분류 | 엔드포인트 | 상태 | 위험도 | 근거 |")
    w("|---|---|---|---|---|---|")
    for i, r in enumerate(ranked, 1):
        why = []
        if r["max_ids"] >= 10:
            why.append(f"ID {r['max_ids']}개 열거(BOLA 징후)")
        if r["scan"].startswith(("401", "403")) and r["scan"].endswith(("200", "201")):
            why.append("토큰만 있으면 통과")
        if r["state"] == "미러링만":
            why.append("스캔엔 안 잡히고 호출만 됨")
        if r["state"] == "잠든":
            why.append("열려만 있고 호출 없음")
        w(f"| {i} | {r['cls']} | `{r['key']}` | {r['state']} | {risk(r,sbom)} | {', '.join(why) or '-'} |")
    w("\n## 권고\n")
    zdead = [r for r in ranked if r["state"] == "잠든"]
    zlive = [r for r in ranked if r["cls"] in ("zombie", "shadow") and r["state"] == "활동 중"]
    if zdead:
        w(f"1. **즉시 제거**: 열려만 있고 아무도 안 쓰는 {len(zdead)}개 — "
          + ", ".join(f"`{r['key']}`" for r in zdead))
    if zlive:
        w(f"2. **사용처 확인 후 조치**: 실제 호출 중인 {len(zlive)}개 — 정상 사용인지 공격인지 먼저 확인")
    if trap:
        w(f"3. 스캔은 반드시 **토큰 들고도** 한 번 더 (무인증만 하면 {len(trap)}개 오탐)")
    if sbom and sbom["sev"].get("Critical"):
        w("4. 위 엔드포인트가 도는 런타임에 Critical 취약점 존재 → 베이스 이미지 업데이트 병행")
    return "\n".join(o) + "\n"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--http-log", required=True)
    ap.add_argument("--scan", required=True)
    ap.add_argument("--inventory", action="append", required=True)
    ap.add_argument("--sbom-summary")
    ap.add_argument("--exclude-ua", action="append", default=[])
    ap.add_argument("--title", default="Shadow API 통합 대시보드")
    ap.add_argument("-o", "--out", default=".")
    a = ap.parse_args()

    rows, inv, http, scan, trap, non_api = build_rows(a.http_log, a.scan, a.inventory, a.exclude_ua)
    sbom = parse_sbom_summary(a.sbom_summary)
    generated = datetime.datetime.now().strftime("%Y-%m-%d %H:%M")

    os.makedirs(a.out, exist_ok=True)
    hp = os.path.join(a.out, "dashboard.html")
    rp = os.path.join(a.out, "report.md")
    open(hp, "w", encoding="utf-8").write(render_html(a.title, rows, inv, http, scan, trap, non_api, sbom, generated))
    open(rp, "w", encoding="utf-8").write(render_report(a.title, rows, inv, http, scan, trap, non_api, sbom, generated))

    # LLM 보고서 연결 지점 (나중에): report.md 의 수치를 Claude API 로 보내 문장형 보고서를 추가 생성.
    #   폐쇄망이면 수치만 반출. 여기서는 규칙 기반까지만 한다.
    print(f"대시보드: {hp}")
    print(f"보고서  : {rp}")
    print(f"Shadow {sum(1 for r in rows if r['cls']=='shadow')} · "
          f"Zombie {sum(1 for r in rows if r['cls']=='zombie')}")


if __name__ == "__main__":
    main()

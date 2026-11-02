"""CycloneDX SBOM → 부품 의존성 그래프 (취약 부품은 빨간 노드).

SBOM 의 dependencies[] (누가 누구를 끌고 왔나) 를 그래프로 그리고,
Grype JSON 이 있으면 부품마다 가장 높은 심각도로 색을 칠한다.

  - 노드 색 : Critical 빨강 / High 주황 / Medium 노랑 / Low 회색 / 취약 없음 연회색
  - 노드 크기: CVE 개수
  - 루트    : metadata.component (이미지 자체). 부모가 없는 부품을 루트에 연결
  - --only-vuln : 취약 부품 + 그 부품까지 이어지는 상위 경로만 남김
                  → "취약한 openssl 을 누가 끌고 왔나" 를 바로 보여줌

사용:
  python tools/sbom_graph.py sample/sbom/team_one-image.cdx.json \\
      --grype sample/sbom/team_one-image.grype.json -o runs/sbom_graph.html [--only-vuln]

app_dashboard.py 는 build_graph() + render_html() 을 그대로 불러 쓴다.
"""
import argparse
import collections
import html
import json
import os

SEV_ORDER = ["Critical", "High", "Medium", "Low", "Negligible", "Unknown"]
SEV_COLOR = {
    "Critical": "#d62728", "High": "#ff7f0e", "Medium": "#e7c000",
    "Low": "#9e9e9e", "Negligible": "#bdbdbd", "Unknown": "#bdbdbd", None: "#dfe6ee",
}
# 오프라인(폐쇄망)이면 이 파일을 내려받아 같은 폴더에 두고 경로만 바꾸면 된다.
VIS_JS = "https://unpkg.com/vis-network@9.1.9/standalone/umd/vis-network.min.js"


def _strip_purl(p):
    """purl 의 ?qualifiers / #subpath 를 떼서 Grype·SBOM 표기 차이를 흡수."""
    return (p or "").split("?")[0].split("#")[0]


def load_grype(path):
    """Grype JSON → {key: {"sev": 최고심각도, "n": CVE수, "ids": [...]}}. key 는 purl 과 name@version 둘 다."""
    if not path or not os.path.exists(path):
        return {}
    data = json.load(open(path, encoding="utf-8"))
    acc = collections.defaultdict(lambda: {"sev": None, "n": 0, "ids": []})
    for m in data.get("matches", []) or []:
        v = m.get("vulnerability", {}) or {}
        art = m.get("artifact", {}) or {}
        sev = (v.get("severity") or "Unknown").capitalize()
        sev = sev if sev in SEV_ORDER else "Unknown"
        for key in {_strip_purl(art.get("purl")), f"{art.get('name')}@{art.get('version')}"} - {""}:
            a = acc[key]
            a["n"] += 1
            a["ids"].append((SEV_ORDER.index(sev), v.get("id", "")))
            if a["sev"] is None or SEV_ORDER.index(sev) < SEV_ORDER.index(a["sev"]):
                a["sev"] = sev
    for a in acc.values():
        a["ids"] = [i for _, i in sorted(a["ids"])]
    return dict(acc)


def build_graph(cdx_path, grype_path=None, only_vuln=False, focus=None):
    """SBOM(+Grype) → {"nodes": [...], "edges": [(from, to)], "root": ref, "stats": {...}}.

    focus: 부품 이름(예 "libssl1.1"). 그 부품 + 루트까지 거슬러 올라가는 경로만 남긴다.
    only_vuln: 취약 부품 전부 + 상위 경로 (libc6 처럼 모두가 의존하는 부품이 취약하면 거의 다 남음).
    """
    d = json.load(open(cdx_path, encoding="utf-8"))
    vulns = load_grype(grype_path)

    comps = {}
    for c in d.get("components", []) or []:
        if c.get("type") == "file" or not c.get("bom-ref"):
            continue
        v = vulns.get(_strip_purl(c.get("purl"))) or vulns.get(f"{c.get('name')}@{c.get('version')}")
        comps[c["bom-ref"]] = {
            "id": c["bom-ref"], "name": c.get("name", "?"), "version": c.get("version", ""),
            "purl": c.get("purl", ""), "sev": v["sev"] if v else None,
            "n": v["n"] if v else 0, "ids": v["ids"][:8] if v else [],
        }

    edges = set()
    for dep in d.get("dependencies", []) or []:
        src = dep.get("ref")
        for dst in dep.get("dependsOn", []) or []:
            if src in comps and dst in comps and src != dst:
                edges.add((src, dst))

    # 루트 = 이미지 자체. 부모 없는 부품(직접 설치된 것)을 루트 밑에 매단다.
    meta = (d.get("metadata", {}) or {}).get("component", {}) or {}
    root = meta.get("bom-ref") or "__root__"
    comps[root] = {"id": root, "name": meta.get("name", "SBOM"), "version": meta.get("version", ""),
                   "purl": "", "sev": None, "n": 0, "ids": [], "root": True}
    has_parent = {b for _, b in edges}
    for ref in comps:
        if ref != root and ref not in has_parent:
            edges.add((root, ref))

    if only_vuln or focus:
        parents = collections.defaultdict(set)
        for a, b in edges:
            parents[b].add(a)
        start = [r for r, c in comps.items() if (c["name"] == focus if focus else c["n"])]
        keep, stack = set(), start
        while stack:  # 취약 부품에서 위로 거슬러 올라가며 경로 보존
            r = stack.pop()
            if r not in keep:
                keep.add(r)
                stack.extend(parents[r])
        keep.add(root)
        comps = {r: c for r, c in comps.items() if r in keep}
        edges = {(a, b) for a, b in edges if a in keep and b in keep}

    vuln_nodes = [c for c in comps.values() if c["n"]]
    stats = {
        "components": len(comps) - 1, "edges": len(edges), "vulnerable": len(vuln_nodes),
        "by_sev": collections.Counter(c["sev"] for c in vuln_nodes),
        "grype": bool(vulns),
    }
    return {"nodes": list(comps.values()), "edges": sorted(edges), "root": root, "stats": stats}


def render_html(g, height=650):
    """vis-network 로 그린 단독 HTML. 레이아웃 시드 고정 → 새로고침해도 모양이 같다."""
    nodes = []
    for c in g["nodes"]:
        tip = f"{c['name']} {c['version']}\n{c['purl']}"
        if c["n"]:
            tip += f"\n{c['sev']} 외 CVE {c['n']}건\n" + "\n".join(c["ids"])
        nodes.append({
            "id": c["id"], "label": c["name"], "title": tip,
            "shape": "box" if c.get("root") else "dot",
            "size": 10 + min(c["n"], 40) * 0.8,
            "color": "#1f4e79" if c.get("root") else SEV_COLOR.get(c["sev"]),
            "font": {"color": "#ffffff" if c.get("root") else "#333333", "size": 12},
        })
    edges = [{"from": a, "to": b, "arrows": "to"} for a, b in g["edges"]]
    legend = " ".join(f'<span style="color:{SEV_COLOR[s]}">●</span> {s}' for s in SEV_ORDER[:4])
    return f"""<!doctype html><html><head><meta charset="utf-8">
<script src="{VIS_JS}"></script>
<style>body{{margin:0;font-family:sans-serif}}#g{{height:{height}px;border:1px solid #ddd}}
#lg{{font-size:12px;padding:4px}}</style></head><body>
<div id="lg">{legend} <span style="color:{SEV_COLOR[None]}">●</span> 취약 없음 · 크기 = CVE 수 · 노드에 마우스 올리면 상세</div>
<div id="g"></div>
<script>
const data = {{nodes: new vis.DataSet({json.dumps(nodes, ensure_ascii=False)}),
               edges: new vis.DataSet({json.dumps(edges)})}};
const net = new vis.Network(document.getElementById("g"), data, {{
  layout: {{randomSeed: 42}},
  edges: {{color: {{color: "#c5ccd6"}}, width: 0.6, smooth: false}},
  physics: {{solver: "forceAtlas2Based", stabilization: {{iterations: 300}}}},
  interaction: {{hover: true, tooltipDelay: 100}}
}});
net.once("stabilizationIterationsDone", () => net.setOptions({{physics: false}}));
</script></body></html>"""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cdx", help="CycloneDX JSON (Syft 출력)")
    ap.add_argument("--grype", help="grype -o json 출력 (있으면 취약 부품 색칠)")
    ap.add_argument("-o", "--out", default="runs/sbom_graph.html")
    ap.add_argument("--only-vuln", action="store_true", help="취약 부품 + 상위 경로만")
    ap.add_argument("--focus", help="이 부품(이름)을 누가 끌고 왔나 — 상위 경로만")
    a = ap.parse_args()

    g = build_graph(a.cdx, a.grype, a.only_vuln, a.focus)
    os.makedirs(os.path.dirname(a.out) or ".", exist_ok=True)
    with open(a.out, "w", encoding="utf-8") as f:
        f.write(render_html(g))
    s = g["stats"]
    print(f"[graph] 부품 {s['components']} · 관계 {s['edges']} · 취약 부품 {s['vulnerable']} "
          f"{dict(s['by_sev'])} -> {html.escape(a.out)}", flush=True)


if __name__ == "__main__":
    main()

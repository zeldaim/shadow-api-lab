"""소스 코드(PHP) 라우트 ⊖ openapi.yaml = Shadow — 서버를 안 띄우고 소스로 판정.

쇼핑몰(team_one web/src)이 안 돌 때 쓰는 화이트박스 방식.
  코드에 있는 라우트 = 실제로 서비스되는 것 (스캔으로 찾으려던 '열린 것'의 정답)
  openapi.yaml       = 문서화된 것
  ─────────────────────────────────────────
  코드 O · 명세 X    → Shadow
  코드 O · 명세 O    → documented
  코드 X · 명세 O    → 유령 명세 (문서만 있고 구현 없음)

읽는 패턴 (team_one 구조 기준)
  public/api/**/index.php 의
    $router->add('GET', '/api/v2/products/{id}', [...], true)          ← v2 Router
    $method === 'GET' && preg_match('#^/api/v1/users/([^/]+)$#', ...)  ← v1 수동 분기
    $method === 'GET' && $path === '/api/v1/diagnostics/ping'
경로 파라미터는 {userId}·{product_id}·([^/]+) 모두 {id} 로 통일 (analyze.py · openapi_to_inventory.py 와 같은 규칙).

사용:
  python tools/routes_from_source.py <team_one/web/src> [-o runs/team_one_source]
→ routes.json (코드 라우트, 파일:줄) · report.md (판정표) · truth.txt (나중에 스캔 채점용 정답지)
"""
import argparse
import glob
import json
import os
import re

METHODS = {"get", "post", "put", "patch", "delete", "head", "options"}
ROUTER_ADD = re.compile(r"""\$router->add\(\s*'(\w+)'\s*,\s*'([^']+)'(.*)$""")
MANUAL_RE = re.compile(r"""\$method\s*===\s*'(\w+)'\s*&&\s*preg_match\(\s*'#\^?([^#$]+)\$?#'""")
MANUAL_EQ = re.compile(r"""\$method\s*===\s*'(\w+)'\s*&&\s*\$path\s*===\s*'([^']+)'""")


def norm(path):
    p = re.sub(r"\{[^}]+\}", "{id}", path)
    p = re.sub(r"\(\[\^/\]\+\)|\(\\d\+\)|\([^)]*\)", "{id}", p)  # 정규식 캡처 그룹 → {id}
    return p.rstrip("/") or "/"


def routes_from_php(src_dir):
    out = []
    for f in sorted(glob.glob(os.path.join(src_dir, "public", "api", "**", "*.php"), recursive=True)):
        rel = os.path.relpath(f, src_dir).replace("\\", "/")
        for n, line in enumerate(open(f, encoding="utf-8"), 1):
            if line.lstrip().startswith("//"):
                continue
            m = ROUTER_ADD.search(line)
            if m:
                out.append({"method": m.group(1).upper(), "path": norm(m.group(2)),
                            "auth": bool(re.search(r",\s*true\s*\)", m.group(3))),
                            "where": f"{rel}:{n}"})
                continue
            for rx in (MANUAL_RE, MANUAL_EQ):
                m = rx.search(line)
                if m:
                    # v1 프런트 컨트롤러는 라우팅 전에 토큰부터 검사 → 모든 경로 인증 필요
                    out.append({"method": m.group(1).upper(), "path": norm(m.group(2)),
                                "auth": True, "where": f"{rel}:{n}"})
                    break
    return out


def spec_ops(spec_path):
    """openapi.yaml → {"GET /api/v2/x": "active"|"deprecated"}. pyyaml 있으면 사용, 없으면 들여쓰기 파서."""
    text = open(spec_path, encoding="utf-8").read()
    ops = {}
    try:
        import yaml
        for path, item in (yaml.safe_load(text).get("paths") or {}).items():
            for m, op in (item or {}).items():
                if m.lower() in METHODS:
                    dep = isinstance(op, dict) and op.get("deprecated") is True
                    ops[f"{m.upper()} {norm(path)}"] = "deprecated" if dep else "active"
        return ops
    except ImportError:
        pass
    in_paths, path, cur = False, None, None
    for line in text.splitlines():
        if re.match(r"^paths:\s*$", line):
            in_paths = True
            continue
        if in_paths and re.match(r"^\S", line):
            break  # paths: 블록 끝
        if not in_paths:
            continue
        m = re.match(r"^  (/\S*):\s*$", line)
        if m:
            path = norm(m.group(1))
            continue
        m = re.match(r"^    (\w+):\s*$", line)
        if m and path and m.group(1).lower() in METHODS:
            cur = f"{m.group(1).upper()} {path}"
            ops[cur] = "active"
            continue
        if cur and re.match(r"^      deprecated:\s*true", line):
            ops[cur] = "deprecated"
    return ops


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("src", help="team_one/web/src")
    ap.add_argument("--spec", help="기본: <src>/public/docs/openapi.yaml")
    ap.add_argument("-o", "--out", default="runs/team_one_source")
    a = ap.parse_args()
    spec = a.spec or os.path.join(a.src, "public", "docs", "openapi.yaml")

    code = routes_from_php(a.src)
    ops = spec_ops(spec)
    code_keys = {f"{r['method']} {r['path']}": r for r in code}

    rows = []
    for k in sorted(set(code_keys) | set(ops)):
        r = code_keys.get(k)
        if r and k in ops:
            cls = "zombie" if ops[k] == "deprecated" else "documented"
        elif r:
            cls = "shadow"
        else:
            cls = "ghost-spec"
        rows.append({"key": k, "cls": cls, "auth": (r or {}).get("auth"), "where": (r or {}).get("where", "-")})

    os.makedirs(a.out, exist_ok=True)
    json.dump(code, open(os.path.join(a.out, "routes.json"), "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    with open(os.path.join(a.out, "truth.txt"), "w", encoding="utf-8") as f:
        f.write("# 소스 기준 실제 열린 API (method path) — 스캔 결과 채점용 정답지\n")
        f.write("\n".join(sorted(code_keys)) + "\n")

    cnt = {c: sum(1 for r in rows if r["cls"] == c) for c in ("documented", "shadow", "zombie", "ghost-spec")}
    label = {"shadow": "🔴 Shadow", "zombie": "🟠 Zombie", "ghost-spec": "⚪ 유령 명세", "documented": "✅ documented"}
    md = ["# 소스 기준 Shadow 판정 — team_one 쇼핑몰\n",
          f"- 코드 라우트 {len(code_keys)}개 (`public/api/**/*.php`) · 명세 operation {len(ops)}개 (`{os.path.basename(spec)}`)",
          f"- **Shadow {cnt['shadow']}** · Zombie {cnt['zombie']} · documented {cnt['documented']} · 유령 명세 {cnt['ghost-spec']}\n",
          "| 분류 | 엔드포인트 | 인증 | 코드 위치 |", "|---|---|---|---|"]
    order = ["shadow", "zombie", "ghost-spec", "documented"]
    for r in sorted(rows, key=lambda r: (order.index(r["cls"]), r["key"])):
        auth = "-" if r["auth"] is None else ("필요" if r["auth"] else "없음")
        md.append(f"| {label[r['cls']]} | `{r['key']}` | {auth} | `{r['where']}` |")
    md.append("\n> 소스 판정은 '코드에 라우트가 있다'까지. 실제로 밖에서 열려 있는지(WAF·Apache IP 제한·배포 여부)는 "
              "서버가 돌 때 스캔으로 확인 → 이 truth.txt 로 채점.")
    open(os.path.join(a.out, "report.md"), "w", encoding="utf-8").write("\n".join(md) + "\n")
    print(f"[source] 코드 {len(code_keys)} · 명세 {len(ops)} → Shadow {cnt['shadow']} "
          f"Zombie {cnt['zombie']} documented {cnt['documented']} 유령명세 {cnt['ghost-spec']} -> {a.out}/", flush=True)


if __name__ == "__main__":
    main()

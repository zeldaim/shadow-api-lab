"""app.log(JSON) → Shadow / Zombie API 판정 (독립 실행, 표준 라이브러리만).

team_one 쇼핑몰 앱이 남기는 구조화 로그(JSON 한 줄/요청)를 명세(inventory)와 대조해
  · 명세에 없음            → Shadow (문서 밖에서 살아있는 API)
  · 명세에 deprecated 인데 관측됨 → Zombie (폐기했는데 아직 불림)
를 가려낸다. Elasticsearch 없이 로그파일 + inventory 만으로 돈다.

기준(inventory)은 두 가지로 줄 수 있다:
  (A) openapi_to_inventory.py 가 뽑은 NDJSON  →  --inventory inventory.ndjson   (권장)
  (B) OpenAPI 스펙 자체                         →  --openapi openapi.yaml|json
      (.yaml 은 pyyaml 필요. 없으면 (A)를 쓰거나 openapi_to_inventory.py 를 먼저 돌려라)

로그 스키마(앱이 남기는 그대로, public/api/index.php 의 Logger::write):
  {"timestamp","request_id","client_ip","method","path","status",
   "response_bytes","user_id","duration_ms","user_agent"}

경로 정규화: /api/v1/users/123 → /api/v1/users/{id}
  (openapi_to_inventory.py 의 {userId}→{id} 및 ES ingest pipeline 과 같은 규칙)

사용:
  python3 tools/shadow_from_log.py --log logs/app.log --inventory inventory.ndjson
  python3 tools/shadow_from_log.py --log logs/app.log --openapi web/src/public/docs/openapi.yaml \\
          --exclude-ua lab-scanner -o shadow_report.md
"""
import argparse
import collections
import json
import re
import sys

METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
HEX = re.compile(r"^[0-9a-fA-F]{16,}$")


def normalize(path):
    """경로의 ID 세그먼트를 {id}로 통일. inventory 키와 맞추기 위한 핵심."""
    p = (path or "/").split("?", 1)[0].split("#", 1)[0]
    p = p.rstrip("/") or "/"
    out = []
    for seg in p.split("/"):
        if seg.isdigit() or UUID.match(seg) or HEX.match(seg):
            out.append("{id}")
        else:
            out.append(seg)
    return "/".join(out) or "/"


def id_value(path):
    """정규화 때 {id}로 바뀐 '원래 값'들(열거 탐지용). 예: /users/7 → ['7']."""
    p = (path or "/").split("?", 1)[0].split("#", 1)[0].rstrip("/")
    vals = []
    for seg in p.split("/"):
        if seg.isdigit() or UUID.match(seg) or HEX.match(seg):
            vals.append(seg)
    return vals


# ---------- inventory(기준) 읽기 ----------
def load_inventory_ndjson(path):
    """openapi_to_inventory.py 출력(bulk NDJSON). {"index":{}} 액션 줄은 건너뛴다.
    반환: (documented set, deprecated set) — 둘 다 'METHOD /정규화경로' 키."""
    documented, deprecated = set(), set()
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                o = json.loads(line)
            except ValueError:
                continue
            key = o.get("endpoint_key")
            if not key:
                continue  # 액션 줄({"index":{}}) 등
            m, _, ep = key.partition(" ")
            key = f"{m.upper()} {normalize(ep)}"
            documented.add(key)
            if o.get("status") == "deprecated":
                deprecated.add(key)
    return documented, deprecated


def load_inventory_openapi(path):
    """OpenAPI 스펙(.json/.yaml)에서 직접 기준을 만든다."""
    with open(path, encoding="utf-8") as f:
        text = f.read()
    if path.lower().endswith((".yaml", ".yml")):
        try:
            import yaml  # noqa
        except ImportError:
            sys.exit("[오류] YAML 스펙은 pyyaml 필요. `pip install pyyaml` 하거나 "
                     "openapi_to_inventory.py 로 NDJSON을 만들어 --inventory 로 주세요.")
        spec = yaml.safe_load(text)
    else:
        spec = json.loads(text)

    documented, deprecated = set(), set()
    for raw_path, ops in (spec.get("paths") or {}).items():
        ep = normalize(re.sub(r"\{[^}]+\}", "{id}", raw_path))
        if not isinstance(ops, dict):
            continue
        for method, op in ops.items():
            if method.upper() not in METHODS:
                continue
            key = f"{method.upper()} {ep}"
            documented.add(key)
            if isinstance(op, dict) and op.get("deprecated") is True:
                deprecated.add(key)
    return documented, deprecated


# ---------- 로그 읽기 ----------
def read_log(path, api_prefix, exclude_ua):
    """JSON 로그 줄들을 (method, norm_path, raw_path, ip, user, status) 로."""
    rows = []
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                o = json.loads(line)
            except ValueError:
                continue
            ua = (o.get("user_agent") or "")
            if exclude_ua and exclude_ua in ua:
                continue
            raw = o.get("path") or ""
            norm = normalize(raw)
            if api_prefix and not norm.startswith(api_prefix):
                continue  # 페이지·정적파일 등은 제외
            rows.append({
                "method": (o.get("method") or "GET").upper(),
                "norm": norm,
                "raw": raw.split("?", 1)[0],
                "ip": o.get("client_ip") or "",
                "user": o.get("user_id"),
                "status": o.get("status"),
            })
    return rows


# ---------- 판정 ----------
def classify(rows, documented, deprecated):
    """키별로 집계 + 분류. 반환: dict[key] = {kind, hits, ips, users, ids, by_caller}"""
    agg = {}
    for r in rows:
        key = f"{r['method']} {r['norm']}"
        a = agg.get(key)
        if a is None:
            if key in deprecated:
                kind = "zombie"
            elif key in documented:
                kind = "documented"
            else:
                kind = "shadow"
            a = agg[key] = {"kind": kind, "hits": 0, "ips": set(), "users": set(),
                            "ids": set(), "by_caller": collections.Counter()}
        a["hits"] += 1
        a["ips"].add(r["ip"])
        if r["user"] is not None:
            a["users"].add(r["user"])
        vals = id_value(r["raw"])
        for v in vals:
            a["ids"].add(v)
        if vals:  # 호출자별로 몇 개의 서로 다른 id를 건드렸나 (BOLA 열거 신호)
            caller = r["user"] if r["user"] is not None else r["ip"]
            a["by_caller"][caller] += 1
    return agg


def render(agg, documented, deprecated, log_path):
    out = []
    w = out.append
    shadow = {k: v for k, v in agg.items() if v["kind"] == "shadow"}
    zombie = {k: v for k, v in agg.items() if v["kind"] == "zombie"}
    doc = {k: v for k, v in agg.items() if v["kind"] == "documented"}

    w("# Shadow / Zombie API 판정 보고서 (로그 기반)\n")
    w(f"- 입력 로그: `{log_path}`")
    w(f"- 기준(inventory): 문서화 {len(documented)}개 · 폐기(deprecated) {len(deprecated)}개")
    w(f"- 관측된 고유 엔드포인트: {len(agg)}개 "
      f"(🔴 Shadow {len(shadow)} · 🟠 Zombie {len(zombie)} · ✅ 문서 {len(doc)})\n")

    def table(title, data):
        w(f"## {title} ({len(data)})\n")
        if not data:
            w("_없음_\n")
            return
        w("| 엔드포인트 | 호출수 | 출처IP | 사용자 | 건드린 id수 | 열거 의심(최다 호출자) |")
        w("|---|---|---|---|---|---|")
        for key, a in sorted(data.items(), key=lambda kv: -kv[1]["hits"]):
            top = a["by_caller"].most_common(1)
            enum = f"{top[0][0]} → {top[0][1]}개" if top and top[0][1] >= 3 else "—"
            w(f"| `{key}` | {a['hits']} | {len(a['ips'])} | {len(a['users'])} "
              f"| {len(a['ids'])} | {enum} |")
        w("")

    table("🔴 Shadow — 명세 밖에서 살아있음", shadow)
    table("🟠 Zombie — 폐기했는데 아직 불림", zombie)

    w("## 권고\n")
    if shadow:
        w("- **Shadow**: 명세에 없음 = 관리 밖. 실제로 쓰면 **명세 등재(정상화)**, 아니면 **차단/제거**. "
          "'열거 의심'이 뜬 것은 BOLA 등 **우선 점검**.")
    if zombie:
        w("- **Zombie**: 폐기 선언됐는데 트래픽 있음. **호출자부터 확인** 후 사용처 이전 → 제거.")
    if not shadow and not zombie:
        w("- 명세와 실제가 일치. 간극 없음. ✅")
    w("\n> 판정 기준: `METHOD + 정규화경로`가 inventory에 없으면 Shadow, "
      "status=deprecated면 Zombie. 취약 여부와 무관 — '관리 밖'인지를 본다.")
    return "\n".join(out)


def main():
    ap = argparse.ArgumentParser(description="app.log(JSON) → Shadow/Zombie 판정")
    ap.add_argument("--log", required=True, help="앱 JSON 로그 (한 줄/요청)")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--inventory", help="openapi_to_inventory.py 가 뽑은 NDJSON (권장)")
    g.add_argument("--openapi", help="OpenAPI 스펙(.json/.yaml) 에서 직접")
    ap.add_argument("--api-prefix", default="/api/", help="이 접두사 경로만 판정 (기본 /api/)")
    ap.add_argument("--exclude-ua", default="", help="이 문자열이 든 User-Agent 제외 (예: 스캐너)")
    ap.add_argument("-o", "--out", help="보고서 .md 저장 경로 (없으면 화면 출력)")
    a = ap.parse_args()

    if a.inventory:
        documented, deprecated = load_inventory_ndjson(a.inventory)
    else:
        documented, deprecated = load_inventory_openapi(a.openapi)

    rows = read_log(a.log, a.api_prefix, a.exclude_ua)
    agg = classify(rows, documented, deprecated)
    report = render(agg, documented, deprecated, a.log)

    if a.out:
        with open(a.out, "w", encoding="utf-8") as f:
            f.write(report)
        print(f"[shadow] 로그 {len(rows)}줄 · 엔드포인트 {len(agg)}개 → {a.out}", flush=True)
    else:
        print(report)


if __name__ == "__main__":
    main()

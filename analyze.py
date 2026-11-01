"""미러링(Zeek http.log) + 스캔 결과 + 인벤토리 → Shadow / Zombie 판정 보고서.

사용법:
    python analyze.py --http-log <zeek http.log> --scan <scan.json>
                      --inventory <ndjson> [--inventory <ndjson> ...]
                      [--exclude-ua lab-scanner] [-o report.md]

판정
  인벤토리 status=active      → documented
  인벤토리 status=deprecated  → zombie
  인벤토리에 없음             → shadow
  좀비 · 섀도는 다시 나눈다
    스캔 O · 관측 X → 잠든   (열려만 있음 → 바로 제거 권고)
    스캔 O · 관측 O → 활동 중 (누가 쓰는지 먼저 확인)
    스캔 X · 관측 O → 스캔에 안 걸림 (다른 포트 · 단어 목록 밖 → 미러링으로만 발견)
표준 라이브러리만 사용한다.
"""
import argparse
import collections
import json
import re

FOUND = {200, 201, 204, 400, 401, 403, 405, 422}  # 404만 '없음'


UUID_RE = r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"


def normalize(path):
    path = path.split("?", 1)[0]
    path = re.sub(r"/" + UUID_RE + r"(?=/|$)", "/{id}", path)                    # UUID
    path = re.sub(r"/(?=[A-Za-z0-9]*\d)[A-Za-z0-9]{16,}(?=/|$)", "/{id}", path)  # 긴 무작위 ID (숫자 포함 16자 이상)
    path = re.sub(r"/\d+(?=/|$)", "/{id}", path)                                 # 숫자 ID
    return path.rstrip("/") or "/"


def is_api(path):
    """/api/v2/... 처럼 맨 앞이든, /identity/api/... 처럼 중간이든 /api/ 가 있으면 API"""
    return "/api/" in path.split("?", 1)[0]


def load_inventory(paths):
    inv = {}
    for p in paths:
        with open(p, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                d = json.loads(line)
                if "endpoint_key" in d:
                    inv[d["endpoint_key"]] = d
    return inv


def load_zeek_http(path, exclude_ua):
    rows, fields = [], None
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.rstrip("\n")
            if line.startswith("#fields"):
                fields = line.split("\t")[1:]
                continue
            if line.startswith("#") or not fields:
                continue
            r = dict(zip(fields, line.split("\t")))
            if any(x and x in r.get("user_agent", "") for x in exclude_ua):
                continue
            rows.append(r)
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--http-log", required=True)
    ap.add_argument("--scan", required=True)
    ap.add_argument("--inventory", action="append", required=True)
    ap.add_argument("--exclude-ua", action="append", default=[])
    ap.add_argument("-o", "--out")
    a = ap.parse_args()

    inv = load_inventory(a.inventory)
    http = load_zeek_http(a.http_log, a.exclude_ua)
    scan = json.load(open(a.scan, encoding="utf-8"))

    # 관측 (미러링)
    obs = collections.defaultdict(lambda: {"n": 0, "src": set(), "ports": set(), "status": collections.Counter(),
                                           "ua": set(), "ids": collections.defaultdict(set)})
    non_api = 0
    for r in http:
        uri = r.get("uri", "-")
        if not is_api(uri):
            non_api += 1
            continue
        key = f"{r.get('method')} {normalize(uri)}"
        o = obs[key]
        o["n"] += 1
        o["src"].add(r.get("id.orig_h"))
        o["ports"].add(r.get("id.resp_p"))
        o["status"][r.get("status_code")] += 1
        o["ua"].add(r.get("user_agent"))
        for i in re.findall(r"/(" + UUID_RE + r"|\d+)(?=/|$|\?)", uri):
            o["ids"][r.get("id.orig_h") + " " + r.get("user_agent", "")].add(i)

    # 능동 스캔 — 토큰 들고 한 결과를 기준으로 (토큰 없이 401은 '있음'으로 착각할 수 있음)
    scanned, trap = {}, []
    for s in scan:
        key = f"{s['method']} {normalize(s['path'])}"
        if s["status_auth"] in FOUND:
            scanned[key] = s
        elif s["status_noauth"] in FOUND:
            trap.append(s)

    keys = set(obs) | set(scanned) | set(inv)
    rows = []
    for k in sorted(keys):
        status = inv.get(k, {}).get("status")
        cls = {"active": "documented", "deprecated": "zombie"}.get(status, "shadow")
        o, sc = obs.get(k), scanned.get(k)
        if cls == "documented":
            state = "사용 중" if o else ("열려 있음 · 호출 없음" if sc else "관측 안 됨")
        elif o and sc:
            state = "활동 중"
        elif sc:
            state = "잠든"
        elif o:
            state = "스캔에 안 걸림 (미러링으로만 발견)"
        else:
            state = "명세에만 있음"
        max_ids = max((len(v) for v in o["ids"].values()), default=0) if o else 0
        rows.append({"key": k, "cls": cls, "state": state, "n": o["n"] if o else 0,
                     "src": len(o["src"]) if o else 0, "ports": ",".join(sorted(o["ports"])) if o else "-",
                     "ua": sorted(o["ua"]) if o else [], "max_ids": max_ids,
                     "scan": f"{sc['status_noauth']}/{sc['status_auth']}" if sc else "-",
                     "replaced_by": inv.get(k, {}).get("replaced_by", "")})

    out = []
    w = out.append
    cnt = collections.Counter((r["cls"], r["state"]) for r in rows)
    w("# Shadow / Zombie API 판정 보고서 (시뮬레이션)\n")
    w(f"- 관측 요청(미러링): {len(http)}건 (API {len(http) - non_api}, 화면·정적 {non_api}) — 스캐너 트래픽 제외")
    w(f"- 스캔 경로: {len(scan)}개 (토큰 없이 · 토큰 들고 각 1회)")
    w(f"- 인벤토리: {len(inv)}개 (active {sum(1 for v in inv.values() if v.get('status') == 'active')}, "
      f"deprecated {sum(1 for v in inv.values() if v.get('status') == 'deprecated')})\n")

    w("## 요약\n")
    w("| 분류 | 상태 | 개수 |")
    w("|---|---|---|")
    for (c, s), n in sorted(cnt.items()):
        w(f"| {c} | {s} | {n} |")
    w("")

    for cls, title in (("zombie", "Zombie API (폐기됐는데 살아 있음)"), ("shadow", "Shadow API (명세에 없음)")):
        w(f"## {title}\n")
        w("| 엔드포인트 | 상태 | 호출 수 | 출처 수 | 포트 | 스캔 (토큰X/토큰O) | 한 출처 최대 고유 ID | 호출 UA |")
        w("|---|---|---|---|---|---|---|---|")
        for r in rows:
            if r["cls"] == cls:
                w(f"| `{r['key']}` | {r['state']} | {r['n']} | {r['src']} | {r['ports']} | {r['scan']} | "
                  f"{r['max_ids'] or '-'} | {'<br>'.join(r['ua']) or '-'} |")
        w("")

    w("## Documented (명세에 있음)\n")
    w("| 엔드포인트 | 상태 | 호출 수 |")
    w("|---|---|---|")
    for r in rows:
        if r["cls"] == "documented":
            w(f"| `{r['key']}` | {r['state']} | {r['n']} |")
    w("")

    if trap:
        w("## 스캔 함정 — 토큰 없이는 '있음', 토큰 들면 404\n")
        w("토큰 확인이 경로 확인보다 먼저인 API는 없는 경로도 401을 준다. 토큰 없이만 스캔하면 아래가 전부 '있는 것'으로 잘못 잡힌다.\n")
        w(f"- {len(trap)}개: " + ", ".join(f"`{t['path']}`" for t in trap[:12]) + (" …" if len(trap) > 12 else ""))
        w("")

    text = "\n".join(out) + "\n"
    if a.out:
        open(a.out, "w", encoding="utf-8").write(text)
    print(text)


if __name__ == "__main__":
    main()

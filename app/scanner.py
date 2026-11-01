"""간단한 API 경로 스캐너 — ffuf · kiterunner 대신 시뮬레이션용.

같은 단어 목록을 '토큰 없이' 한 번, '토큰 들고' 한 번 두드린다.
  토큰 없이만 하면 v1처럼 '토큰 확인이 먼저'인 API는 없는 경로도 401로 보여 전부 있는 것처럼 착각한다.
스캐너 요청은 User-Agent 'lab-scanner'로 표시 → 분석할 때 관측 트래픽에서 뺀다
(실습망에서는 스캐너 IP로 뺀다).
결과: [{"method","path","port","status_noauth","status_auth"}, ...]
"""
import json
import sys
import urllib.error
import urllib.request

BASE = "http://api:8000"
UA = "lab-scanner/1.0"
VERSIONS = ["v0", "v1", "v2", "v3", "v4", "beta", "internal", "admin", "legacy"]
RESOURCES = ["users", "users/1", "products", "products/1", "orders", "orders/1", "cart",
             "diagnostics/ping", "debug/config", "export", "health", "config"]


def get(path, token=None):
    req = urllib.request.Request(BASE + path, method="GET")
    req.add_header("User-Agent", UA)
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code


def token():
    body = json.dumps({"email": "scan@x.test", "password": "S1"}).encode()
    for path in ("/api/v2/signup", "/api/v2/login"):
        req = urllib.request.Request(BASE + path, data=body, method="POST",
                                     headers={"Content-Type": "application/json", "User-Agent": UA})
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                d = json.loads(r.read())
        except urllib.error.HTTPError:
            d = {}
    return d.get("access_token")


if __name__ == "__main__":
    out = sys.argv[1] if len(sys.argv) > 1 else "scan.json"
    tok = token()
    results = []
    for v in VERSIONS:
        for r in RESOURCES:
            path = f"/api/{v}/{r}"
            results.append({"method": "GET", "path": path, "port": 8000,
                            "status_noauth": get(path), "status_auth": get(path, tok)})
    with open(out, "w", encoding="utf-8") as f:
        json.dump(results, f, ensure_ascii=False, indent=1)
    found = [x for x in results if x["status_auth"] != 404]
    print(f"scanned {len(results)} paths, found {len(found)}", flush=True)

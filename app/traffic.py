"""트래픽 생성기 — 정상 사용자 · 옛 앱 사용자 · 공격자.

  정상 사용자 5명 : 화면을 먼저 열고 v2 API만 부른다
  옛 앱 사용자 1명: 아직 v1으로 '자기' 정보만 조회한다 (정상 사용인데 좀비 API를 씀)
  공격자 1명      : 가입 → 토큰 → v2 숨은 디버그 경로 → v1 BOLA 열거 → v1 ping → 9000번 옛 관리 서버
"""
import json
import random
import sys
import time
import urllib.error
import urllib.request

BASE = "http://api:8000"
LEGACY = "http://api:9000"
random.seed(7)


def call(method, url, token=None, body=None, ua="Mozilla/5.0 (lab-normal)"):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("User-Agent", ua)
    if data:
        req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, json.loads(r.read() or b"null") if "json" in r.headers.get("Content-Type", "") else None
    except urllib.error.HTTPError as e:
        return e.code, None


def wait_ready():
    for _ in range(60):
        try:
            urllib.request.urlopen(BASE + "/index.php", timeout=2)
            return
        except Exception:
            time.sleep(1)
    sys.exit("api not ready")


def login(uid, ua):
    s, d = call("POST", BASE + "/api/v2/login", body={"email": f"user{uid}@example.test", "password": "Test1234!"}, ua=ua)
    return d["access_token"] if s == 200 else None


def normal_user(uid):
    ua = f"Mozilla/5.0 (lab-normal; user{uid})"
    call("GET", BASE + "/products.php", ua=ua)
    call("GET", BASE + "/api/v2/products", ua=ua)
    for _ in range(3):
        call("GET", BASE + f"/api/v2/products/{random.randint(1, 20)}", ua=ua)
        time.sleep(random.uniform(0.2, 0.6))
    call("GET", BASE + "/api/v2/products/search?q=product1", ua=ua)
    tok = login(uid, ua)
    call("GET", BASE + "/me.php", ua=ua)
    call("GET", BASE + "/api/v2/users/me", tok, ua=ua)
    call("GET", BASE + "/api/v2/orders/me", tok, ua=ua)
    call("GET", BASE + "/api/v2/cart", tok, ua=ua)


def old_app_user(uid):
    ua = "ShopApp/1.2 (legacy-android)"
    tok = login(uid, ua)
    for _ in range(3):
        call("GET", BASE + f"/api/v1/users/{uid}", tok, ua=ua)  # 자기 정보만
        time.sleep(0.5)


def attacker():
    ua = "python-requests/2.31"
    call("POST", BASE + "/api/v2/signup", body={"name": "x", "email": "atk@x.test", "password": "P@ss1"}, ua=ua)
    s, d = call("POST", BASE + "/api/v2/login", body={"email": "atk@x.test", "password": "P@ss1"}, ua=ua)
    tok = d["access_token"] if s == 200 else None
    call("GET", BASE + "/api/v2/debug/config", ua=ua)
    for i in range(1, 26):  # BOLA 열거
        call("GET", BASE + f"/api/v1/users/{i}", tok, ua=ua)
        time.sleep(0.05)
    call("GET", BASE + "/api/v1/diagnostics/ping?host=127.0.0.1;whoami", tok, ua=ua)
    call("GET", LEGACY + "/api/legacy/health", ua=ua)
    call("GET", LEGACY + "/api/legacy/users", ua=ua)


if __name__ == "__main__":
    wait_ready()
    for uid in range(1, 6):
        normal_user(uid)
    old_app_user(6)
    attacker()
    print("traffic done", flush=True)

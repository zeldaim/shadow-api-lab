"""가짜 쇼핑몰 API — Shadow / Zombie API 탐지 시뮬레이션용.

팀 쇼핑몰(web/src)의 경로 구조를 흉내 낸다. 실제 DB · 실제 명령 실행은 없다.

포트 8000 (메인 쇼핑몰)
  v2  (명세에 있음)         /api/v2/signup, login, users/me, products, products/{id}, products/search, orders/me, cart
  v1  (v2로 대체된 옛 버전)  /api/v1/users/{id}          토큰만 확인, 소유권 확인 없음 (BOLA)
                            /api/v1/diagnostics/ping    가짜 출력만 돌려줌 (명령 실행 없음)
                            ※ 실제 코드처럼 '토큰 확인'이 '경로 확인'보다 먼저 → 토큰 없으면 없는 경로도 401
  v0  (더 옛 버전)           /api/v0/products            아무도 안 부름 (잠든 좀비 후보)
  명세에 없는 것             /api/v2/debug/config        v2 접두사 안에 숨은 디버그 경로
                            /api/internal/export        열려만 있고 아무도 안 부름
포트 9000 (따로 떠 있는 옛 관리 서버)
                            /api/legacy/health, /api/legacy/users
"""
import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

USERS = {
    i: {"id": i, "name": f"user{i}", "email": f"user{i}@example.test",
        "phone": f"010-0000-{i:04d}", "address": f"Seoul test-ro {i}", "password": "Test1234!"}
    for i in range(1, 31)
}
PRODUCTS = [{"id": i, "name": f"product{i}", "price": 1000 * i, "category": ["book", "food", "toy"][i % 3]}
            for i in range(1, 21)]
LOCK = threading.Lock()


def public(u):
    return {k: u[k] for k in ("id", "name", "email", "phone", "address")}


class Handler(BaseHTTPRequestHandler):
    server_version = "shop-mock/1.0"

    def log_message(self, fmt, *args):  # 컨테이너 로그를 깔끔하게
        pass

    # ---------- 공통 ----------
    def send_json(self, obj, status=200):
        body = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def send_html(self, text):
        body = f"<html><body><h1>{text}</h1><script src='/assets/app.js'></script></body></html>".encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def caller(self):
        auth = self.headers.get("Authorization", "")
        m = re.fullmatch(r"Bearer tok-(\d+)", auth)
        return int(m.group(1)) if m and int(m.group(1)) in USERS else None

    def body_json(self):
        n = int(self.headers.get("Content-Length") or 0)
        try:
            return json.loads(self.rfile.read(n) or b"{}")
        except ValueError:
            return {}

    def do_GET(self):
        self.route("GET")

    def do_POST(self):
        self.route("POST")

    def do_PATCH(self):
        self.route("PATCH")

    def do_DELETE(self):
        self.route("DELETE")

    # ---------- 라우팅 ----------
    def route(self, method):
        url = urlparse(self.path)
        path = url.path.rstrip("/") or "/"
        port = self.server.server_address[1]
        if port == 9000:
            return self.legacy_admin(method, path)

        # 화면 (페이지)
        if method == "GET" and path in ("/", "/index.php", "/products.php", "/product.php", "/login.php", "/me.php"):
            return self.send_html(path)
        if method == "GET" and path == "/assets/app.js":
            return self.send_html("app.js")

        # v1 — 토큰 확인이 경로 확인보다 먼저 (팀 코드와 같은 순서)
        if path.startswith("/api/v1/"):
            uid = self.caller()
            if uid is None:
                return self.send_json({"detail": "인증이 필요합니다"}, 401)
            m = re.fullmatch(r"/api/v1/users/(\d+)", path)
            if method == "GET" and m:
                u = USERS.get(int(m.group(1)))
                return self.send_json(public(u)) if u else self.send_json({"detail": "없음"}, 404)
            if method == "GET" and path == "/api/v1/diagnostics/ping":
                host = parse_qs(url.query).get("host", [""])[0]
                return self.send_json({"host": host, "output": "PING (simulated)"})
            return self.send_json({"detail": "존재하지 않는 경로입니다"}, 404)

        # v2 — 명세에 있는 것
        if method == "POST" and path == "/api/v2/signup":
            d = self.body_json()
            with LOCK:
                uid = max(USERS) + 1
                USERS[uid] = {"id": uid, "name": d.get("name", "new"), "email": d.get("email", f"u{uid}@x.test"),
                              "phone": "010-9999-0000", "address": "-", "password": d.get("password", "")}
            return self.send_json({"id": uid}, 201)
        if method == "POST" and path == "/api/v2/login":
            d = self.body_json()
            for u in USERS.values():
                if u["email"] == d.get("email") and u["password"] == d.get("password"):
                    return self.send_json({"access_token": f"tok-{u['id']}", "token_type": "bearer"})
            return self.send_json({"detail": "로그인 실패"}, 401)
        if method == "GET" and path == "/api/v2/products":
            return self.send_json(PRODUCTS)
        if method == "GET" and path == "/api/v2/products/search":
            q = parse_qs(url.query).get("q", [""])[0]
            return self.send_json([p for p in PRODUCTS if q in p["name"]])
        m = re.fullmatch(r"/api/v2/products/(\d+)", path)
        if method == "GET" and m:
            i = int(m.group(1))
            return self.send_json(PRODUCTS[i - 1]) if 1 <= i <= len(PRODUCTS) else self.send_json({"detail": "없음"}, 404)
        if path in ("/api/v2/users/me", "/api/v2/orders/me", "/api/v2/cart") and method == "GET":
            uid = self.caller()
            if uid is None:
                return self.send_json({"detail": "인증이 필요합니다"}, 401)
            if path == "/api/v2/users/me":
                return self.send_json(public(USERS[uid]))
            return self.send_json([])

        # 명세에 없는 것
        if method == "GET" and path == "/api/v2/debug/config":
            return self.send_json({"db_host": "10.0.0.5", "debug": True})
        if method == "GET" and path == "/api/internal/export":
            return self.send_json({"rows": len(USERS)})

        # 더 옛 버전
        if method == "GET" and path == "/api/v0/products":
            return self.send_json(PRODUCTS[:3])

        return self.send_json({"detail": "Not Found"}, 404)

    def legacy_admin(self, method, path):
        if method == "GET" and path == "/api/legacy/health":
            return self.send_json({"status": "ok"})
        if method == "GET" and path == "/api/legacy/users":
            return self.send_json([public(u) for u in list(USERS.values())[:5]])
        return self.send_json({"detail": "Not Found"}, 404)


def serve(port):
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()


if __name__ == "__main__":
    threading.Thread(target=serve, args=(9000,), daemon=True).start()
    print("mock api: 8000 (shop), 9000 (legacy admin)", flush=True)
    serve(8000)

# 세상에서 제일 작은 API 서버. 라이브러리도 설치 안 해도 됨.
from http.server import BaseHTTPRequestHandler, HTTPServer
import json

# 가짜 데이터 (원래는 DB에서 꺼냄)
MENU = [
    {"id": 1, "name": "아메리카노", "price": 4000},
    {"id": 2, "name": "라떼",       "price": 4500},
]

class API(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/api/menu":           # 이 창구로 요청이 오면
            body = json.dumps(MENU, ensure_ascii=False).encode()
            self.send_response(200)             # "성공" 이라고 답하고
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.end_headers()
            self.wfile.write(body)              # 메뉴를 JSON 데이터로 돌려줌
        else:
            self.send_response(404)             # 없는 창구면 "없음"
            self.end_headers()
            self.wfile.write(b'{"error":"no such api"}')
    def log_message(self, *a): pass

print("API 서버 시작: http://127.0.0.1:8900/api/menu", flush=True)
HTTPServer(("127.0.0.1", 8900), API).serve_forever()

"""Kiterunner(kr) 텍스트 출력 → scan.json 어댑터.

kr brute 결과 두 개(토큰 없이 / 토큰 들고)를 합쳐 analyze.py 가 먹는 scan.json 으로.
kr 텍스트 한 줄 형식:  METHOD  STATUS [ len, words, lines ] URL
  예) GET     200 [    197,   24,   1] http://127.0.0.1:8000/api/v0/products

주의: kr 는 기본으로 404 등을 자동 필터(preflight/quarantine)한다. 그래서 출력에 없는 경로는
여기서 404(없음)로 간주한다. 즉 'kr 가 보고한 것 = 열림'. 이 자동 필터가 kr 의 특성이자 한계.

사용:
    kr brute http://127.0.0.1:8000 -w tools/wordlist_api_full.txt | tee runs/kr_noauth.txt
    kr brute http://127.0.0.1:8000 -w tools/wordlist_api_full.txt -H "Authorization: Bearer tok-1" | tee runs/kr_auth.txt
    python tools/kr_to_scan.py --noauth runs/kr_noauth.txt --auth runs/kr_auth.txt -o runs/scan_kr.json
"""
import argparse
import json
import re
from urllib.parse import urlsplit

# kr 는 화면에 ANSI 색상 코드를 넣는다. tee 로 저장하면 파일에 그게 남아 파싱을 막는다.
ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
# METHOD  STATUS [ ... ] URL   (앞 공백·잔여문자 허용, 줄 어디서든 매칭)
LINE = re.compile(r"\b([A-Z]+)\s+(\d{3})\s+\[[^\]]*\]\s+(https?://\S+)")


def parse(path):
    """kr 텍스트 → {(method, path): status}. 진행바·INF·표 줄은 무시된다."""
    out = {}
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = ANSI.sub("", line)          # 색상 코드 제거
            m = LINE.search(line)              # 줄 어디서든 찾기
            if not m:
                continue
            method, status, url = m.group(1), int(m.group(2)), m.group(3)
            p = urlsplit(url).path or "/"
            key = (method, p)
            # 같은 경로 중복이면 404 가 아닌 쪽 우선
            if key not in out or (out[key] == 404 and status != 404):
                out[key] = status
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--noauth", required=True, help="토큰 없이 돌린 kr 출력(txt)")
    ap.add_argument("--auth", help="토큰 들고 돌린 kr 출력(txt). 없으면 noauth 와 동일 처리")
    ap.add_argument("-o", "--out", default="scan_kr.json")
    a = ap.parse_args()

    noauth = parse(a.noauth)
    auth = parse(a.auth) if a.auth else dict(noauth)

    keys = sorted(set(noauth) | set(auth))
    results = [{
        "method": method,
        "path": path,
        "port": 8000,
        "status_noauth": noauth.get((method, path), 404),
        "status_auth": auth.get((method, path), 404),
    } for (method, path) in keys]

    with open(a.out, "w", encoding="utf-8") as f:
        json.dump(results, f, ensure_ascii=False, indent=1)

    found = [r for r in results if r["status_auth"] != 404]
    print(f"[kr->scan] 경로 {len(results)}개, 찾음(auth!=404) {len(found)}개 -> {a.out}", flush=True)


if __name__ == "__main__":
    main()

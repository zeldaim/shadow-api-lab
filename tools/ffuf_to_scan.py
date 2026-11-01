"""ffuf 결과 → scan.json 어댑터.

ffuf 를 '토큰 없이' 한 번, '토큰 들고' 한 번 돌린 두 JSON 을 합쳐
analyze.py 가 먹는 scan.json ( [{method,path,status_noauth,status_auth}, ...] ) 으로 바꾼다.

이렇게 하면 scanner.py(현재) · ffuf · Kiterunner · ZAP 를 전부 같은 scan.json 으로 통일 →
analyze.py 한 자리에서 공정하게 비교할 수 있다. (도구 비교 하네스의 핵심)

ffuf 실행 예 (mock api, 포트 8000):
    # 1) 토큰 없이
    ffuf -w wordlist.txt -u http://127.0.0.1:8000/api/FUZZ -mc all -o ffuf_noauth.json -of json
    # 2) 토큰 들고 (login 으로 받은 토큰)
    ffuf -w wordlist.txt -u http://127.0.0.1:8000/api/FUZZ -mc all \
         -H "Authorization: Bearer tok-1" -o ffuf_auth.json -of json
    # 3) 합치기
    python tools/ffuf_to_scan.py --noauth ffuf_noauth.json --auth ffuf_auth.json -o runs/scan.json

-mc all 이 핵심: ffuf 는 기본으로 404 를 숨긴다. 두 번 스캔의 noauth/auth 비교를 하려면
404 까지 다 받아야 해서 '모든 상태코드 매칭'(-mc all)으로 돌린다.
"""
import argparse
import json
from urllib.parse import urlsplit


def load_ffuf(path):
    """ffuf -of json 출력에서 {경로: 상태코드} 로 뽑는다. 같은 경로가 여럿이면 404 가 아닌 쪽을 남긴다."""
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    out = {}
    for r in data.get("results", []):
        url = r.get("url") or ""
        p = urlsplit(url).path or "/"
        status = int(r.get("status", 0))
        # 같은 경로가 중복되면 '찾음'(404 아님) 쪽을 우선
        if p not in out or (out[p] == 404 and status != 404):
            out[p] = status
    return out


def main():
    ap = argparse.ArgumentParser(description="ffuf 결과 두 개(토큰 없이/들고)를 scan.json 으로 합침")
    ap.add_argument("--noauth", required=True, help="토큰 없이 돌린 ffuf json")
    ap.add_argument("--auth", help="토큰 들고 돌린 ffuf json (없으면 noauth 와 동일 처리)")
    ap.add_argument("--method", default="GET", help="HTTP 메서드 (기본 GET)")
    ap.add_argument("-o", "--out", default="scan.json")
    a = ap.parse_args()

    noauth = load_ffuf(a.noauth)
    auth = load_ffuf(a.auth) if a.auth else dict(noauth)

    paths = sorted(set(noauth) | set(auth))
    results = [{
        "method": a.method,
        "path": p,
        "port": urlsplit_port(p),
        "status_noauth": noauth.get(p, 404),
        "status_auth": auth.get(p, 404),
    } for p in paths]

    with open(a.out, "w", encoding="utf-8") as f:
        json.dump(results, f, ensure_ascii=False, indent=1)

    found = [r for r in results if r["status_auth"] != 404]
    print(f"[ffuf→scan] 경로 {len(results)}개, 찾음(auth≠404) {len(found)}개 → {a.out}", flush=True)


def urlsplit_port(path):
    """scan.json 의 port 칸은 analyze.py 가 쓰진 않지만, 형식 유지를 위해 기본값만 둔다."""
    return 8000


if __name__ == "__main__":
    main()

# Shadow / Zombie API 랩 — VM 처음부터 끝까지 가이드

> 내 Ubuntu VM 에서 손으로 직접 만드는 안내서.
> 목적: 우리 서버에 **어떤 API가 있고(명세), 열렸고(스캔), 호출됐고(미러링), 무엇으로 만들어졌나(SBOM)** 를 모아
> **Shadow(명세에 없음)** 와 **Zombie(폐기됐는데 살아있음)** 를 찾고 보고서를 낸다.
>
> 표기: `$` 로 시작하는 줄은 VM 터미널에 치는 명령. 한 줄씩 복붙하고 결과를 확인한다.

---

## 0. 큰 그림 (먼저 이것만 머리에)

```
① 가짜 API 서버   지킬 대상 (v2 정상 · v1 좀비 · 숨은 shadow)
② 미러링          오가는 요청을 복사 (tcpdump)
③ 트래픽·스캔     정상/공격 트래픽 + 경로 두드리기
④ Zeek            복사한 패킷 → http.log (요청 한 줄씩)
⑤ 판정            명세 − 관측 − 스캔 = Shadow / Zombie
⑥ 대시보드·보고서  결과를 화면과 문서로
```

용어 세 줄:
- **API** = 화면 없이 데이터(JSON)를 주고받는 창구. 서버 안에서 코드가 돈다.
- **포트** = 한 컴퓨터(IP) 안의 "몇 호실". 서비스마다 다른 포트.
- **127.0.0.1 (localhost)** = "이 컴퓨터 자신". 밖으로 안 나감.

---

## 1. VM 준비 확인

```bash
$ whoami && pwd            # 내가 누구고 어디 있나
$ ping -c 2 8.8.8.8        # 인터넷 되나 (응답 오면 OK)
$ python3 --version        # 파이썬 (3.x 나오면 OK)
```

인터넷이 안 되면 VMware 네트워크를 NAT 로 바꾼다 (설정 → 네트워크 어댑터 → NAT).

---

## 2. 도구 설치 (한 번만)

```bash
$ sudo apt update
$ sudo apt install -y python3 python3-pip tcpdump zeek curl
```

- `zeek` 가 apt 에 없으면 건너뛴다. 나중에 Docker 로 Zeek 를 쓸 수 있다 (6장 대안).
- 설치 확인:

```bash
$ python3 --version
$ tcpdump --version
$ which zeek || echo "zeek 없음 — 6장 대안 사용"
```

---

## 3. 작업 폴더 만들기

```bash
$ mkdir -p ~/apilab/app ~/apilab/inventory ~/apilab/runs
$ cd ~/apilab
```

파일을 만들 때는 `nano 파일이름` 으로 연다. 붙여넣고 `Ctrl+O` → `Enter`(저장) → `Ctrl+X`(닫기).

---

## 4. 먼저 아주 작은 API 하나 (감 잡기, 30분)

> 전체 랩 전에, "API가 서버에서 돈다" 를 손으로 체감한다.

```bash
$ cd ~/apilab
$ nano tiny.py
```

`tiny.py` 내용:

````python
# 세상에서 제일 작은 API 서버
from http.server import BaseHTTPRequestHandler, HTTPServer
import json

MENU = [
    {"id": 1, "name": "아메리카노", "price": 4000},
    {"id": 2, "name": "라떼",       "price": 4500},
]

class API(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/api/menu":          # 이 창구로 오면
            body = json.dumps(MENU, ensure_ascii=False).encode()
            self.send_response(200)            # 성공이라 답하고
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.end_headers()
            self.wfile.write(body)             # 데이터를 돌려줌
        else:
            self.send_response(404); self.end_headers()
            self.wfile.write(b'{"error":"no such api"}')
    def log_message(self, *a): pass

print("API: http://127.0.0.1:8900/api/menu")
HTTPServer(("127.0.0.1", 8900), API).serve_forever()
````

실행 (이 터미널은 서버가 계속 돈다):

```bash
$ python3 tiny.py
```

**새 터미널 하나 더 열어서** 내가 만든 API 를 불러본다:

```bash
$ curl http://127.0.0.1:8900/api/menu      # 메뉴가 JSON 으로 옴  ← API!
$ curl http://127.0.0.1:8900/api/pizza     # {"error":"no such api"}
```

확인했으면 서버 터미널에서 `Ctrl+C` 로 끈다. "API = 주소 두드리면 데이터 주는 창구" 가 손에 잡혔으면 다음으로.

---

## 5. 전체 랩 파일 (D 드라이브에서 VM 으로 옮기기)

이미 Windows `D:\shadow_api_lab` 에 만들어 둔 파일들을 VM 으로 가져온다. 방법 하나 고른다.

**방법 A — git (추천, 나중에 수정도 편함)**
Windows 에서 `D:\shadow_api_lab` 을 개인 레포에 올리고, VM 에서:
```bash
$ cd ~ && git clone https://github.com/zeldaim/<레포이름> apilab-full
```

**방법 B — 공유 폴더 / scp 로 복사**
VMware 공유 폴더나 scp 로 `app/`, `inventory/`, `*.py`, `*.sh` 를 `~/apilab` 으로 복사.

가져올 파일 목록:
```
app/mock_api.py      가짜 쇼핑몰 (v2·v1·숨은 shadow)
app/traffic.py       정상·공격 트래픽
app/scanner.py       능동 스캔
inventory/*.ndjson   명세 목록 + 폐기(zombie) 목록
analyze.py           판정
dashboard.py         대시보드 HTML + 보고서
app_dashboard.py     실시간 대시보드 (Streamlit)
```

---

## 6. 전체 랩 실행 (순서대로 손으로)

### 6-1. 가짜 서버 띄우기

```bash
$ cd ~/apilab
$ python3 app/mock_api.py      # 8000(쇼핑몰) · 9000(옛 관리) 가 뜬다 — 이 터미널 유지
```

### 6-2. 미러링 시작 (새 터미널)

```bash
$ cd ~/apilab
$ sudo tcpdump -i lo -U -w runs/capture.pcap 'tcp port 8000 or tcp port 9000'
# 'lo' = 루프백(자기 자신) 인터페이스. 이 터미널 유지
```

### 6-3. 트래픽 + 스캔 (새 터미널)

```bash
$ cd ~/apilab
$ python3 app/traffic.py       # BASE 를 http://127.0.0.1:8000 로 맞춰야 함 (아래 주의)
$ python3 app/scanner.py runs/scan.json
```

> 주의: `app/traffic.py`, `app/scanner.py` 안의 주소가 Docker 용(`http://api:8000`)이면
> VM 단독 실행에서는 `http://127.0.0.1:8000` 으로 바꾼다 (`nano` 로 BASE 수정).

### 6-4. 미러링 끄고 Zeek 로 정리

```bash
# 6-2 터미널에서 Ctrl+C 로 tcpdump 끈다. 그다음:
$ cd ~/apilab/runs
$ zeek -C -r capture.pcap      # http.log 가 생긴다
$ ls                            # http.log, conn.log ...
```

zeek 가 없으면 Docker 로:
```bash
$ docker run --rm -v "$PWD:/d" -w /d zeek/zeek:latest zeek -C -r capture.pcap
```

### 6-5. 판정

```bash
$ cd ~/apilab
$ python3 analyze.py \
    --http-log runs/http.log \
    --scan runs/scan.json \
    --inventory inventory/shop-api_inventory.ndjson \
    --inventory inventory/deprecated.ndjson \
    --exclude-ua lab-scanner \
    -o runs/report.md
$ cat runs/report.md
```

### 6-6. 대시보드 + 보고서

```bash
$ python3 dashboard.py \
    --http-log runs/http.log --scan runs/scan.json \
    --inventory inventory/shop-api_inventory.ndjson \
    --inventory inventory/deprecated.ndjson \
    --exclude-ua lab-scanner --title "Shadow API 통합 대시보드" -o runs
# runs/dashboard.html 을 VM 파일탐색기나 브라우저로 연다
```

---

## 7. 실시간 대시보드 (Streamlit)

```bash
$ pip3 install streamlit
$ cd ~/apilab
$ python3 -m streamlit run app_dashboard.py --server.port 8501
# VM 브라우저: http://localhost:8501
# 윈도우에서 보려면 VM IP 로: http://<VM_IP>:8501  (ip a 로 IP 확인)
```

---

## 8. 판정 규칙 (보고서가 이렇게 나눈다)

| 인벤토리 | 분류 |
|---|---|
| active (명세 있음) | documented |
| deprecated | **zombie** |
| 없음 | **shadow** |

| 스캔(열림) | 미러링(호출) | 상태 |
|---|---|---|
| O | X | 잠든 — 제거 권고 |
| O | O | 활동 중 — 사용처 확인 |
| X | O | 미러링만 — 스캔 밖·다른 포트 |

---

## 9. 실무(pfSense)로 옮길 때 바뀌는 것만

- 미러링: `tcpdump -i lo` → **pfSense SPAN 포트 / Suricata** 로 받은 pcap
- 스캔: `scanner.py` → **ffuf / Kiterunner** (팀 대역 안, 스캐너 IP 기록)
- 명세: 팀 `openapi.yaml` → `openapi_to_inventory.py`
- 나머지(analyze, dashboard)는 그대로

---

## 10. 막히면

| 증상 | 확인 |
|---|---|
| curl 접속 안 됨 | 서버 터미널이 살아있나, 포트 맞나 |
| tcpdump 권한 오류 | `sudo` 붙였나 |
| traffic/scanner 가 다 실패 | 주소가 `127.0.0.1:8000` 인가 (6-3 주의) |
| http.log 가 비었나 | 미러링 켠 상태에서 트래픽을 보냈나 (순서: 서버 → 미러링 → 트래픽) |
| zeek 없음 | 6-4 Docker 대안 |
| streamlit 명령 없음 | `python3 -m streamlit run ...` |

---

## 11. 체크리스트

- [ ] 1. VM 인터넷·파이썬 확인
- [ ] 2. 도구 설치 (python3, tcpdump, zeek, curl)
- [ ] 3. 작업 폴더
- [ ] 4. 작은 API (tiny.py) 직접 띄워보기 ← 감 잡기
- [ ] 5. 전체 파일 VM 으로 가져오기
- [ ] 6. 서버 → 미러링 → 트래픽·스캔 → Zeek → 판정 → 대시보드
- [ ] 7. Streamlit 실시간 대시보드
- [ ] 9. pfSense 로 미러링 지점만 교체 (나중)

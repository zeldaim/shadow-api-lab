# 소스 기준 Shadow 판정 — team_one 쇼핑몰

- 코드 라우트 18개 (`public/api/**/*.php`) · 명세 operation 16개 (`openapi.yaml`)
- **Shadow 2** · Zombie 0 · documented 16 · 유령 명세 0

| 분류 | 엔드포인트 | 인증 | 코드 위치 |
|---|---|---|---|
| 🔴 Shadow | `GET /api/v1/diagnostics/ping` | 필요 | `public/api/v1/index.php:79` |
| 🔴 Shadow | `GET /api/v1/users/{id}` | 필요 | `public/api/v1/index.php:77` |
| ✅ documented | `DELETE /api/v2/cart` | 필요 | `public/api/index.php:104` |
| ✅ documented | `DELETE /api/v2/cart/{id}` | 필요 | `public/api/index.php:106` |
| ✅ documented | `GET /api/v2/cart` | 필요 | `public/api/index.php:102` |
| ✅ documented | `GET /api/v2/orders/me` | 필요 | `public/api/index.php:96` |
| ✅ documented | `GET /api/v2/orders/{id}` | 필요 | `public/api/index.php:98` |
| ✅ documented | `GET /api/v2/products` | 없음 | `public/api/index.php:90` |
| ✅ documented | `GET /api/v2/products/search` | 없음 | `public/api/index.php:92` |
| ✅ documented | `GET /api/v2/products/{id}` | 없음 | `public/api/index.php:93` |
| ✅ documented | `GET /api/v2/users/me` | 필요 | `public/api/index.php:87` |
| ✅ documented | `PATCH /api/v2/cart/{id}` | 필요 | `public/api/index.php:105` |
| ✅ documented | `PATCH /api/v2/users/me` | 필요 | `public/api/index.php:88` |
| ✅ documented | `POST /api/v2/cart` | 필요 | `public/api/index.php:103` |
| ✅ documented | `POST /api/v2/login` | 없음 | `public/api/index.php:86` |
| ✅ documented | `POST /api/v2/orders` | 필요 | `public/api/index.php:95` |
| ✅ documented | `POST /api/v2/orders/{id}/cancel` | 필요 | `public/api/index.php:99` |
| ✅ documented | `POST /api/v2/signup` | 없음 | `public/api/index.php:85` |

> 소스 판정은 '코드에 라우트가 있다'까지. 실제로 밖에서 열려 있는지(WAF·Apache IP 제한·배포 여부)는 서버가 돌 때 스캔으로 확인 → 이 truth.txt 로 채점.

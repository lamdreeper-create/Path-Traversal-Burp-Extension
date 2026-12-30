# TÀI LIỆU ĐẶC TẢ API MÃ NGUỒN (API DOCUMENTATION — MÃ GIAO NỘP `C.4`)

> **Dự án**: Path Traversal Assistant (PT Assistant) — Burp Suite Extension & Optional DevSecOps Dashboard  
> **Sinh viên thực hiện**: Trần Viết Tùng Lâm  
> **Công cụ sinh tự động**:
> - **Burp Extension (Java 21)**: Standard Javadoc (`./gradlew javadoc`) → [`javadoc/index.html`](javadoc/index.html)
> - **Dashboard (FastAPI / Python 3.12)**: OpenAPI 3.1 (`app.openapi()`) → [`api/openapi.json`](./api/openapi.json) | [`api/dashboard_api_swagger.html`](./api/dashboard_api_swagger.html)

---

## PHẦN I: BURP SUITE EXTENSION API (JAVA 21 — 26 KIỂU CẤP CAO NHẤT, 6 PACKAGES)

### 1. Tổng quan Các Gói (Packages Summary)

| Gói (Package) | Mô tả Chức năng & Trách nhiệm | Các Lớp (Classes) |
| :--- | :--- | :--- |
| **`ptassistant`** | Điểm khởi tạo trung tâm của Extension; đăng ký giao diện Tab chính (Tab 1 & Tab 2), Context Menu chuột phải và quản lý vòng đời `ExtensionUnloadingHandler`. | `Extension` |
| **`ptassistant.collector`** | Tầng Thu thập & Bóc tách tham số từ `Proxy HTTP History` qua 3 phễu lọc, loại bỏ tài nguyên tĩnh và khử trùng lặp cấu trúc Endpoint. | `HistoryCollector`, `ParamExtractor` |
| **`ptassistant.engine`** | Động cơ kiểm thử đa luồng, `Dual-Baseline`, sinh biến thể ngữ cảnh, đột biến request, phân tích phản hồi 2 lớp & gom cụm, dò tham số ẩn gộp lô chia đôi nhị phân (`Chunk Batching + Binary Search`). | `BaselineEngine`, `ContextInputBuilder`, `HiddenParamMiner`, `ParamWordlistManager`, `RequestMutator`, `ResponseAnalyzer`, `ScanManager`, `TestInputManager` |
| **`ptassistant.integration`** | Gói tích hợp tùy chọn đẩy phiên quét, tiến độ thời gian thực, cụm kết quả và cảnh báo vận hành sang Dashboard qua `java.net.http.HttpClient` (0 thư viện ngoài trong JAR). | `DashboardClient`, `DashboardConfig`, `DashboardPayloadBuilder`, `LiveDashboardBridge` |
| **`ptassistant.model`** | Mô hình dữ liệu In-Memory an toàn đa luồng lưu trữ trạng thái Endpoint, tham số, Baseline, kết quả lượt bắn, cụm kết quả, kết quả tham số ẩn và auth headers. | `AuthHeaders`, `BaselineProfile`, `EndpointTarget`, `HiddenParamResult`, `ResultCluster`, `ScanResultItem`, `TargetParameter` |
| **`ptassistant.ui`** | Giao diện Swing tích hợp trong Burp Suite gồm 2 tab con: `1. Path Traversal Scanner` (3 tầng + Evidence Inspector + Mini Log) và `2. Hidden Param Discovery`. | `HiddenParamPanel`, `MainTabPanel`, `ResultsTableModel`, `SelectableInputTableModel` |

### 2. Danh mục Chi tiết 26 kiểu (25 class + 1 record AuthHeaders) (Xem đầy đủ chữ ký phương thức trong Javadoc HTML)

- **`ptassistant.Extension`**: `initialize(MontoyaApi)` — đăng ký UI 2 tab, context menu `Send to PT Assistant` và hook dọn luồng khi unload.
- **`ptassistant.collector.HistoryCollector`**: thu thập host & endpoint duy nhất từ Proxy History, lọc tài nguyên tĩnh, khử trùng lặp theo `METHOD | cleanPath | sortedParamNames`.
- **`ptassistant.collector.ParamExtractor`**: trích xuất tham số `URL` và `BODY` (`application/x-www-form-urlencoded`).
- **`ptassistant.engine.BaselineEngine`**: chụp `Valid Baseline` và `Error Baseline` (gỡ cache header 304, đo số lần phản xạ `reflectionCount`).
- **`ptassistant.engine.ContextInputBuilder`**: sinh biến thể giữ tiền tố thư mục (`Preserve Prefix`) và nối phần mở rộng kèm Null-byte (`Append Ext`).
- **`ptassistant.engine.HiddenParamMiner`**: dò tham số ẩn 2 lớp (`Chunk Batching k=32`, chia đôi nhị phân có đệm, hạ cỡ lô khi gặp `414/413/431/400`, `Fresh Dummy` chống `page drift`, `Auto-Pause` trên `429/503`, `Endpoint Dead Guard`).
- **`ptassistant.engine.ParamWordlistManager`**: nạp wordlist `.txt` UTF-8, loại comment `#`, khử trùng lặp giữ nguyên thứ tự.
- **`ptassistant.engine.RequestMutator`**: biến đổi `HttpRequest` bất biến (thêm/sửa tham số `URL`/`BODY`, cập nhật auth headers).
- **`ptassistant.engine.ResponseAnalyzer`**: phân tích 2 lớp (Signature Match & Dual-Baseline có bù độ dài phản xạ), hỗ trợ phân tầng `CONFIRMED` / `NOTABLE` / `LOW` / `NORMAL`.
- **`ptassistant.engine.ScanManager`**: điều phối `Coordinator-Thread` & `ThreadPoolExecutor` (`Pause/Continue`, chỉnh động `Threads`/`Delay`, `Health Guard`, `Auth Expiry Detection`).
- **`ptassistant.engine.TestInputManager`**: quản lý bộ payload tích hợp sẵn `LFI-Jhaddix.txt` (930 dòng trong JAR) và wordlist ngoài (`.txt`).
- **`ptassistant.integration.DashboardConfig`**: đọc/ghi cấu hình `~/.pt-assistant/dashboard.properties` (`dashboardUrl`, `apiKey`, `projectSlug`, `environment`, `buildVersion`, `liveSyncEnabled`).
- **`ptassistant.integration.DashboardClient`**: gửi HTTP JSON (`HTTP_1_1`) tới `/api/runs`, `/api/runs/start`, `/api/runs/{run_id}/events`, `/api/runs/{run_id}/finish`, `/api/alerts`.
- **`ptassistant.integration.DashboardPayloadBuilder`**: đóng gói `ResultCluster`, `scanned_targets` và cắt gọn HTTP evidence (≤ 16KB).
- **`ptassistant.integration.LiveDashboardBridge`**: cầu nối bất đồng bộ gộp lô sự kiện quét & cảnh báo vận hành đẩy trực tiếp lên Dashboard.
- **`ptassistant.model.*`**: `AuthHeaders`, `BaselineProfile`, `EndpointTarget`, `HiddenParamResult`, `ResultCluster`, `ScanResultItem`, `TargetParameter`.
- **`ptassistant.ui.*`**: `MainTabPanel`, `HiddenParamPanel`, `ResultsTableModel`, `SelectableInputTableModel`.

> Để tra cứu toàn bộ `@param`, `@return` và mô tả từng phương thức, mở trực tiếp [`javadoc/allclasses-index.html`](javadoc/allclasses-index.html).

---

## PHẦN II: COMPANION DASHBOARD REST & SSE API (FASTAPI — 38 OPERATIONS / 35 PATHS)

- **Base URL mặc định**: `http://127.0.0.1:8787`
- **Cơ chế xác thực**:
  - **Người dùng Web UI (3 vai trò RBAC)**: Session cookie ký HMAC sau khi gọi `POST /api/auth/login`.
  - **Burp Extension**: Header `X-API-Key: pta_...` gắn với từng `Project`.

### 1. Hệ thống & Xác thực (Health & Auth)
| Method | Path | Mô tả |
| :---: | :--- | :--- |
| `GET` | `/` | Phục vụ giao diện Web UI (`static/index.html`). |
| `GET` | `/api/health` | Kiểm tra trạng thái máy chủ Dashboard. |
| `POST` | `/api/auth/login` | Đăng nhập và cấp session cookie. |
| `POST` | `/api/auth/logout` | Đăng xuất và xóa session cookie. |
| `GET` | `/api/auth/me` | Lấy thông tin tài khoản hiện tại. |
| `GET` | `/api/users` | Danh sách người dùng (dùng gán thành viên/assignee). |

### 2. Quản lý Dự án, Thành viên & Burp Sync (Projects & RBAC)
| Method | Path | Mô tả |
| :---: | :--- | :--- |
| `GET` | `/api/projects` | Danh sách dự án người dùng có quyền truy cập. |
| `POST` | `/api/projects` | Tạo dự án mới (`ADMIN_LEAD`). |
| `PUT` | `/api/projects/{project_id}` | Cập nhật cấu hình dự án, `allowed_hosts`, lịch Notify (`ADMIN_LEAD`). |
| `DELETE` | `/api/projects/{project_id}` | Xóa dự án (`ADMIN_LEAD`). |
| `POST` | `/api/projects/{project_id}/rotate-key` | Cấp lại `X-API-Key` mới cho dự án (`ADMIN_LEAD`). |
| `PUT` | `/api/projects/{project_id}/members` | Gán thành viên vào dự án (`ADMIN_LEAD`). |
| `POST` | `/api/projects/{project_id}/launch-burp` | Ghi cấu hình `~/.pt-assistant/dashboard.properties` và đồng bộ/mở Burp Suite. |
| `GET` | `/api/projects/{project_id}/release-gate` | Kiểm tra cổng phát hành (`BLOCKED` / `READY`). |
| `GET` | `/api/projects/{project_id}/overview` | Dữ liệu tổng quan KPI, Release Blockers & phiên quét gần nhất. |

### 3. Tiếp nhận Phiên quét & Realtime Streaming (Runs & SSE)
| Method | Path | Mô tả |
| :---: | :--- | :--- |
| `POST` | `/api/runs` | Đẩy toàn bộ snapshot một phiên quét (Batch push dự phòng). |
| `POST` | `/api/runs/start` | Mở phiên quét `RUNNING` thời gian thực từ `LiveDashboardBridge`. |
| `POST` | `/api/runs/{run_id}/events` | Đẩy lô cụm bất thường (`CONFIRMED`/`NOTABLE`/`LOW`) và cảnh báo vận hành. |
| `POST` | `/api/runs/{run_id}/finish` | Chốt phiên quét, tính `Run Diff` và tự đóng `VERIFIED_FIXED` nếu không bị user stop. |
| `POST` | `/api/alerts` | Đẩy cảnh báo vận hành độc lập (`RATE_LIMIT`, `ENDPOINT_DEAD`, `HIDDEN_PARAM_FOUND`). |
| `GET` | `/api/projects/{project_id}/runs` | Lịch sử các phiên quét của dự án. |
| `GET` | `/api/projects/{project_id}/runs/{run_id}/findings` | Danh sách cụm phát hiện của một phiên quét (ẩn với `DEVELOPER`). |
| `GET` | `/api/projects/{project_id}/diff` | So sánh `Run Diff` giữa 2 phiên quét (`NEW`/`PERSISTENT`/`RESOLVED`/`REOPENED`/`NOT_TESTED`). |
| `GET` | `/api/events/stream` | Kênh **Server-Sent Events (SSE)** đẩy cập nhật live tới trình duyệt. |

### 4. Ticket, Triage, Suppression & Báo cáo (Tickets & Reports)
| Method | Path | Mô tả |
| :---: | :--- | :--- |
| `GET` | `/api/projects/{project_id}/tickets` | Danh sách Ticket (lọc theo quyền RBAC). |
| `GET` | `/api/tickets/{ticket_id}` | Chi tiết Ticket, PoC, Baseline & Raw HTTP. |
| `PATCH` | `/api/tickets/{ticket_id}/triage` | Triage mức độ (`BLOCKER`..`LOW`), `cvss_score`, `assignee`, `FALSE_POSITIVE` (`ADMIN_LEAD`/`PENTESTER`). |
| `PATCH` | `/api/tickets/{ticket_id}/dev-status` | Developer đánh dấu `FIXED_PENDING_RETEST` kèm `fix_note`. |
| `GET` | `/api/projects/{project_id}/suppressions` | Danh sách quy tắc ẩn cảnh báo (`FP` / `DEFERRED_ACCEPTED`). |
| `DELETE` | `/api/suppressions/{rule_id}` | Gỡ quy tắc suppression. |
| `GET` | `/api/projects/{project_id}/report` | Xuất báo cáo dự án (`html` / `md` / `json`). |
| `GET` | `/api/tickets/{ticket_id}/report` | Xuất báo cáo chi tiết một Ticket (`html` / `md` / `json`). |

### 5. Thông báo & Periodic Delta Digest (Notifications)
| Method | Path | Mô tả |
| :---: | :--- | :--- |
| `GET` | `/api/notifications` | Danh sách thông báo theo vai trò (`REALTIME`, `PERIODIC_DIGEST`, `TICKET_EVENT`, `OPERATIONAL`). |
| `PATCH` | `/api/notifications/{notif_id}/read` | Đánh dấu 1 thông báo đã đọc. |
| `POST` | `/api/notifications/read-all` | Đánh dấu đã đọc tất cả thông báo. |
| `DELETE` | `/api/notifications/{notif_id}` | Xóa 1 thông báo. |
| `DELETE` | `/api/notifications` | Xóa toàn bộ thông báo trong phạm vi quyền. |
| `POST` | `/api/projects/{project_id}/digest/trigger` | Kích hoạt tạo bản tin tổng hợp biến động mới (`Delta-Only Periodic Digest`). |

### Tra cứu và kiểm tra quyền
Javadoc còn liệt kê kiểu lồng nhau. OpenAPI có 38 operations trên 35 paths, gồm GET /. HTML là danh mục tĩnh. Mở /docs khi dịch vụ chạy để thử API.

| Yêu cầu | Điều kiện | Phản hồi minh họa (trích) |
|---|---|---|
| GET /api/projects/1/release-gate | Thành viên hoặc khóa đúng dự án demo | 200 `{"status":"READY","blocking_count":0}` |
| GET /api/events/stream?once=1 | Thiếu phiên đăng nhập | 401 |
| GET /api/tickets/2 | dev1 xem NEW_TRIAGE | 403 |
| GET /api/projects/1/report?format=md | Phiên admin | 200 text/markdown |

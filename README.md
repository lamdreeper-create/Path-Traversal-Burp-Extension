# Path Traversal Assistant (PT Assistant) — Burp Suite Extension

> **Phiên bản**: `v2.0` (Project 3 — SoICT, HUST)  
> **Thành phần chính**: Burp Suite Extension (**Java 21** | **Gradle Wrapper 9.7.1** | **Montoya API `2026.7`** | 0 thư viện ngoài trong JAR)<br>
> **Thành phần tùy chọn**: `dashboard/` — Companion DevSecOps Dashboard (**Python 3.12** | **FastAPI** | **SQLite WAL** | **SSE Realtime**)

---

## 1. Giới thiệu Tổng quan

**Path Traversal Assistant (PT Assistant)** là tiện ích mở rộng tích hợp trực tiếp vào **Burp Suite** giúp tự động hóa kiểm thử lỗ hổng **Path Traversal / Local File Inclusion (LFI)**. Công cụ hoạt động **hoàn toàn độc lập** chỉ với 1 tệp `.jar` (`releases/PT-Assistant-v2.0.jar`).

### Các tính năng cốt lõi trên Burp Suite Extension (26 kiểu Java cấp cao nhất (25 class + 1 record), 6 gói)
- **Tab 1 — `1. Path Traversal Scanner`**:
  - Thu thập tự động từ `Proxy HTTP History` qua 3 phễu lọc & khử trùng lặp cấu trúc `METHOD | cleanPath | sortedParamNames`.
  - **Dual-Baseline + Reflection Compensation**: Chụp đồng thời `Valid Baseline` & `Error Baseline` để giảm nhiễu Soft-404 và phản xạ chuỗi thăm dò.
  - Phân tích phản hồi 2 lớp (Signature Match & Behavioral Anomaly), phân tầng `CONFIRMED` / `NOTABLE` / `LOW` / `NORMAL` và gom cụm **`ResultCluster`**.
  - Quét đa luồng (`ThreadPoolExecutor`) hỗ trợ `Pause/Continue`, chỉnh động `Threads` / `Delay(ms)`, **Health Guard** (`429/503` Auto-Pause, Endpoint Dead Guard) và **Auth Expiry Detection (`Refresh Auth & Continue`)**.
- **Tab 2 — `2. Hidden Param Discovery`**:
  - Dò tham số ẩn (`URL Query` & `POST Body`) bằng **Chunk Batching (`k = 32`) + Binary Search có đệm**, giảm độ phức tạp gói tin từ $O(N)$ xuống $O(N/k + m \log k)$.
  - Tự hạ cỡ lô khi gặp `HTTP 414/413/431/400`; dùng `Fresh Dummy` chống `page drift`; chuyển tiếp 1-click sang bảng `1B. Injectable Inputs`.
- **Tích hợp tùy chọn (`ptassistant.integration`)**:
  - Đẩy phiên quét, tiến độ live, cụm kết quả và cảnh báo vận hành sang companion Dashboard qua `java.net.http.HttpClient` (`HTTP_1_1`, cấu hình tại `~/.pt-assistant/dashboard.properties`).

---

## 2. Cấu trúc Thư mục Repo

```text
Path-Traversal-Burp-Extension/
├── build.gradle.kts                  # Cấu hình Java 21, Montoya API 2026.7, JUnit 5, Javadoc UTF-8
├── releases/
│   ├── PT-Assistant-v1.0.jar         # Bản Giữa kỳ (giữ tham chiếu)
│   └── PT-Assistant-v2.0.jar         # Bản Final sẵn sàng nạp vào Burp Suite
├── src/main/java/ptassistant/        # 26 kiểu Java cấp cao nhất (25 class + 1 record) (6 packages: ptassistant, collector, engine, integration, model, ui)
├── src/test/java/ptassistant/        # JUnit 5 tests (HiddenParam, Wordlist, Handoff, DashboardClient/Bridge)
├── docs/
│   ├── C4_API_DOCUMENTATION.md       # Đặc tả API gộp Java Javadoc + FastAPI OpenAPI
│   ├── javadoc/                      # HTML Javadoc sinh tự động (26 kiểu cấp cao nhất)
│   ├── api/                          # OpenAPI 3.1 JSON & HTML cho Dashboard API
│   └── diagrams/                     # Nguồn sơ đồ Mermaid (.mmd) và ảnh (.png/.svg)
└── dashboard/                        # (Tùy chọn) DevSecOps Dashboard (FastAPI + SQLite + SSE + 3-role RBAC)
    ├── app/                          # Backend FastAPI, SQLite WAL, RBAC, Run Diff, Release Gate, Digest
    ├── static/                       # Giao diện Web UI thuần (HTML/CSS/JS)
    ├── scripts/seed_demo_data.py     # Script tự động sinh dữ liệu mẫu
    └── tests/test_dashboard.py       # 30 ca Pytest
```

---

## 3. Cài đặt Nhanh & Nạp Extension vào Burp Suite (Khuyến nghị)

1. Mở **Burp Suite** (Community hoặc Professional, JDK 21+).
2. Vào **Extensions** → **Installed** → nhấn **Add**.
3. Chọn **Extension type**: `Java` → trỏ tới file **`releases/PT-Assistant-v2.0.jar`** → nhấn **Next**.
4. Khi tab **PT Assistant** xuất hiện, có thể dùng ngay 2 tab con mà **không cần cài đặt thêm server hay CSDL**.

---

## 4. Build, Test & Sinh Tài liệu API

```bash
# Build JAR, chạy toàn bộ JUnit 5 tests và sinh Javadoc
./gradlew clean test jar javadoc
```
- JAR đầu ra: `build/libs/tranlam-template-project.jar` (đã đóng gói tại `releases/PT-Assistant-v2.0.jar`).
- Javadoc HTML: `docs/javadoc/index.html`.

---

## 5. Companion Dashboard (Tùy chọn)

Chỉ cần chạy nếu muốn theo dõi đa dự án, `Run Diff`, `Release Gate`, `Periodic Delta Digest` và phân quyền 3 vai trò (`ADMIN_LEAD`, `PENTESTER`, `DEVELOPER`):

```bash
cd dashboard
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
./run.sh   # http://127.0.0.1:8787
```

Chạy kiểm thử Dashboard (**30/30 PASS**):
```bash
cd dashboard && .venv/bin/pytest -v tests/test_dashboard.py
```

Tài khoản mẫu khởi tạo sẵn: `admin/admin123` (`ADMIN_LEAD`), `tester/tester123` (`PENTESTER`), `dev1/dev123` & `dev2/dev123` (`DEVELOPER`).

V2 tích hợp sẵn LFI-Jhaddix.txt (930 dòng) ở Tab 1 và burp-parameter-names.txt (6.453 dòng) ở Tab 2 ngay trong tệp JAR (kèm nút Built-in để khôi phục nhanh). 59 ca kiểm thử tự động đạt yêu cầu (29/29 JUnit 5 và 30/30 Pytest). Bộ JUnit 5 gồm 7 lớp kiểm thử và 1 lớp hỗ trợ MontoyaTestSupport.

Sơ đồ V2 trong [kiến trúc](docs/diagrams/v2/architecture.png), [mô hình](docs/diagrams/v2/model.png) và [trình tự](docs/diagrams/v2/sequence.png). Các hình con số 01–03 ở thư mục cha là bản giữa kỳ.

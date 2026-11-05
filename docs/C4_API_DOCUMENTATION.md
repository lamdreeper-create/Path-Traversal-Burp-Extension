# TÀI LIỆU ĐẶC TẢ API MÃ NGUỒN (API DOCUMENTATION — MÃ GIAO NỘP `C.4`)

> **Dự án**: Path Traversal Assistant (PT Assistant) — Burp Suite Extension  
> **Sinh viên thực hiện**: Trần Viết Tùng Lâm  
> **Công cụ sinh tự động**: Java 21 Standard Javadoc (`./gradlew javadoc`)  
> **Bộ tài liệu HTML Javadoc đầy đủ**: [`docs/javadoc/index.html`](javadoc/index.html) | [`Danh mục toàn bộ 16 Classes`](javadoc/allclasses-index.html) | [`Chỉ mục toàn bộ Phương thức (Index)`](javadoc/index-all.html)

---

## 1. Tổng quan Các Gói (Packages Summary)

| Gói (Package) | Mô tả Chức năng & Trách nhiệm | Các Lớp (Classes) thuộc Gói |
| :--- | :--- | :--- |
| **`ptassistant`** | Gói khởi tạo trung tâm của Extension; đăng ký giao diện Tab chính, Context Menu chuột phải và quản lý vòng đời thu hồi tài nguyên. | [`Extension`](../src/main/java/ptassistant/Extension.java) |
| **`ptassistant.collector`** | Tầng Thu thập & Bóc tách tham số từ lịch sử duyệt web (`Proxy HTTP History`) qua cơ chế lọc 3 phễu và khử trùng lặp cấu trúc Endpoint. | [`HistoryCollector`](../src/main/java/ptassistant/collector/HistoryCollector.java), [`ParamExtractor`](../src/main/java/ptassistant/collector/ParamExtractor.java) |
| **`ptassistant.engine`** | Tầng Động cơ Kiểm thử Đa luồng & Phân tích Phản hồi 2 Lớp (Dual-Baseline, sinh biến thể ngữ cảnh, đột biến gói tin HTTP và điều phối ThreadPool). | [`BaselineEngine`](../src/main/java/ptassistant/engine/BaselineEngine.java), [`ContextInputBuilder`](../src/main/java/ptassistant/engine/ContextInputBuilder.java), [`RequestMutator`](../src/main/java/ptassistant/engine/RequestMutator.java), [`ResponseAnalyzer`](../src/main/java/ptassistant/engine/ResponseAnalyzer.java), [`ScanManager`](../src/main/java/ptassistant/engine/ScanManager.java), [`TestInputManager`](../src/main/java/ptassistant/engine/TestInputManager.java) |
| **`ptassistant.model`** | Tầng Mô hình Dữ liệu In-Memory an toàn đa luồng lưu trữ trạng thái Endpoint, Tham số, Hồ sơ Baseline và Kết quả từng lượt bắn. | [`BaselineProfile`](../src/main/java/ptassistant/model/BaselineProfile.java), [`EndpointTarget`](../src/main/java/ptassistant/model/EndpointTarget.java), [`ScanResultItem`](../src/main/java/ptassistant/model/ScanResultItem.java), [`TargetParameter`](../src/main/java/ptassistant/model/TargetParameter.java) |
| **`ptassistant.ui`** | Tầng Giao diện Người dùng Swing 3 Tầng tích hợp trong Burp Suite, hỗ trợ chọn tham số, lọc kết quả `NOTABLE` và đối chiếu minh chứng. | [`MainTabPanel`](../src/main/java/ptassistant/ui/MainTabPanel.java), [`ResultsTableModel`](../src/main/java/ptassistant/ui/ResultsTableModel.java), [`SelectableInputTableModel`](../src/main/java/ptassistant/ui/SelectableInputTableModel.java) |

---

## 2. Đặc tả Chi tiết API của Toàn bộ 16 Lớp (Class & Method Reference)

### 2.1. Gói `ptassistant`

#### Lớp [`ptassistant.Extension`](../src/main/java/ptassistant/Extension.java)
- **Giao diện cài đặt**: `burp.api.montoya.BurpExtension`
- **Mô tả**: Điểm khởi đầu chính của Extension; kết nối giao diện 3 tầng, cửa sổ Mini Log và bộ điều phối đa luồng `ScanManager`.

| Phương thức (Method Signature) | Tham số (`@param`) | Giá trị trả về (`@return`) | Mô tả Chức năng |
| :--- | :--- | :--- | :--- |
| `void initialize(MontoyaApi montoyaApi)` | `montoyaApi`: Đối tượng API trung tâm do Burp Suite cung cấp khi nạp Extension. | `void` | Khởi tạo các mô-đun, đồng bộ giao diện, đăng ký Tab `PT Assistant`, đăng ký menu chuột phải `Send to PT Assistant` và `ExtensionUnloadingHandler`. |
| `HttpRequest extractRequest(ContextMenuEvent event)` | `event`: Sự kiện click chuột phải trên giao diện Burp Suite. | `HttpRequest` (hoặc `null`) | Trích xuất đối tượng `HttpRequest` từ trình soạn thảo (`messageEditorRequestResponse`) hoặc dòng đang chọn trên bảng (`selectedRequestResponses`). |

---

### 2.2. Gói `ptassistant.collector`

#### Lớp [`ptassistant.collector.HistoryCollector`](../src/main/java/ptassistant/collector/HistoryCollector.java)
- **Mô tả**: Bộ thu thập và lọc tự động các Host & Endpoint từ `Burp Proxy HTTP History` qua 3 phễu lọc, loại bỏ 15 định dạng tệp tĩnh và khử trùng lặp theo chữ ký cấu trúc `METHOD | cleanPath | sortedParamNames`.

| Phương thức (Method Signature) | Tham số (`@param`) | Giá trị trả về (`@return`) | Mô tả Chức năng |
| :--- | :--- | :--- | :--- |
| `static List<String> collectDistinctHosts(MontoyaApi api)` | `api`: Đối tượng `MontoyaApi`. | `List<String>`: Danh sách tên miền duy nhất (mới nhất đứng đầu). | Duyệt ngược `api.proxy().history()` từ mới nhất về cũ nhất để lấy danh sách Host đã truy cập. |
| `static List<EndpointTarget> collectByHost(MontoyaApi api, String targetHost)` | `api`: `MontoyaApi`<br/>`targetHost`: Tên miền mục tiêu cần lọc. | `List<EndpointTarget>`: Danh sách Endpoint duy nhất của Host. | Lọc các request thuộc `targetHost`, loại bỏ đuôi tĩnh, trích xuất tham số `URL`/`BODY` và khử trùng lặp giữ bản ghi mới nhất. |
| `static List<EndpointTarget> collectFromHistory(MontoyaApi api, boolean inScopeOnly)` | `api`: `MontoyaApi`<br/>`inScopeOnly`: Chỉ lấy request thuộc Target Scope nếu `true`. | `List<EndpointTarget>`: Danh sách Endpoint sau khi khử trùng lặp. | Quét toàn bộ Proxy History theo điều kiện Scope và khử trùng lặp cấu trúc. |
| `static String extractCleanPath(HttpRequest request)` | `request`: Đối tượng `HttpRequest` cần lấy đường dẫn. | `String`: Đường dẫn sạch không chứa Query String. | Tách phần đường dẫn trước dấu `?` từ `request.path()`. |
| `static String buildParamSignature(List<TargetParameter> params)` | `params`: Danh sách tham số của Endpoint. | `String`: Chuỗi tên tham số viết thường, sắp xếp A–Z, nối bằng dấu `,`. | Tạo phần chữ ký tên tham số phục vụ khử trùng lặp. |

#### Lớp [`ptassistant.collector.ParamExtractor`](../src/main/java/ptassistant/collector/ParamExtractor.java)
- **Mô tả**: Bộ trích xuất tham số kiểm thử Path Traversal từ một `HttpRequest`.

| Phương thức (Method Signature) | Tham số (`@param`) | Giá trị trả về (`@return`) | Mô tả Chức năng |
| :--- | :--- | :--- | :--- |
| `static List<TargetParameter> extractSupportedParams(HttpRequest request)` | `request`: Đối tượng `HttpRequest` cần phân tích. | `List<TargetParameter>`: Danh sách tham số hợp lệ. | Duyệt `request.parameters()` và chỉ thu nhận các tham số có kiểu `HttpParameterType.URL` hoặc `HttpParameterType.BODY`. |

---

### 2.3. Gói `ptassistant.engine`

#### Lớp [`ptassistant.engine.BaselineEngine`](../src/main/java/ptassistant/engine/BaselineEngine.java)
- **Mô tả**: Động cơ thiết lập mẫu tham chiếu trực tiếp (`Valid Baseline` và `Error Baseline`) trước khi bắn chuỗi kiểm thử.

| Phương thức (Method Signature) | Tham số (`@param`) | Giá trị trả về (`@return`) | Mô tả Chức năng |
| :--- | :--- | :--- | :--- |
| `BaselineProfile captureFreshBaseline(MontoyaApi api, HttpRequest baseRequest)` | `api`: `MontoyaApi`<br/>`baseRequest`: Request gốc của Endpoint. | `BaselineProfile` (hoặc `null` nếu lỗi mạng). | Gỡ bỏ 4 header điều kiện Cache (`If-Modified-Since`, `If-None-Match`), gửi lại request gốc và đóng gói phản hồi thành `Valid Baseline`. |
| `BaselineProfile captureErrorBaseline(MontoyaApi api, HttpRequest baseRequest, TargetParameter param)` | `api`: `MontoyaApi`<br/>`baseRequest`: Request gốc<br/>`param`: Tham số cần lấy mẫu lỗi. | `BaselineProfile` (hoặc `null` nếu lỗi mạng). | Tiêm chuỗi giả không tồn tại `pt_nonexistent_ref_<6_digits>` vào `param`, gửi request và ghi nhận `Error Baseline` kèm số lần chuỗi giả bị phản xạ. |

#### Lớp [`ptassistant.engine.ContextInputBuilder`](../src/main/java/ptassistant/engine/ContextInputBuilder.java)
- **Mô tả**: Bộ sinh biến thể chuỗi kiểm thử theo ngữ cảnh giá trị gốc của từng tham số.

| Phương thức (Method Signature) | Tham số (`@param`) | Giá trị trả về (`@return`) | Mô tả Chức năng |
| :--- | :--- | :--- | :--- |
| `static List<String> buildInputsForParam(TargetParameter param, List<String> baseInputs, boolean preservePrefix, boolean appendExtension)` | `param`: Tham số mục tiêu<br/>`baseInputs`: Danh sách payload cơ sở<br/>`preservePrefix`: Cờ giữ tiền tố thư mục<br/>`appendExtension`: Cờ nối đuôi tệp. | `List<String>`: Danh sách chuỗi kiểm thử bất biến đã khử trùng lặp. | Sinh biến thể ghép tiền tố thư mục cha (khi `originalValue` chứa `/` hoặc `\`) và biến thể chèn `%00` + phần mở rộng tệp gốc (`.jpg`, `.png`, `.pdf`...). |

#### Lớp [`ptassistant.engine.RequestMutator`](../src/main/java/ptassistant/engine/RequestMutator.java)
- **Mô tả**: Bộ biến đổi tham số `HttpRequest` bất biến (immutable) và an toàn mã hóa.

| Phương thức (Method Signature) | Tham số (`@param`) | Giá trị trả về (`@return`) | Mô tả Chức năng |
| :--- | :--- | :--- | :--- |
| `static HttpRequest mutateParameter(HttpRequest baseRequest, TargetParameter param, String newValue)` | `baseRequest`: Request gốc<br/>`param`: Tham số mục tiêu<br/>`newValue`: Chuỗi payload kiểm thử. | `HttpRequest`: Thực thể Request mới đã cập nhật tham số. | Gỡ bỏ header cache `304`; cập nhật tham số `URL` (giữ nguyên chuỗi) hoặc `BODY` (chỉ thay `&` $\rightarrow$ `%26` và `=` $\rightarrow$ `%3D`, bảo toàn các ký tự `%` đã mã hóa). |

#### Lớp [`ptassistant.engine.ResponseAnalyzer`](../src/main/java/ptassistant/engine/ResponseAnalyzer.java)
- **Mô tả**: Bộ phân tích đối chiếu 2 lớp (`Signature Match` & `Dual-Baseline Behavioral Anomaly`) để phân loại `NOTABLE` và `NORMAL`.

| Phương thức (Method Signature) | Tham số (`@param`) | Giá trị trả về (`@return`) | Mô tả Chức năng |
| :--- | :--- | :--- | :--- |
| `static void evaluate(ScanResultItem item, BaselineProfile validBaseline, BaselineProfile errorBaseline)` | `item`: Bản ghi kết quả lượt bắn<br/>`validBaseline`: Hồ sơ mẫu hợp lệ<br/>`errorBaseline`: Hồ sơ mẫu lỗi của tham số. | `void` (cập nhật trực tiếp `flag` và `reason` trên `item`). | Thực thi tuần tự: Bước A (quét Regex `/etc/passwd`, `win.ini`) $\rightarrow$ Bước B (lọc `Error Baseline` có bù độ dài phản xạ) $\rightarrow$ Bước C (lọc `Valid Baseline`) $\rightarrow$ Bước D (gán `NOTABLE` khi lệch cả 2 Baseline). |

#### Lớp [`ptassistant.engine.ScanManager`](../src/main/java/ptassistant/engine/ScanManager.java)
- **Mô tả**: Bộ điều phối quét đa luồng (`Coordinator-Thread` + `FixedThreadPool PT-Worker-1..N`).

| Phương thức (Method Signature) | Tham số (`@param`) | Giá trị trả về (`@return`) | Mô tả Chức năng |
| :--- | :--- | :--- | :--- |
| `void startBatchScan(List<EndpointTarget> targets, String triggerTitle)` | `targets`: Danh sách Endpoint & tham số đã chọn<br/>`triggerTitle`: Tiêu đề phiên quét. | `void` | Khởi chạy luồng nền `Coordinator-Thread`, lấy Baseline tuần tự và đẩy toàn bộ tác vụ vào `FixedThreadPool`. |
| `void stopScan()` | *(Không có)* | `void` | Đặt cờ `stopRequested = true`, gọi `workerPool.shutdownNow()` và ngắt luồng điều phối tức thì. |
| `void shutdown()` | *(Không có)* | `void` | Dừng toàn bộ luồng ngầm an toàn khi gỡ hoặc tải lại Extension. |
| `boolean isRunning()` | *(Không có)* | `boolean` | Kiểm tra trạng thái đang thực thi của phiên quét. |
| `List<ScanResultItem> getCollectedResults()` | *(Không có)* | `List<ScanResultItem>` | Trả về bản sao an toàn luồng của danh sách kết quả đã thu thập. |

#### Lớp [`ptassistant.engine.TestInputManager`](../src/main/java/ptassistant/engine/TestInputManager.java)
- **Mô tả**: Quản lý nguồn chuỗi kiểm thử (16 payload Built-in mặc định hoặc nạp từ tệp `.txt` ngoài).

| Phương thức (Method Signature) | Tham số (`@param`) | Giá trị trả về (`@return`) | Mô tả Chức năng |
| :--- | :--- | :--- | :--- |
| `int loadFromFile(File file)` | `file`: Tệp `.txt` wordlist cần nạp. | `int`: Số lượng chuỗi kiểm thử hợp lệ nạp được. | Đọc tệp theo mã hóa `UTF-8`, cắt khoảng trắng, bỏ qua dòng rỗng và dòng chú thích `#`. |
| `void resetToDefault()` | *(Không có)* | `void` | Khôi phục về danh sách 16 chuỗi kiểm thử Built-in mặc định. |
| `List<String> getInputs()` | *(Không có)* | `List<String>` | Trả về danh sách chuỗi kiểm thử hiện hành. |
| `String getSourceDescription()` | *(Không có)* | `String` | Trả về chuỗi mô tả nguồn dữ liệu hiện tại (ví dụ: `"Built-in (16 items)"`). |

---

### 2.4. Gói `ptassistant.model`

#### Lớp [`ptassistant.model.BaselineProfile`](../src/main/java/ptassistant/model/BaselineProfile.java)
- **Mô tả**: Lưu trữ hồ sơ tham chiếu gồm đối tượng `HttpResponse` gốc, 5 chỉ số HTTP (`statusCode`, `contentType`, `contentLength`, `lineCount`, `wordCount`), `responseTimeMs` và thông tin phản xạ chuỗi thăm dò (`probeLength`, `reflectionCount`).
- **Các phương thức truy xuất (Getters)**: `getRawResponse()`, `getStatusCode()`, `getContentType()`, `getContentLength()`, `getLineCount()`, `getWordCount()`, `getResponseTimeMs()`, `getProbeLength()`, `getReflectionCount()`, `toSummaryString()`.

#### Lớp [`ptassistant.model.EndpointTarget`](../src/main/java/ptassistant/model/EndpointTarget.java)
- **Mô tả**: Đại diện một Endpoint mục tiêu gồm `baseRequest`, danh sách `List<TargetParameter>`, `Valid Baseline` và bảng băm `ConcurrentHashMap<TargetParameter, BaselineProfile>` lưu `Error Baseline` cho từng tham số.
- **Các phương thức chính**: `getBaseRequest()`, `getParameters()`, `getBaseline()`, `setBaseline(BaselineProfile)`, `getErrorBaseline(TargetParameter)`, `setErrorBaseline(TargetParameter, BaselineProfile)`, `hasVisibleParams()`.

#### Lớp [`ptassistant.model.ScanResultItem`](../src/main/java/ptassistant/model/ScanResultItem.java)
- **Mô tả**: Bản ghi chi tiết của một lượt bắn kiểm thử, tự động tính toán độ lệch phần trăm kích thước `lengthDiffPercent` so với `Valid Baseline`.
- **Các phương thức chính**: `getRowIndex()`, `getWorkerName()`, `getEndpoint()`, `getEndpointLabel()`, `getParameter()`, `getTestInput()`, `getSentRequest()`, `getReceivedResponse()`, `getStatusCode()`, `getContentType()`, `getContentLength()`, `getLineCount()`, `getWordCount()`, `getLengthDiffPercent()`, `getResponseTimeMs()`, `getFlag()`, `setFlag(String)`, `getReason()`, `setReason(String)`.

#### Lớp [`ptassistant.model.TargetParameter`](../src/main/java/ptassistant/model/TargetParameter.java)
- **Mô tả**: Thực thể bất biến đại diện cho một tham số mục tiêu (`name`, `originalValue`, `HttpParameterType`).
- **Các phương thức chính**: `getName()`, `getOriginalValue()`, `getType()`, `equals(Object)`, `hashCode()`.

---

### 2.5. Gói `ptassistant.ui`

#### Lớp [`ptassistant.ui.MainTabPanel`](../src/main/java/ptassistant/ui/MainTabPanel.java)
- **Mô tả**: Giao diện chính 3 tầng (`1. Injectable Inputs`, `2. Scan Results`, `3. Evidence Inspector`) kèm thanh điều khiển 2 hàng và cửa sổ `Mini Log Window`.
- **Các phương thức chính**: `updateHostList(List<String>, String)`, `loadDiscoveredTargets(String, List<EndpointTarget>)`, `getSelectedTargetsForScan()`, `addScanResultRow(ScanResultItem)`, `updateProgress(int, int, int)`, `setRunningState(boolean)`, `appendLog(String)`, `disposeAuxWindows()`.

#### Lớp [`ptassistant.ui.SelectableInputTableModel`](../src/main/java/ptassistant/ui/SelectableInputTableModel.java)
- **Mô tả**: Mô hình bảng 7 cột có Checkbox `Inject?` cho phép chọn 1, nhiều hoặc toàn bộ tham số cần kiểm thử.
- **Các phương thức chính**: `setTargets(List<EndpointTarget>)`, `selectAll()`, `deselectAll()`, `selectByType(HttpParameterType)`, `buildSelectedEndpointTargets()`.

#### Lớp [`ptassistant.ui.ResultsTableModel`](../src/main/java/ptassistant/ui/ResultsTableModel.java)
- **Mô tả**: Mô hình bảng kết quả 13 cột thời gian thực, hỗ trợ sắp xếp chuẩn theo kiểu số học (`Integer`, `Double`, `Long`).
- **Các phương thức chính**: `addResult(ScanResultItem)`, `getItemAtModelRow(int)`, `clear()`.

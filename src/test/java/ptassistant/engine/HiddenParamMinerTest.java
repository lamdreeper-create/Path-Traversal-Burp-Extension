package ptassistant.engine;

import burp.api.montoya.http.message.params.HttpParameterType;
import burp.api.montoya.http.message.requests.HttpRequest;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import ptassistant.MontoyaTestSupport;
import ptassistant.model.EndpointTarget;
import ptassistant.model.HiddenParamResult;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Bộ kiểm thử tích hợp end-to-end cho HiddenParamMiner (PBI-004 & PBI-005)
 * sử dụng com.sun.net.httpserver.HttpServer chạy thực tế trên 127.0.0.1 (cổng động 0).
 */
class HiddenParamMinerTest {

    private HttpServer server;
    private int port;
    private HiddenParamMiner miner;

    private final AtomicInteger flakyAttemptCounter = new AtomicInteger(0);
    private final AtomicInteger dynamicCounter = new AtomicInteger(0);
    private final AtomicInteger jsonPostReceivedCount = new AtomicInteger(0);
    private final AtomicInteger getOnlyBodyAttemptCount = new AtomicInteger(0);
    private final AtomicInteger rateLimitCallCount = new AtomicInteger(0);
    private final AtomicBoolean secondSecretBatchHit = new AtomicBoolean(false);

    @BeforeAll
    static void setupFactory() {
        MontoyaTestSupport.ensureMockFactoryInstalled();
    }

    @BeforeEach
    void setUp() throws IOException {
        flakyAttemptCounter.set(0);
        dynamicCounter.set(0);
        jsonPostReceivedCount.set(0);
        getOnlyBodyAttemptCount.set(0);
        rateLimitCallCount.set(0);
        secondSecretBatchHit.set(false);

        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setExecutor(Executors.newFixedThreadPool(8));
        port = server.getAddress().getPort();

        // 1. Endpoint 0-param hỗ trợ tham số ẩn URL Query ?view=...
        server.createContext("/index.php", exchange -> {
            String query = exchange.getRequestURI().getRawQuery();
            if (query != null && query.contains("view=")) {
                String customHtml = "<html><body><h1>Custom View Loaded</h1>"
                        + "<p>" + "Detailed view content section. ".repeat(25) + "</p></body></html>";
                send(exchange, 200, "text/html; charset=UTF-8", customHtml);
            } else {
                send(exchange, 200, "text/html; charset=UTF-8", "<html><body><h1>Default Home</h1></body></html>");
            }
        });

        // 2. Endpoint POST Body (application/x-www-form-urlencoded) hỗ trợ tham số ẩn template=...
        server.createContext("/submit", exchange -> {
            String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            String ct = exchange.getRequestHeaders().getFirst("Content-Type");
            if ("POST".equalsIgnoreCase(exchange.getRequestMethod())
                    && ct != null && ct.toLowerCase().contains("application/x-www-form-urlencoded")
                    && body.contains("template=")) {
                send(exchange, 200, "text/html",
                        "<html><body><div>Template engine rendered: " + "Rendered block ".repeat(20) + "</div></body></html>");
            } else {
                send(exchange, 200, "text/html", "<html><body><div>Standard form response</div></body></html>");
            }
        });

        // Endpoint POST JSON (phải bị bỏ qua khi chỉ bật POST Body discovery)
        server.createContext("/api/json", exchange -> {
            jsonPostReceivedCount.incrementAndGet();
            send(exchange, 200, "application/json", "{\"ok\":true}");
        });

        // Endpoint GET (phải bị bỏ qua khi chỉ bật POST Body discovery)
        server.createContext("/only-get", exchange -> {
            getOnlyBodyAttemptCount.incrementAndGet();
            send(exchange, 200, "text/html", "<html>get only</html>");
        });

        // 3. Endpoint phản xạ cả tên tham số lẫn giá trị thăm dò vào HTML & JSON
        server.createContext("/reflect", exchange -> {
            String rawQuery = exchange.getRequestURI().getRawQuery();
            String query = (rawQuery != null) ? rawQuery : "";
            String paramName = "";
            String paramVal = "";
            if (query.contains("=")) {
                String[] parts = query.split("=", 2);
                paramName = parts[0];
                paramVal = parts[1];
            }
            String htmlAndJson = "<html><body>"
                    + "<a href=\"/reflect?" + query + "\">Self link</a>"
                    + "<script>var meta={\"" + paramName + "\":\"" + paramVal + "\", \"echo\":\"" + paramName + " / " + paramVal + "\"};</script>"
                    + "</body></html>";
            send(exchange, 200, "text/html; charset=UTF-8", htmlAndJson);
        });

        // 4. Endpoint trang động có timestamp & random token đổi mỗi request, chỉ phản ứng mạnh với ?report=...
        server.createContext("/dynamic", exchange -> {
            int seq = dynamicCounter.incrementAndGet();
            String token = UUID.randomUUID().toString().substring(0, 10 + (seq % 4));
            long ts = System.currentTimeMillis();
            String query = exchange.getRequestURI().getRawQuery();
            String base = "<html><body><span data-ts=\"" + ts + "\" data-nonce=\"" + token + "\">Welcome</span>";
            if (query != null && query.contains("report=")) {
                base += "<section class=\"report\">" + "Expanded report line item with extra data.\n".repeat(15) + "</section>";
            }
            base += "</body></html>";
            send(exchange, 200, "text/html", base);
        });

        // 5. Endpoint flaky: chỉ trả 500 đúng 1 lần đầu cho tham số 'flaky', kiểm chứng lại (_v2) trả 200 bình thường
        server.createContext("/flaky", exchange -> {
            String query = exchange.getRequestURI().getRawQuery();
            if (query != null && query.contains("flaky=")) {
                int attempt = flakyAttemptCounter.incrementAndGet();
                if (attempt == 1) {
                    send(exchange, 500, "text/plain", "Transient backend hiccup");
                    return;
                }
            }
            send(exchange, 200, "text/html", "<html><body>Stable default page</body></html>");
        });

        // 6. Endpoint Rate-Limit: 2 dummy trả 200 OK, các probe tiếp theo liên tục trả 429/503
        server.createContext("/ratelimit", exchange -> {
            String query = exchange.getRequestURI().getRawQuery();
            if (query != null && query.contains("pt_dummy_")) {
                send(exchange, 200, "text/plain", "Baseline OK");
                return;
            }
            int call = rateLimitCallCount.incrementAndGet();
            int status = (call % 2 == 1) ? 429 : 503;
            send(exchange, status, "text/plain", "Rate limit exceeded");
        });

        // 7. Endpoint HTML tĩnh thực tế chứa nhiều từ trùng tên tham số phổ biến (Email, Name, Upload, Title, table, form, input...)
        server.createContext("/apply.php", exchange -> {
            String query = exchange.getRequestURI().getRawQuery();
            String html = "<!DOCTYPE html><html><head><title>Application</title></head><body>"
                    + "<form action=\"/apply.php\" method=\"post\">"
                    + "<label>First Name*</label><input type=\"text\" name=\"fname\" value=\"\" />"
                    + "<label>Email*</label><input type=\"email\" name=\"mail\" value=\"\" />"
                    + "<input type=\"submit\" value=\"Upload\" />"
                    + "</form>"
                    + "<table><thead><tr><th>Title</th><th>Department</th></tr></thead>"
                    + "<tbody><tr><td><a href=\"/careers\">Engineer</a></td><td>Security</td></tr></tbody></table>";
            if (query != null && query.contains("view=")) {
                html += "<section class=\"preview\">" + "Extended application preview content. ".repeat(20) + "</section>";
            }
            html += "</body></html>";
            send(exchange, 200, "text/html; charset=UTF-8", html);
        });

        // 8. Endpoint trang tĩnh bị trôi nội dung (drift) sau 2 phát Dummy A/B đầu tiên
        server.createContext("/drift.php", exchange -> {
            String query = exchange.getRequestURI().getRawQuery();
            boolean isInitialDummy = (query != null)
                    && (query.contains("pt_dummy_a_") || query.contains("pt_dummy_b_"));
            String banner = isInitialDummy
                    ? "<div class=\"banner\">Notice v1 - Server Time 12:00:00</div>"
                    : "<div class=\"banner\">Notice v2 - Server Time 12:05:00 (Updated Maintenance Schedule)</div>";
            String html = "<html><head><title>Portal</title></head><body>" + banner + "<p>Static body content</p>";
            if (query != null && query.contains("debug_mode=")) {
                html += "<pre class=\"diag\">" + "Diagnostic trace line enabled. ".repeat(20) + "</pre>";
            }
            html += "</body></html>";
            send(exchange, 200, "text/html; charset=UTF-8", html);
        });

        // 9. Endpoint cho Test Batching: HTML tĩnh có Email/Name/Upload và 2 tham số ẩn thật (view, lang)
        server.createContext("/batch-multi.php", exchange -> {
            String query = exchange.getRequestURI().getRawQuery();
            StringBuilder html = new StringBuilder();
            html.append("<!DOCTYPE html><html><head><title>Portal</title></head><body>")
                    .append("<form><label>First Name*</label><label>Email*</label>")
                    .append("<input type=\"submit\" value=\"Upload\" /></form>")
                    .append("<table><thead><tr><th>Title</th></tr></thead></table>");
            if (hasQueryParam(query, "view")) {
                html.append("<section class=\"view-panel\">").append("Custom view panel block. ".repeat(15)).append("</section>");
            }
            if (hasQueryParam(query, "lang")) {
                html.append("<section class=\"lang-panel\">").append("Localized translation bundle. ".repeat(15)).append("</section>");
            }
            html.append("</body></html>");
            send(exchange, 200, "text/html; charset=UTF-8", html.toString());
        });

        // 10. Endpoint Auto-Shrink: trả 414 URI Too Long nếu query có > 10 tham số
        server.createContext("/short-uri.php", exchange -> {
            String query = exchange.getRequestURI().getRawQuery();
            int paramCount = (query == null || query.isEmpty()) ? 0 : query.split("&").length;
            if (paramCount > 10) {
                send(exchange, 414, "text/plain", "414 URI Too Long");
                return;
            }
            String html = "<html><body><p>Short URI page</p>";
            if (hasQueryParam(query, "secret_param")) {
                html += "<div class=\"secret\">" + "Hidden secret block unlocked. ".repeat(15) + "</div>";
            }
            html += "</body></html>";
            send(exchange, 200, "text/html; charset=UTF-8", html);
        });

        // 11. Endpoint phản chiếu toàn bộ query string nguyên bản (?k1=v&k2=v...) kèm từ tĩnh HTML
        server.createContext("/reflect-batch.php", exchange -> {
            String rawQuery = exchange.getRequestURI().getRawQuery();
            String safeQuery = (rawQuery != null) ? rawQuery : "";
            String html = "<html><body>"
                    + "<label>Email*</label><label>Name</label><input type=\"submit\" value=\"Upload\" />"
                    + "<a href=\"/reflect-batch.php?" + safeQuery + "\">Self link</a>";
            if (hasQueryParam(rawQuery, "theme")) {
                html += "<aside class=\"theme\">" + "Custom theme stylesheet loaded. ".repeat(15) + "</aside>";
            }
            html += "</body></html>";
            send(exchange, 200, "text/html; charset=UTF-8", html);
        });

        // 12. Endpoint cho Stop-on-first-LIKELY: 2 tham số ẩn nằm ở 2 lô khác nhau
        server.createContext("/multi-hidden.php", exchange -> {
            String query = exchange.getRequestURI().getRawQuery();
            if (hasQueryParam(query, "second_secret")) {
                secondSecretBatchHit.set(true);
            }
            String html = "<html><body><p>Multi hidden endpoint</p>";
            if (hasQueryParam(query, "first_secret")) {
                html += "<div class=\"first\">" + "First hidden feature enabled. ".repeat(15) + "</div>";
            }
            if (hasQueryParam(query, "second_secret")) {
                html += "<div class=\"second\">" + "Second hidden feature enabled. ".repeat(15) + "</div>";
            }
            html += "</body></html>";
            send(exchange, 200, "text/html; charset=UTF-8", html);
        });

        // 13. Endpoint Dead Guard: sống ở bước Dummy ban đầu (pt_dummy_a_/pt_dummy_b_), sau đó chết hẳn trả 500 liên tục
        server.createContext("/dies-mid-scan.php", exchange -> {
            String query = exchange.getRequestURI().getRawQuery();
            boolean isInitialDummy = (query != null)
                    && (query.contains("pt_dummy_a_") || query.contains("pt_dummy_b_"));
            if (isInitialDummy) {
                send(exchange, 200, "text/html; charset=UTF-8", "<html><body>Alive during dummy baseline</body></html>");
            } else {
                send(exchange, 500, "text/plain", "Internal Server Error: backend crashed");
            }
        });

        server.start();
        miner = new HiddenParamMiner(MontoyaTestSupport.createJdkHttpTransport());
    }

    @AfterEach
    void tearDown() {
        if (miner != null) {
            miner.shutdown();
        }
        if (server != null) {
            server.stop(0);
        }
    }

    @Test
    void detectsHiddenUrlQueryParamOnZeroParamEndpoint() throws Exception {
        HttpRequest baseReq = MontoyaTestSupport.mockRequest(
                "127.0.0.1", port, false, "GET", "/index.php", List.of(), Map.of());
        EndpointTarget endpoint = new EndpointTarget(baseReq, List.of());

        HiddenParamMiner.DiscoveryConfig config = new HiddenParamMiner.DiscoveryConfig(
                List.of(endpoint),
                List.of("foo", "bar", "view", "baz"),
                "pt_probe_value",
                true,
                false,
                4,
                0,
                5000L,
                5
        );

        runToCompletion(config);

        List<HiddenParamResult> results = miner.getDiscoveredResults();
        assertEquals(1, results.size(), "Phải phát hiện đúng 1 tham số ẩn 'view'");
        HiddenParamResult found = results.get(0);
        assertEquals("view", found.getParamName());
        assertEquals(HttpParameterType.URL, found.getParamType());
        assertEquals(HiddenParamResult.Confidence.LIKELY, found.getConfidence());
        assertTrue(found.isSelected(), "Kết quả LIKELY phải mặc định selected = true");
        assertTrue(found.getReason().contains("(verified)"), "Lý do phải ghi nhận đã kiểm chứng: " + found.getReason());
        assertEquals(3, miner.getFilteredCount(), "3 tham số giả còn lại phải bị lọc sạch");
    }

    @Test
    void detectsPostBodyParamAndSafelySkipsGetAndJsonEndpoints() throws Exception {
        HttpRequest postFormReq = MontoyaTestSupport.mockRequest(
                "127.0.0.1", port, false, "POST", "/submit", List.of(), Map.of());
        HttpRequest getReq = MontoyaTestSupport.mockRequest(
                "127.0.0.1", port, false, "GET", "/only-get", List.of(), Map.of());
        HttpRequest postJsonReq = MontoyaTestSupport.mockRequest(
                "127.0.0.1", port, false, "POST", "/api/json", List.of(),
                Map.of("Content-Type", "application/json; charset=utf-8"));

        assertTrue(HiddenParamMiner.isBodyDiscoveryEligible(postFormReq));
        assertFalse(HiddenParamMiner.isBodyDiscoveryEligible(getReq));
        assertFalse(HiddenParamMiner.isBodyDiscoveryEligible(postJsonReq));

        EndpointTarget epPost = new EndpointTarget(postFormReq, List.of());
        EndpointTarget epGet = new EndpointTarget(getReq, List.of());
        EndpointTarget epJson = new EndpointTarget(postJsonReq, List.of());

        List<String> skippedLogs = new CopyOnWriteArrayList<>();
        Map<EndpointTarget, String> statuses = new java.util.concurrent.ConcurrentHashMap<>();
        CountDownLatch finished = new CountDownLatch(1);

        HiddenParamMiner.DiscoveryConfig config = new HiddenParamMiner.DiscoveryConfig(
                List.of(epPost, epGet, epJson),
                List.of("alpha", "template", "beta"),
                "pt_probe_value",
                false,
                true,
                4,
                0,
                5000L,
                5
        );

        miner.startDiscovery(config, new HiddenParamMiner.DiscoveryListener() {
            @Override
            public void onEndpointStatusUpdated(EndpointTarget endpoint, String statusText) {
                statuses.put(endpoint, statusText);
            }

            @Override
            public void onLog(String message) {
                if (message.contains("Bỏ qua POST Body")) {
                    skippedLogs.add(message);
                }
            }

            @Override
            public void onFinished(boolean stoppedByUser, int likelyCount, int lowCount, int filteredCount) {
                finished.countDown();
            }
        });

        assertTrue(finished.await(10, TimeUnit.SECONDS));

        assertEquals(0, getOnlyBodyAttemptCount.get(), "Không được gửi POST Body probe tới endpoint GET");
        assertEquals(0, jsonPostReceivedCount.get(), "Không được gửi form Body probe tới endpoint application/json");
        assertEquals("SKIPPED", statuses.get(epGet));
        assertEquals("SKIPPED", statuses.get(epJson));
        assertEquals("READY", statuses.get(epPost));
        assertEquals(2, skippedLogs.size(), "Phải ghi log bỏ qua rõ ràng cho GET và application/json");

        List<HiddenParamResult> results = miner.getDiscoveredResults();
        assertEquals(1, results.size());
        assertEquals("template", results.get(0).getParamName());
        assertEquals(HttpParameterType.BODY, results.get(0).getParamType());
        assertEquals(HiddenParamResult.Confidence.LIKELY, results.get(0).getConfidence());
    }

    @Test
    void doesNotFalsePositiveWhenServerReflectsParamNameAndValue() throws Exception {
        HttpRequest req = MontoyaTestSupport.mockRequest(
                "127.0.0.1", port, false, "GET", "/reflect", List.of(), Map.of());
        EndpointTarget endpoint = new EndpointTarget(req, List.of());

        HiddenParamMiner.DiscoveryConfig config = new HiddenParamMiner.DiscoveryConfig(
                List.of(endpoint),
                List.of("id", "debug", "page", "long_candidate_param_name"),
                "pt_probe_value",
                true,
                false,
                4,
                0,
                5000L,
                5
        );

        runToCompletion(config);

        assertTrue(miner.getDiscoveredResults().isEmpty(),
                "Server chỉ phản xạ tên + giá trị tham số không được gây báo giả: " + miner.getDiscoveredResults());
        assertEquals(4, miner.getFilteredCount());
    }

    @Test
    void handlesDynamicPageWithoutFalsePositivesAndDetectsRealParam() throws Exception {
        HttpRequest req = MontoyaTestSupport.mockRequest(
                "127.0.0.1", port, false, "GET", "/dynamic", List.of(), Map.of());
        EndpointTarget endpoint = new EndpointTarget(req, List.of());

        HiddenParamMiner.DiscoveryConfig config = new HiddenParamMiner.DiscoveryConfig(
                List.of(endpoint),
                List.of("noise1", "noise2", "report", "noise3"),
                "pt_probe_value",
                true,
                false,
                4,
                0,
                5000L,
                5
        );

        runToCompletion(config);

        List<HiddenParamResult> results = miner.getDiscoveredResults();
        assertEquals(1, results.size(), "Chỉ được phát hiện đúng tham số thật 'report', không báo giả trên trang động");
        assertEquals("report", results.get(0).getParamName());
        assertEquals(HiddenParamResult.Confidence.LIKELY, results.get(0).getConfidence());
        assertEquals(3, miner.getFilteredCount());
    }

    @Test
    void downgradesFlakyOneOffAnomalyToLowUnselected() throws Exception {
        HttpRequest req = MontoyaTestSupport.mockRequest(
                "127.0.0.1", port, false, "GET", "/flaky", List.of(), Map.of());
        EndpointTarget endpoint = new EndpointTarget(req, List.of());

        HiddenParamMiner.DiscoveryConfig config = new HiddenParamMiner.DiscoveryConfig(
                List.of(endpoint),
                List.of("normal_param", "flaky"),
                "pt_probe_value",
                true,
                false,
                2,
                0,
                5000L,
                5
        );

        runToCompletion(config);

        List<HiddenParamResult> results = miner.getDiscoveredResults();
        assertEquals(1, results.size());
        HiddenParamResult flaky = results.get(0);
        assertEquals("flaky", flaky.getParamName());
        assertEquals(HiddenParamResult.Confidence.LOW, flaky.getConfidence());
        assertFalse(flaky.isSelected(), "Kết quả LOW phải mặc định selected = false");
        assertTrue(flaky.getReason().contains("Unstable on re-verify"), "Lý do sai: " + flaky.getReason());
        assertEquals(0, miner.getLikelyCount());
        assertEquals(1, miner.getLowCount());
    }

    @Test
    void autoPausesOnConsecutiveRateLimitsWithoutMarkingLikely() throws Exception {
        HttpRequest req = MontoyaTestSupport.mockRequest(
                "127.0.0.1", port, false, "GET", "/ratelimit", List.of(), Map.of());
        EndpointTarget endpoint = new EndpointTarget(req, List.of());

        CountDownLatch pausedLatch = new CountDownLatch(1);
        CountDownLatch finishedLatch = new CountDownLatch(1);
        AtomicReference<String> rateLimitMessage = new AtomicReference<>("");
        AtomicBoolean sawPausedState = new AtomicBoolean(false);

        HiddenParamMiner.DiscoveryConfig config = new HiddenParamMiner.DiscoveryConfig(
                List.of(endpoint),
                List.of("p1", "p2", "p3", "p4", "p5", "p6", "p7", "p8"),
                "pt_probe_value",
                true,
                false,
                1,
                0,
                5000L,
                5
        );

        miner.startDiscovery(config, new HiddenParamMiner.DiscoveryListener() {
            @Override
            public void onStateChanged(HiddenParamMiner.MinerState state) {
                if (state == HiddenParamMiner.MinerState.PAUSED) {
                    sawPausedState.set(true);
                }
            }

            @Override
            public void onRateLimitPaused(String host, String message) {
                rateLimitMessage.set(message);
                pausedLatch.countDown();
            }

            @Override
            public void onFinished(boolean stoppedByUser, int likelyCount, int lowCount, int filteredCount) {
                finishedLatch.countDown();
            }
        });

        assertTrue(pausedLatch.await(10, TimeUnit.SECONDS), "Phải tự động Pause sau 5 phản hồi 429/503 liên tiếp");
        assertTrue(miner.isPaused(), "Miner phải đang ở trạng thái PAUSED");
        assertTrue(sawPausedState.get());
        assertTrue(rateLimitMessage.get().contains("Auto-Pause"));
        assertEquals(0, miner.getLikelyCount(), "TUYỆT ĐỐI không đánh nhầm 429/503 thành LIKELY");
        assertTrue(miner.getDiscoveredResults().isEmpty());

        miner.stop();
        assertTrue(finishedLatch.await(5, TimeUnit.SECONDS), "Miner phải thoát sạch sau khi Stop");
        assertFalse(miner.isRunning());
    }

    @Test
    void doesNotFalsePositiveOnStaticHtmlContainingCommonParamWords() throws Exception {
        // Kiểm tra trực tiếp quy tắc scrub 2.3: tuyệt đối không xóa từ tĩnh trong HTML
        String sampleHtml = "<html><head><title>App</title></head><body>"
                + "<form><label>First Name*</label><label>Email*</label>"
                + "<input type=\"submit\" value=\"Upload\" /></form>"
                + "<table><thead><tr><th>Title</th></tr></thead></table></body></html>";
        for (String staticWord : List.of("Email", "Name", "Upload", "Title", "table", "head", "body", "form", "input", "label", "value")) {
            assertEquals(sampleHtml,
                    HiddenParamMiner.scrubParamAndValue(sampleHtml, staticWord, "pt_probe_value", false, false, sampleHtml),
                    "Không được làm biến dạng HTML tĩnh khi reflectsParamName=false cho từ: " + staticWord);
            assertEquals(sampleHtml,
                    HiddenParamMiner.scrubParamAndValue(sampleHtml, staticWord, "pt_probe_value", true, false, sampleHtml),
                    "Không được xóa từ tĩnh khi số lần xuất hiện <= baseline cho từ: " + staticWord);
        }

        HttpRequest req = MontoyaTestSupport.mockRequest(
                "127.0.0.1", port, false, "GET", "/apply.php", List.of(), Map.of());
        EndpointTarget endpoint = new EndpointTarget(req, List.of());

        List<String> wordlist = List.of(
                "Email", "Name", "Upload", "Title", "table", "head",
                "body", "form", "input", "label", "value", "view"
        );
        HiddenParamMiner.DiscoveryConfig config = new HiddenParamMiner.DiscoveryConfig(
                List.of(endpoint),
                wordlist,
                "pt_probe_value",
                true,
                false,
                4,
                0,
                5000L,
                5
        );

        runToCompletion(config);

        List<HiddenParamResult> results = miner.getDiscoveredResults();
        assertEquals(1, results.size(),
                "Chỉ được phát hiện đúng 1 tham số ẩn 'view', 0 False Positive trên HTML tĩnh: " + results);
        HiddenParamResult found = results.get(0);
        assertEquals("view", found.getParamName());
        assertEquals(HiddenParamResult.Confidence.LIKELY, found.getConfidence());
        assertTrue(found.isSelected());
        assertTrue(found.getReason().contains("(verified)"));
        assertEquals(1, miner.getLikelyCount());
        assertEquals(0, miner.getLowCount());
        assertEquals(11, miner.getFilteredCount(), "Toàn bộ 11 từ tĩnh trùng HTML phải bị lọc sạch");
    }

    @Test
    void filtersOutPageDriftViaFreshDummyAndStillDetectsRealParam() throws Exception {
        HttpRequest req = MontoyaTestSupport.mockRequest(
                "127.0.0.1", port, false, "GET", "/drift.php", List.of(), Map.of());
        EndpointTarget endpoint = new EndpointTarget(req, List.of());

        HiddenParamMiner.DiscoveryConfig config = new HiddenParamMiner.DiscoveryConfig(
                List.of(endpoint),
                List.of("Email", "noise_alpha", "noise_beta", "debug_mode", "noise_gamma"),
                "pt_probe_value",
                true,
                false,
                4,
                0,
                5000L,
                5
        );

        runToCompletion(config);

        List<HiddenParamResult> results = miner.getDiscoveredResults();
        assertEquals(1, results.size(),
                "Fresh Dummy C phải loại sạch toàn bộ báo giả do drift và chỉ giữ đúng tham số ẩn thật: " + results);
        HiddenParamResult found = results.get(0);
        assertEquals("debug_mode", found.getParamName());
        assertEquals(HiddenParamResult.Confidence.LIKELY, found.getConfidence());
        assertTrue(found.isSelected());
        assertTrue(found.getReason().contains("(verified)"));
        assertEquals(1, miner.getLikelyCount());
        assertEquals(0, miner.getLowCount(), "Nội dung trôi do drift không được đẩy xuống LOW");
        assertEquals(4, miner.getFilteredCount(), "4 tham số nhiễu bị ảnh hưởng bởi drift phải bị loại bỏ hoàn toàn");
    }

    @Test
    void batchingSavesRequestsAndFindsMultipleHiddenParamsInSameBatch() throws Exception {
        HttpRequest req = MontoyaTestSupport.mockRequest(
                "127.0.0.1", port, false, "GET", "/batch-multi.php", List.of(), Map.of());
        EndpointTarget endpoint = new EndpointTarget(req, List.of());

        List<String> wordlist = new ArrayList<>(256);
        List<String> staticWords = List.of("Email", "Name", "Upload", "Title", "table", "form", "input");
        wordlist.addAll(staticWords);
        // Đặt cả 2 tham số ẩn thật 'view' và 'lang' nằm trong CÙNG LÔ ĐẦU TIÊN (index 7 và index 24 trong lô 32)
        wordlist.add("view");
        for (int i = 0; i < 16; i++) {
            wordlist.add("noise_b0_" + i);
        }
        wordlist.add("lang");
        int fillerIdx = 0;
        while (wordlist.size() < 256) {
            wordlist.add("filler_" + (fillerIdx++));
        }
        assertEquals(256, wordlist.size());

        HiddenParamMiner.DiscoveryConfig config = new HiddenParamMiner.DiscoveryConfig(
                List.of(endpoint),
                wordlist,
                "pt_probe_value",
                true,
                false,
                4,
                0,
                5000L,
                5,
                32,
                false
        );

        runToCompletion(config);

        List<HiddenParamResult> results = miner.getDiscoveredResults();
        assertEquals(2, results.size(), "Phải tìm đủ cả 2 tham số ẩn trong cùng lô mà không có False Positive: " + results);
        Set<String> foundNames = new HashSet<>();
        for (HiddenParamResult res : results) {
            foundNames.add(res.getParamName());
            assertEquals(HiddenParamResult.Confidence.LIKELY, res.getConfidence());
            assertTrue(res.isSelected());
            assertTrue(res.getReason().contains("(verified)"));
            assertNotNull(res.getProbeRequest());
            assertEquals(1, res.getProbeRequest().parameters(HttpParameterType.URL).size(),
                    "Evidence probeRequest của kết quả phải sạch, chỉ chứa đúng 1 tham số ứng viên");
        }
        assertEquals(Set.of("view", "lang"), foundNames);
        assertEquals(2, miner.getLikelyCount());
        assertEquals(0, miner.getLowCount());
        assertEquals(254, miner.getFilteredCount());
        int reqsSent = miner.getActualRequestsSent();
        assertTrue(reqsSent < 60,
                "Batching 32 phải tiết kiệm > 75% request (kỳ vọng < 60 request cho 256 params, thực tế=" + reqsSent + ")");
    }

    @Test
    void autoShrinksBatchSizeOnHttp414AndStillFindsHiddenParam() throws Exception {
        HttpRequest req = MontoyaTestSupport.mockRequest(
                "127.0.0.1", port, false, "GET", "/short-uri.php", List.of(), Map.of());
        EndpointTarget endpoint = new EndpointTarget(req, List.of());

        List<String> wordlist = new ArrayList<>(40);
        for (int i = 0; i < 40; i++) {
            wordlist.add(i == 21 ? "secret_param" : ("cand_" + i));
        }

        List<String> logs = new CopyOnWriteArrayList<>();
        CountDownLatch finished = new CountDownLatch(1);
        HiddenParamMiner.DiscoveryConfig config = new HiddenParamMiner.DiscoveryConfig(
                List.of(endpoint),
                wordlist,
                "pt_probe_value",
                true,
                false,
                2,
                0,
                5000L,
                5,
                32,
                false
        );

        assertTrue(miner.startDiscovery(config, new HiddenParamMiner.DiscoveryListener() {
            @Override
            public void onLog(String message) {
                logs.add(message);
            }

            @Override
            public void onFinished(boolean stoppedByUser, int likelyCount, int lowCount, int filteredCount) {
                finished.countDown();
            }
        }));
        assertTrue(finished.await(10, TimeUnit.SECONDS));

        assertTrue(logs.stream().anyMatch(m -> m.contains("từ chối lô 32 params (HTTP 414) -> Tự hạ xuống 16")),
                "Phải ghi log tự hạ lô 32 -> 16: " + logs);
        assertTrue(logs.stream().anyMatch(m -> m.contains("từ chối lô 16 params (HTTP 414) -> Tự hạ xuống 8")),
                "Phải ghi log tự hạ lô 16 -> 8: " + logs);

        List<HiddenParamResult> results = miner.getDiscoveredResults();
        assertEquals(1, results.size(), "Phải phát hiện đúng 'secret_param' sau khi Auto-Shrink về 8: " + results);
        assertEquals("secret_param", results.get(0).getParamName());
        assertEquals(HiddenParamResult.Confidence.LIKELY, results.get(0).getConfidence());
        assertEquals(39, miner.getFilteredCount());
        assertTrue(miner.getActualRequestsSent() < 30,
                "Sau khi tự hạ về batch 8 vẫn tiết kiệm đáng kể request (thực tế=" + miner.getActualRequestsSent() + ")");
    }

    @Test
    void batchingWithPaddingAvoidsFalsePositivesOnFullQueryReflectingPage() throws Exception {
        HttpRequest req = MontoyaTestSupport.mockRequest(
                "127.0.0.1", port, false, "GET", "/reflect-batch.php", List.of(), Map.of());
        EndpointTarget endpoint = new EndpointTarget(req, List.of());

        List<String> wordlist = new ArrayList<>(64);
        wordlist.addAll(List.of("Email", "Name", "Upload", "href", "label", "Self", "link"));
        wordlist.add("theme");
        int i = 0;
        while (wordlist.size() < 64) {
            wordlist.add("ref_noise_" + (i++));
        }

        HiddenParamMiner.DiscoveryConfig config = new HiddenParamMiner.DiscoveryConfig(
                List.of(endpoint),
                wordlist,
                "pt_probe_value",
                true,
                false,
                4,
                0,
                5000L,
                5,
                16,
                false
        );

        runToCompletion(config);

        List<HiddenParamResult> results = miner.getDiscoveredResults();
        assertEquals(1, results.size(),
                "Trang phản chiếu toàn bộ query string không được báo giả và phải bắt đúng 'theme': " + results);
        assertEquals("theme", results.get(0).getParamName());
        assertEquals(HiddenParamResult.Confidence.LIKELY, results.get(0).getConfidence());
        assertEquals(0, miner.getLowCount());
        assertEquals(63, miner.getFilteredCount());
        assertTrue(miner.getActualRequestsSent() < 30,
                "Batching trên trang phản chiếu vẫn phải tiết kiệm request (thực tế=" + miner.getActualRequestsSent() + ")");
    }

    @Test
    void stopEndpointOnFirstLikelySkipsRemainingBatchesAndReachesFullProgress() throws Exception {
        HttpRequest req = MontoyaTestSupport.mockRequest(
                "127.0.0.1", port, false, "GET", "/multi-hidden.php", List.of(), Map.of());
        EndpointTarget endpoint = new EndpointTarget(req, List.of());

        List<String> wordlist = new ArrayList<>(96);
        for (int i = 0; i < 96; i++) {
            if (i == 3) {
                wordlist.add("first_secret");
            } else if (i == 75) {
                wordlist.add("second_secret");
            } else {
                wordlist.add("item_" + i);
            }
        }

        List<String> logs = new CopyOnWriteArrayList<>();
        AtomicInteger lastCompleted = new AtomicInteger(0);
        AtomicInteger lastTotal = new AtomicInteger(0);
        CountDownLatch finished = new CountDownLatch(1);

        HiddenParamMiner.DiscoveryConfig config = new HiddenParamMiner.DiscoveryConfig(
                List.of(endpoint),
                wordlist,
                "pt_probe_value",
                true,
                false,
                1,
                0,
                5000L,
                5,
                32,
                true
        );

        assertTrue(miner.startDiscovery(config, new HiddenParamMiner.DiscoveryListener() {
            @Override
            public void onProgressUpdated(int completed, int total, int likelyCount, int lowCount, int filteredCount, String statusMessage) {
                lastCompleted.set(completed);
                lastTotal.set(total);
            }

            @Override
            public void onLog(String message) {
                logs.add(message);
            }

            @Override
            public void onFinished(boolean stoppedByUser, int likelyCount, int lowCount, int filteredCount) {
                finished.countDown();
            }
        }));
        assertTrue(finished.await(10, TimeUnit.SECONDS));

        List<HiddenParamResult> results = miner.getDiscoveredResults();
        assertEquals(1, results.size(), "Phải dừng ngay sau khi tìm thấy tham số LIKELY đầu tiên: " + results);
        assertEquals("first_secret", results.get(0).getParamName());
        assertFalse(secondSecretBatchHit.get(), "Lô chứa 'second_secret' phải bị bỏ qua hoàn toàn (không gửi request)");
        assertEquals(96, lastTotal.get());
        assertEquals(96, lastCompleted.get(), "Tiến độ phải cộng đủ phần bỏ qua để đạt 100% (96/96)");
        assertTrue(logs.stream().anyMatch(m -> m.contains("STOP ON FIRST LIKELY")),
                "Phải ghi log thông báo dừng sớm Stop-on-first-LIKELY: " + logs);
    }

    @Test
    void endpointDeadGuardMarksDeadAndAbortsRemainingCandidatesOnConsecutive500s() throws Exception {
        HttpRequest req = MontoyaTestSupport.mockRequest(
                "127.0.0.1", port, false, "GET", "/dies-mid-scan.php", List.of(), Map.of());
        EndpointTarget endpoint = new EndpointTarget(req, List.of());

        List<String> wordlist = new ArrayList<>(200);
        for (int i = 0; i < 200; i++) {
            wordlist.add("dead_cand_" + i);
        }

        List<String> statuses = new CopyOnWriteArrayList<>();
        List<String> logs = new CopyOnWriteArrayList<>();
        AtomicInteger lastCompleted = new AtomicInteger(0);
        AtomicInteger lastTotal = new AtomicInteger(0);
        CountDownLatch finished = new CountDownLatch(1);

        HiddenParamMiner.DiscoveryConfig config = new HiddenParamMiner.DiscoveryConfig(
                List.of(endpoint),
                wordlist,
                "pt_probe_value",
                true,
                false,
                2,
                0,
                5000L,
                5,
                16,
                false
        );

        assertTrue(miner.startDiscovery(config, new HiddenParamMiner.DiscoveryListener() {
            @Override
            public void onEndpointStatusUpdated(EndpointTarget ep, String statusText) {
                if (ep == endpoint) {
                    statuses.add(statusText);
                }
            }

            @Override
            public void onProgressUpdated(int completed, int total, int likelyCount, int lowCount, int filteredCount, String statusMessage) {
                lastCompleted.set(completed);
                lastTotal.set(total);
            }

            @Override
            public void onLog(String message) {
                logs.add(message);
            }

            @Override
            public void onFinished(boolean stoppedByUser, int likelyCount, int lowCount, int filteredCount) {
                finished.countDown();
            }
        }));
        assertTrue(finished.await(10, TimeUnit.SECONDS));

        assertTrue(statuses.contains("DEAD"), "Endpoint phải được cập nhật trạng thái DEAD: " + statuses);
        assertEquals("DEAD", statuses.get(statuses.size() - 1));
        assertEquals(0, miner.getLikelyCount(), "Endpoint trả 500 hàng loạt không được báo nhầm LIKELY");
        assertTrue(miner.getDiscoveredResults().isEmpty());
        assertEquals(200, lastTotal.get());
        assertEquals(200, lastCompleted.get(), "Tiến độ phải cộng đủ phần bỏ qua để đạt 100% (200/200)");
        assertTrue(miner.getActualRequestsSent() < 40,
                "Phải dừng sớm ngay sau ngưỡng Dead Guard (15 lỗi + 1 probe) chứ không bắn hết 200 params (thực tế="
                        + miner.getActualRequestsSent() + ")");
        assertTrue(logs.stream().anyMatch(m -> m.contains("ENDPOINT DEAD GUARD")),
                "Phải ghi log cảnh báo ENDPOINT DEAD GUARD: " + logs);
    }

    private void runToCompletion(HiddenParamMiner.DiscoveryConfig config) throws InterruptedException {
        CountDownLatch finished = new CountDownLatch(1);
        assertTrue(miner.startDiscovery(config, new HiddenParamMiner.DiscoveryListener() {
            @Override
            public void onFinished(boolean stoppedByUser, int likelyCount, int lowCount, int filteredCount) {
                finished.countDown();
            }
        }));
        assertTrue(finished.await(10, TimeUnit.SECONDS), "HiddenParamMiner không hoàn tất trong thời gian cho phép");
    }

    private static boolean hasQueryParam(String rawQuery, String paramName) {
        if (rawQuery == null || rawQuery.isEmpty() || paramName == null) {
            return false;
        }
        String[] pairs = rawQuery.split("&");
        for (String pair : pairs) {
            int eq = pair.indexOf('=');
            String key = (eq >= 0) ? pair.substring(0, eq) : pair;
            if (paramName.equals(key)) {
                return true;
            }
        }
        return false;
    }

    private static void send(HttpExchange exchange, int status, String contentType, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", contentType);
        exchange.sendResponseHeaders(status, bytes.length);
        try (OutputStream os = exchange.getResponseBody()) {
            os.write(bytes);
        }
    }
}

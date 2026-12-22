package ptassistant.integration;

import burp.api.montoya.http.message.params.HttpParameterType;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import ptassistant.MontoyaTestSupport;
import ptassistant.model.BaselineProfile;
import ptassistant.model.EndpointTarget;
import ptassistant.model.ResultCluster;
import ptassistant.model.ScanResultItem;
import ptassistant.model.TargetParameter;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

class LiveDashboardBridgeTest {

    private HttpServer server;
    private int port;
    private final List<String> startBodies = Collections.synchronizedList(new ArrayList<>());
    private final List<String> eventBodies = Collections.synchronizedList(new ArrayList<>());
    private final List<String> finishBodies = Collections.synchronizedList(new ArrayList<>());
    private final List<String> standaloneAlertBodies = Collections.synchronizedList(new ArrayList<>());
    private final List<String> receivedApiKeys = Collections.synchronizedList(new ArrayList<>());

    @BeforeAll
    static void setupFactory() {
        MontoyaTestSupport.ensureMockFactoryInstalled();
    }

    @BeforeEach
    void setUp() throws IOException {
        startBodies.clear();
        eventBodies.clear();
        finishBodies.clear();
        standaloneAlertBodies.clear();
        receivedApiKeys.clear();

        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setExecutor(Executors.newFixedThreadPool(4));
        port = server.getAddress().getPort();

        server.createContext("/api/runs/start", ex -> handleJsonPost(ex, startBodies, "{\"run_id\":77,\"status\":\"RUNNING\"}"));
        server.createContext("/api/runs/77/events", ex -> handleJsonPost(ex, eventBodies, "{\"ok\":true,\"status\":\"RUNNING\"}"));
        server.createContext("/api/runs/77/finish", ex -> handleJsonPost(ex, finishBodies, "{\"run_id\":77,\"status\":\"COMPLETED\",\"diff_summary\":{\"new\":1,\"resolved\":0},\"release_gate\":{\"status\":\"BLOCKED\",\"blocking_count\":1}}"));
        server.createContext("/api/alerts", ex -> handleJsonPost(ex, standaloneAlertBodies, "{\"ok\":true}"));

        server.start();
    }

    @AfterEach
    void tearDown() {
        if (server != null) {
            server.stop(0);
        }
    }

    private void handleJsonPost(HttpExchange exchange, List<String> sink, String responseJson) throws IOException {
        receivedApiKeys.add(exchange.getRequestHeaders().getFirst("X-API-Key"));
        String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
        sink.add(body);

        byte[] respBytes = responseJson.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json");
        exchange.sendResponseHeaders(200, respBytes.length);
        try (OutputStream os = exchange.getResponseBody()) {
            os.write(respBytes);
        }
    }

    @Test
    void streamsStartEventsOperationalAlertsAndFinishCleanly(@TempDir Path tempDir) {
        DashboardConfig cfg = new DashboardConfig(tempDir.resolve("live-dashboard.properties"));
        cfg.setDashboardUrl("http://127.0.0.1:" + port);
        cfg.setApiKey("pta_live_test_key");
        cfg.setProjectSlug("staging-portal");
        cfg.setEnvironment("Staging");
        cfg.setBuildVersion("v1.0-live");
        cfg.setLiveSyncEnabled(true);

        List<String> logs = Collections.synchronizedList(new ArrayList<>());
        LiveDashboardBridge bridge = new LiveDashboardBridge(cfg, new DashboardClient(), logs::add, ignored -> {});

        try {
            // Standalone alert before run starts -> goes to POST /api/alerts
            bridge.onOperationalAlert(
                    "HIDDEN_PARAM_FOUND", "INFO", "127.0.0.1:8090", "GET /notice.php",
                    "Found hidden param lang", 200, "hidden-param"
            );
            assertTrue(bridge.flushAndAwaitForTest(3000));
            assertEquals(1, standaloneAlertBodies.size());
            assertTrue(standaloneAlertBodies.get(0).contains("\"alert_type\":\"HIDDEN_PARAM_FOUND\""));

            // Live run lifecycle: start -> cluster + RATE_LIMIT/ENDPOINT_DEAD/AUTH_EXPIRED -> finish
            TargetParameter paramDoc = new TargetParameter("doc", "welcome.txt", HttpParameterType.URL);
            HttpRequest reqViewer = MontoyaTestSupport.mockRequest(
                    "127.0.0.1", 8090, false, "GET", "/viewer.php",
                    List.of(MontoyaTestSupport.mockParsedParam("doc", "../../../../etc/passwd", HttpParameterType.URL)),
                    Map.of("Host", "127.0.0.1:8090")
            );
            EndpointTarget epViewer = new EndpointTarget(reqViewer, List.of(paramDoc));
            epViewer.setBaseline(new BaselineProfile(
                    MontoyaTestSupport.mockResponse(200, "text/plain", "Welcome"), 10L
            ));
            HttpResponse resp = MontoyaTestSupport.mockResponse(200, "text/plain", "root:x:0:0:root:/root:/bin/bash");
            ScanResultItem item = new ScanResultItem(
                    "PT-Worker-1", epViewer, paramDoc, "../../../../etc/passwd", reqViewer, resp, 20L
            );
            item.setFlag(ScanResultItem.TIER_CONFIRMED);
            item.setReason("Signature Match");
            item.setClusterKey("127.0.0.1|GET /viewer.php|doc|URL|200|text|sig1");
            ResultCluster cluster = new ResultCluster(item);

            bridge.startLiveRun(
                    "Selected Inputs Scan",
                    List.of("127.0.0.1:8090"),
                    List.of("127.0.0.1:8090|GET /viewer.php|doc|URL"),
                    25
            );
            bridge.onProgress(5, 25, 4, "RUNNING", "Scanning");
            bridge.onClusterUpserted(cluster);
            bridge.onOperationalAlert(
                    "RATE_LIMIT", "HIGH", "127.0.0.1:8090", "",
                    "429 Rate Limit -> Auto-Pause", 429, "scanner"
            );
            bridge.onOperationalAlert(
                    "ENDPOINT_DEAD", "CRITICAL", "127.0.0.1:8090", "GET /crash.php",
                    "Endpoint died 500", 500, "scanner"
            );
            bridge.onOperationalAlert(
                    "AUTH_EXPIRED", "CRITICAL", "127.0.0.1:8090", "GET /viewer.php",
                    "HTTP 401 -> Refresh Auth", 401, "scanner"
            );
            bridge.finishLiveRun(
                    List.of("127.0.0.1:8090"),
                    List.of("127.0.0.1:8090|GET /viewer.php|doc|URL"),
                    List.of(cluster),
                    25,
                    1,
                    1200L,
                    false
            );

            assertTrue(bridge.flushAndAwaitForTest(4000));
            assertEquals(1, startBodies.size());
            assertTrue(startBodies.get(0).contains("\"build_version\":\"v1.0-live\""));
            assertFalse(eventBodies.isEmpty());
            String combinedEvents = String.join("\n", eventBodies);
            assertTrue(combinedEvents.contains("\"tier\":\"CONFIRMED\""));
            assertTrue(combinedEvents.contains("\"alert_type\":\"RATE_LIMIT\""));
            assertTrue(combinedEvents.contains("\"alert_type\":\"ENDPOINT_DEAD\""));
            assertTrue(combinedEvents.contains("\"alert_type\":\"AUTH_EXPIRED\""));

            assertEquals(1, finishBodies.size());
            assertTrue(finishBodies.get(0).contains("\"stopped_by_user\":false"));
            assertTrue(receivedApiKeys.stream().allMatch("pta_live_test_key"::equals));
            assertFalse(bridge.isLiveSessionActive());
        } finally {
            bridge.shutdown();
        }
    }

    @Test
    void autoReloadsConfigFileAndAttachesLiveRunMidScan(@TempDir Path tempDir) throws Exception {
        Path propsPath = tempDir.resolve("dashboard.properties");
        Files.writeString(
                propsPath,
                "dashboardUrl=http\\://127.0.0.1\\:" + port + "\n"
                        + "apiKey=\n"
                        + "projectSlug=staging-portal\n"
                        + "environment=Local\n"
                        + "buildVersion=v1.0\n"
                        + "liveSyncEnabled=true\n",
                StandardCharsets.UTF_8
        );
        DashboardConfig cfg = new DashboardConfig(propsPath);
        assertFalse(cfg.isLiveSyncReady());

        AtomicInteger reloadCallbacks = new AtomicInteger(0);
        LiveDashboardBridge bridge = new LiveDashboardBridge(
                cfg,
                new DashboardClient(),
                ignored -> {},
                ignored -> {},
                reloaded -> reloadCallbacks.incrementAndGet()
        );

        try {
            bridge.startLiveRun(
                    "Mid-Scan Auto Attach",
                    List.of("127.0.0.1:8090"),
                    List.of("127.0.0.1:8090|GET /viewer.php|doc|URL"),
                    10
            );
            bridge.onProgress(2, 10, 2, "RUNNING", "Scanning before dashboard connect");
            assertEquals(-1, bridge.getActiveRunId());

            // Simulate Dashboard writing valid config to disk while scan is already running
            long oldMtime = Files.getLastModifiedTime(propsPath).toMillis();
            Files.writeString(
                    propsPath,
                    "dashboardUrl=http\\://127.0.0.1\\:" + port + "\n"
                            + "apiKey=pta_live_test_key\n"
                            + "projectSlug=staging-portal\n"
                            + "environment=Staging\n"
                            + "buildVersion=v2.0\n"
                            + "liveSyncEnabled=true\n",
                    StandardCharsets.UTF_8
            );
            if (Files.getLastModifiedTime(propsPath).toMillis() <= oldMtime) {
                Files.setLastModifiedTime(propsPath, FileTime.fromMillis(oldMtime + 2000L));
            }

            long deadline = System.currentTimeMillis() + 5000L;
            while (System.currentTimeMillis() < deadline && !bridge.isLiveSessionActive()) {
                Thread.sleep(100L);
            }
            assertTrue(bridge.isLiveSessionActive(), "Bridge must attach Live Run mid-scan after config file updates");
            assertTrue(reloadCallbacks.get() >= 1);

            bridge.onProgress(8, 10, 2, "RUNNING", "Streaming mid-scan");
            bridge.finishLiveRun(
                    List.of("127.0.0.1:8090"),
                    List.of("127.0.0.1:8090|GET /viewer.php|doc|URL"),
                    List.of(),
                    10,
                    0,
                    500L,
                    false
            );

            assertTrue(bridge.flushAndAwaitForTest(4000));
            assertEquals(1, startBodies.size());
            assertTrue(startBodies.get(0).contains("\"build_version\":\"v2.0\""));
            assertFalse(eventBodies.isEmpty());
            assertEquals(1, finishBodies.size());
            assertTrue(receivedApiKeys.stream().allMatch("pta_live_test_key"::equals));
        } finally {
            bridge.shutdown();
        }
    }
}

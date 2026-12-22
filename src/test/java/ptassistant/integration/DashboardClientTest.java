package ptassistant.integration;

import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

class DashboardClientTest {

    private HttpServer server;
    private int port;
    private DashboardClient client;

    private final AtomicReference<String> lastApiKey = new AtomicReference<>("");
    private final AtomicReference<String> lastMethod = new AtomicReference<>("");
    private final AtomicReference<String> lastBody = new AtomicReference<>("");

    @BeforeEach
    void setUp() throws IOException {
        lastApiKey.set("");
        lastMethod.set("");
        lastBody.set("");

        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setExecutor(Executors.newFixedThreadPool(4));
        port = server.getAddress().getPort();

        server.createContext("/api/health", exchange -> {
            byte[] resp = "{\"status\":\"ok\"}".getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, resp.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(resp);
            }
        });

        server.createContext("/api/runs", exchange -> {
            lastMethod.set(exchange.getRequestMethod());
            String apiKey = exchange.getRequestHeaders().getFirst("X-API-Key");
            lastApiKey.set(apiKey != null ? apiKey : "");
            String reqBody = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            lastBody.set(reqBody);

            int code;
            String respText;
            if ("pta_valid_key".equals(apiKey)) {
                code = 200;
                respText = "{\"run_id\":42,\"diff_summary\":{\"new\":1,\"persistent\":0,\"resolved\":0,\"suppressed_fp\":0},\"release_gate\":{\"status\":\"BLOCKED\",\"blocking_count\":1}}";
            } else if ("pta_forbidden".equals(apiKey)) {
                code = 403;
                respText = "{\"detail\":\"Project mismatch\"}";
            } else if ("pta_server_err".equals(apiKey)) {
                code = 500;
                respText = "{\"detail\":\"Internal error\"}";
            } else {
                code = 401;
                respText = "{\"detail\":\"Invalid X-API-Key\"}";
            }

            byte[] bytes = respText.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(code, bytes.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(bytes);
            }
        });

        server.start();
        client = new DashboardClient();
    }

    @AfterEach
    void tearDown() {
        if (server != null) {
            server.stop(0);
        }
    }

    @Test
    void testsHealthAndPushesRunWithApiKey() {
        String baseUrl = "http://127.0.0.1:" + port;

        DashboardClient.PushResult health = client.testHealth(baseUrl);
        assertTrue(health.success());
        assertEquals(200, health.statusCode());
        assertTrue(health.responseBody().contains("\"ok\""));

        String payload = "{\"project_slug\":\"staging-portal\",\"build_version\":\"v1.0\",\"clusters\":[]}";
        DashboardClient.PushResult ok = client.pushRun(baseUrl + "/", "pta_valid_key", payload);
        assertTrue(ok.success());
        assertEquals(200, ok.statusCode());
        assertEquals("POST", lastMethod.get());
        assertEquals("pta_valid_key", lastApiKey.get());
        assertEquals(payload, lastBody.get());
        assertEquals(42, DashboardClient.extractJsonIntField(ok.responseBody(), "run_id", 0));
        assertEquals("BLOCKED", DashboardClient.extractJsonStringField(ok.responseBody(), "status"));
    }

    @Test
    void handlesHttpErrorCodesAndUnreachableServerWithoutThrowing() {
        String baseUrl = "http://127.0.0.1:" + port;
        String payload = "{\"project_slug\":\"staging-portal\",\"build_version\":\"v1.0\",\"clusters\":[]}";

        DashboardClient.PushResult unauth = client.pushRun(baseUrl, "wrong_key", payload);
        assertFalse(unauth.success());
        assertEquals(401, unauth.statusCode());

        DashboardClient.PushResult forb = client.pushRun(baseUrl, "pta_forbidden", payload);
        assertFalse(forb.success());
        assertEquals(403, forb.statusCode());

        DashboardClient.PushResult srvErr = client.pushRun(baseUrl, "pta_server_err", payload);
        assertFalse(srvErr.success());
        assertEquals(500, srvErr.statusCode());

        server.stop(0);
        server = null;
        DashboardClient.PushResult down = client.pushRun(baseUrl, "pta_valid_key", payload);
        assertFalse(down.success());
        assertEquals(0, down.statusCode());
        assertFalse(down.errorMessage().isBlank());
    }
}

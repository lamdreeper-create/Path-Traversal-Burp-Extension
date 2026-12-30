package ptassistant.integration;

import burp.api.montoya.http.message.params.HttpParameterType;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import ptassistant.MontoyaTestSupport;
import ptassistant.model.BaselineProfile;
import ptassistant.model.EndpointTarget;
import ptassistant.model.ResultCluster;
import ptassistant.model.ScanResultItem;
import ptassistant.model.TargetParameter;

import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class DashboardPayloadBuilderTest {

    @BeforeAll
    static void setupFactory() {
        MontoyaTestSupport.ensureMockFactoryInstalled();
    }

    @Test
    void targetAndClusterUseOriginalRequestForRetest() {
        TargetParameter param = new TargetParameter("file", "a", HttpParameterType.URL);
        HttpRequest base = MontoyaTestSupport.mockRequest("Example.org", 8080, false, "get", "/base", List.of(), Map.of());
        HttpRequest sent = MontoyaTestSupport.mockRequest("Example.org", 8080, false, "GET", "/changed", List.of(), Map.of());
        ScanResultItem item = new ScanResultItem("worker", new EndpointTarget(base, List.of(param)), param,
                "a", sent, MontoyaTestSupport.mockResponse(200, "text/plain", "ok"), 1L);
        item.setFlag(ScanResultItem.TIER_CONFIRMED);
        String json = DashboardPayloadBuilder.buildRunPayloadJson("demo", "Staging", "1", "test",
                1, 1, 0, List.of(), List.of(new ResultCluster(item)), false);
        assertTrue(json.contains("\"scanned_targets\":[\"example.org:8080|GET /base|file|URL\"]"));
        assertTrue(json.contains("\"endpoint_label\":\"GET /base\""));
    }

    @Test
    void buildsValidEscapedTruncatedJsonWithScannedTargetsAndTierFiltering() {
        TargetParameter paramDoc = new TargetParameter("doc", "welcome.txt", HttpParameterType.URL);
        HttpRequest reqViewer = MontoyaTestSupport.mockRequest(
                "127.0.0.1", 8090, false, "GET", "/viewer.php",
                List.of(MontoyaTestSupport.mockParsedParam("doc", "../../../../etc/passwd", HttpParameterType.URL)),
                Map.of("Host", "127.0.0.1:8090")
        );
        EndpointTarget epViewer = new EndpointTarget(reqViewer, List.of(paramDoc));
        epViewer.setBaseline(new BaselineProfile(
                MontoyaTestSupport.mockResponse(200, "text/plain", "Welcome baseline"), 12L));

        String hugeBody = "root:x:0:0:root:/root:/bin/bash\r\nquote=\"hello\"\\path\\\n"
                + "A".repeat(DashboardPayloadBuilder.MAX_EVIDENCE_CHARS + 500);
        HttpResponse respConfirmed = MontoyaTestSupport.mockResponse(200, "text/plain", hugeBody);
        ScanResultItem confirmedItem = new ScanResultItem(
                "PT-Worker-1", epViewer, paramDoc, "../../../../etc/passwd", reqViewer, respConfirmed, 25L);
        confirmedItem.setFlag(ScanResultItem.TIER_CONFIRMED);
        confirmedItem.setReason("Signature Match: \"POSIX\" \\pattern\r\nverified");
        confirmedItem.setClusterKey("127.0.0.1|GET /viewer.php|doc|URL|200|text|abc123");
        ResultCluster confirmedCluster = new ResultCluster(confirmedItem);

        TargetParameter paramLow = new TargetParameter("id", "1", HttpParameterType.URL);
        HttpRequest reqLow = MontoyaTestSupport.mockRequest(
                "127.0.0.1", 8090, false, "GET", "/err.php",
                List.of(MontoyaTestSupport.mockParsedParam("id", "../", HttpParameterType.URL)),
                Map.of()
        );
        EndpointTarget epLow = new EndpointTarget(reqLow, List.of(paramLow));
        ScanResultItem lowItem = new ScanResultItem(
                "PT-Worker-2", epLow, paramLow, "../", reqLow,
                MontoyaTestSupport.mockResponse(400, "text/plain", "Bad Request"), 10L);
        lowItem.setFlag(ScanResultItem.TIER_LOW);
        lowItem.setReason("Client error 400");
        lowItem.setClusterKey("127.0.0.1|GET /err.php|id|URL|400|text|low111");
        ResultCluster lowCluster = new ResultCluster(lowItem);

        TargetParameter paramNormal = new TargetParameter("page", "1", HttpParameterType.URL);
        HttpRequest reqNormal = MontoyaTestSupport.mockRequest(
                "127.0.0.1", 8090, false, "GET", "/index.php",
                List.of(MontoyaTestSupport.mockParsedParam("page", "1", HttpParameterType.URL)),
                Map.of()
        );
        EndpointTarget epNormal = new EndpointTarget(reqNormal, List.of(paramNormal));
        ScanResultItem normalItem = new ScanResultItem(
                "PT-Worker-3", epNormal, paramNormal, "home", reqNormal,
                MontoyaTestSupport.mockResponse(200, "text/html", "Home"), 8L);
        normalItem.setFlag(ScanResultItem.TIER_NORMAL);
        normalItem.setClusterKey("127.0.0.1|GET /index.php|page|URL|200|text|norm111");
        ResultCluster normalCluster = new ResultCluster(normalItem);

        List<String> scannedTargets = List.of(
                "127.0.0.1:8090|GET /viewer.php|doc|URL",
                "127.0.0.1:8090|GET /err.php|id|URL",
                "127.0.0.1:8090|GET /index.php|page|URL"
        );

        String jsonNoLow = DashboardPayloadBuilder.buildRunPayloadJson(
                "staging-portal",
                "Staging",
                "v1.0",
                "Hosts (1 selected)",
                1234L,
                100,
                1,
                scannedTargets,
                List.of(confirmedCluster, lowCluster, normalCluster),
                false
        );

        assertTrue(jsonNoLow.contains("\"project_slug\":\"staging-portal\""));
        assertTrue(jsonNoLow.contains("\"build_version\":\"v1.0\""));
        assertTrue(jsonNoLow.contains("\"hosts\":[\"127.0.0.1:8090\"]"));
        assertTrue(jsonNoLow.contains("127.0.0.1:8090|GET /index.php|page|URL"));
        assertTrue(jsonNoLow.contains("127.0.0.1:8090|GET /viewer.php|doc|URL|200|text|abc123"));
        assertTrue(jsonNoLow.contains("Signature Match: \\\"POSIX\\\" \\\\pattern\\r\\nverified"));
        assertTrue(jsonNoLow.contains("\\n... [truncated]"), "Bằng chứng HTTP > 16KB phải được cắt gọn an toàn");
        assertFalse(jsonNoLow.contains("\"tier\":\"LOW\""), "Mặc định không đẩy LOW khi includeLowTier=false");
        assertFalse(jsonNoLow.contains("\"tier\":\"NORMAL\""), "Không bao giờ đẩy cụm NORMAL vào clusters");

        String truncatedSample = DashboardPayloadBuilder.truncateEvidence("X".repeat(DashboardPayloadBuilder.MAX_EVIDENCE_CHARS + 50));
        assertEquals(DashboardPayloadBuilder.MAX_EVIDENCE_CHARS + DashboardPayloadBuilder.TRUNCATED_SUFFIX.length(), truncatedSample.length());

        String jsonWithLow = DashboardPayloadBuilder.buildRunPayloadJson(
                "staging-portal",
                "Staging",
                "v1.0",
                "Hosts (1 selected)",
                1234L,
                100,
                1,
                scannedTargets,
                List.of(confirmedCluster, lowCluster, normalCluster),
                true
        );
        assertTrue(jsonWithLow.contains("\"tier\":\"LOW\""), "Phải bao gồm LOW khi includeLowTier=true");
        assertFalse(jsonWithLow.contains("\"tier\":\"NORMAL\""));
    }

    @Test
    void persistsDashboardConfigAndFormatsHostWithNonDefaultPorts(@TempDir Path tempDir) throws Exception {
        HttpRequest http80 = MontoyaTestSupport.mockRequest("app.local", 80, false, "GET", "/", List.of(), Map.of());
        HttpRequest https443 = MontoyaTestSupport.mockRequest("app.local", 443, true, "GET", "/", List.of(), Map.of());
        HttpRequest custom8090 = MontoyaTestSupport.mockRequest("127.0.0.1", 8090, false, "GET", "/viewer.php", List.of(), Map.of());

        assertEquals("app.local", DashboardPayloadBuilder.formatHostWithPort(http80, "app.local"));
        assertEquals("app.local", DashboardPayloadBuilder.formatHostWithPort(https443, "app.local"));
        assertEquals("127.0.0.1:8090", DashboardPayloadBuilder.formatHostWithPort(custom8090, "127.0.0.1"));

        Path cfgPath = tempDir.resolve("dashboard.properties");
        DashboardConfig cfg = new DashboardConfig(cfgPath);
        cfg.setDashboardUrl("http://127.0.0.1:8787/");
        cfg.setApiKey("pta_secret_key_123");
        cfg.setProjectSlug("staging-portal");
        cfg.setEnvironment("Pre-Prod");
        cfg.setIncludeLowTier(true);
        cfg.save();

        DashboardConfig reloaded = new DashboardConfig(cfgPath);
        assertEquals("http://127.0.0.1:8787", reloaded.getDashboardUrl());
        assertEquals("pta_secret_key_123", reloaded.getApiKey());
        assertEquals("staging-portal", reloaded.getProjectSlug());
        assertEquals("Pre-Prod", reloaded.getEnvironment());
        assertTrue(reloaded.isIncludeLowTier());
        assertTrue(reloaded.isLiveSyncReady());
    }

    @Test
    void buildsStartEventsFinishAndStandaloneAlertJsonPayloads() {
        String startJson = DashboardPayloadBuilder.buildStartRunJson(
                "staging-portal",
                "Staging",
                "v1.2",
                "Hosts (1 selected)",
                List.of("127.0.0.1:8090"),
                List.of("127.0.0.1:8090|GET /viewer.php|doc|URL"),
                20
        );
        assertTrue(startJson.contains("\"project_slug\":\"staging-portal\""));
        assertTrue(startJson.contains("\"build_version\":\"v1.2\""));
        assertTrue(startJson.contains("\"total_planned_requests\":20"));

        var alert = new DashboardPayloadBuilder.OperationalAlert(
                "RATE_LIMIT", "HIGH", "127.0.0.1:8090", "GET /viewer.php", "Hit 429 limit", 429, "scanner"
        );
        String eventsJson = DashboardPayloadBuilder.buildEventsBatchJson(
                List.of(), false, 10, 20, 5, "PAUSED", "Auto-Paused", List.of(alert)
        );
        assertTrue(eventsJson.contains("\"state\":\"PAUSED\""));
        assertTrue(eventsJson.contains("\"alert_type\":\"RATE_LIMIT\""));
        assertTrue(eventsJson.contains("\"status_code\":429"));

        String finishJson = DashboardPayloadBuilder.buildFinishRunJson(
                List.of("127.0.0.1:8090"),
                List.of("127.0.0.1:8090|GET /viewer.php|doc|URL"),
                List.of(),
                false,
                20,
                1,
                850L,
                false
        );
        assertTrue(finishJson.contains("\"total_raw_requests\":20"));
        assertTrue(finishJson.contains("\"stopped_by_user\":false"));

        String standaloneJson = DashboardPayloadBuilder.buildStandaloneAlertJson("staging-portal", alert);
        assertTrue(standaloneJson.contains("\"project_slug\":\"staging-portal\""));
        assertTrue(standaloneJson.contains("\"alert_type\":\"RATE_LIMIT\""));
    }
}

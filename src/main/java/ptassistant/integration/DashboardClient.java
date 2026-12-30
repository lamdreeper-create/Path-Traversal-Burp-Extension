package ptassistant.integration;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * HTTP client gọn nhẹ (dùng sẵn java.net.http.HttpClient trong JDK 21) để kiểm tra kết nối
 * và đẩy đợt quét sang PT Assistant Web Dashboard qua POST /api/runs kèm X-API-Key.
 */
public class DashboardClient {

    private static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(5);
    private static final Duration REQUEST_TIMEOUT = Duration.ofSeconds(15);

    public record PushResult(boolean success, int statusCode, String responseBody, String errorMessage) {
    }

    private final HttpClient httpClient;

    public DashboardClient() {
        // Ép HTTP/1.1: tránh gửi header nâng cấp h2c khiến Uvicorn trả 400 Invalid HTTP request received
        this.httpClient = HttpClient.newBuilder()
                .version(HttpClient.Version.HTTP_1_1)
                .connectTimeout(CONNECT_TIMEOUT)
                .build();
    }

    public PushResult testHealth(String dashboardUrl) {
        String base = normalizeBaseUrl(dashboardUrl);
        if (base.isEmpty()) {
            return new PushResult(false, 0, "", "Dashboard URL không hợp lệ.");
        }
        try {
            HttpRequest request = HttpRequest.newBuilder()
                    .uri(URI.create(base + "/api/health"))
                    .timeout(REQUEST_TIMEOUT)
                    .GET()
                    .build();
            HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            int code = response.statusCode();
            String body = response.body() != null ? response.body() : "";
            boolean ok = code >= 200 && code < 300;
            return new PushResult(ok, code, body, ok ? "" : ("HTTP " + code + ": " + body));
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            return new PushResult(false, 0, "", "Đã ngắt kết nối Dashboard.");
        } catch (Exception ex) {
            return new PushResult(false, 0, "", formatException(ex));
        }
    }

    public PushResult pushRun(String dashboardUrl, String apiKey, String jsonPayload) {
        return postJson(dashboardUrl, "/api/runs", apiKey, jsonPayload, REQUEST_TIMEOUT);
    }

    public PushResult startRun(String dashboardUrl, String apiKey, String jsonPayload) {
        return postJson(dashboardUrl, "/api/runs/start", apiKey, jsonPayload, Duration.ofSeconds(8));
    }

    public PushResult pushEvents(String dashboardUrl, String apiKey, int runId, String jsonPayload) {
        return postJson(dashboardUrl, "/api/runs/" + runId + "/events", apiKey, jsonPayload, Duration.ofSeconds(8));
    }

    public PushResult finishRun(String dashboardUrl, String apiKey, int runId, String jsonPayload) {
        return postJson(dashboardUrl, "/api/runs/" + runId + "/finish", apiKey, jsonPayload, REQUEST_TIMEOUT);
    }

    public PushResult pushStandaloneAlert(String dashboardUrl, String apiKey, String jsonPayload) {
        return postJson(dashboardUrl, "/api/alerts", apiKey, jsonPayload, Duration.ofSeconds(6));
    }

    private PushResult postJson(String dashboardUrl, String path, String apiKey, String jsonPayload, Duration timeout) {
        String base = normalizeBaseUrl(dashboardUrl);
        if (base.isEmpty()) {
            return new PushResult(false, 0, "", "Dashboard URL không hợp lệ.");
        }
        if (apiKey == null || apiKey.isBlank()) {
            return new PushResult(false, 0, "", "Thiếu X-API-Key của dự án.");
        }
        try {
            String safeJson = (jsonPayload != null) ? jsonPayload : "{}";
            HttpRequest request = HttpRequest.newBuilder()
                    .uri(URI.create(base + path))
                    .timeout(timeout)
                    .header("Content-Type", "application/json; charset=UTF-8")
                    .header("X-API-Key", apiKey.trim())
                    .POST(HttpRequest.BodyPublishers.ofString(safeJson, StandardCharsets.UTF_8))
                    .build();
            HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            int code = response.statusCode();
            String body = response.body() != null ? response.body() : "";
            boolean ok = code >= 200 && code < 300;
            return new PushResult(ok, code, body, ok ? "" : "HTTP " + code);
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            return new PushResult(false, 0, "", "Đã ngắt kết nối Dashboard.");
        } catch (Exception ex) {
            return new PushResult(false, 0, "", formatException(ex));
        }
    }

    public static String extractJsonStringField(String json, String key) {
        if (json == null || key == null || key.isBlank()) {
            return "";
        }
        Pattern p = Pattern.compile("\"" + Pattern.quote(key) + "\"\\s*:\\s*\"([^\"]*)\"");
        Matcher m = p.matcher(json);
        return m.find() ? m.group(1) : "";
    }

    public static int extractJsonIntField(String json, String key, int fallback) {
        if (json == null || key == null || key.isBlank()) {
            return fallback;
        }
        Pattern p = Pattern.compile("\"" + Pattern.quote(key) + "\"\\s*:\\s*(-?\\d+)");
        Matcher m = p.matcher(json);
        if (!m.find()) {
            return fallback;
        }
        try {
            return Integer.parseInt(m.group(1));
        } catch (NumberFormatException ex) {
            return fallback;
        }
    }

    private static String normalizeBaseUrl(String rawUrl) {
        if (rawUrl == null || rawUrl.isBlank()) {
            return "";
        }
        String trimmed = rawUrl.trim();
        while (trimmed.endsWith("/")) {
            trimmed = trimmed.substring(0, trimmed.length() - 1);
        }
        if (!(trimmed.startsWith("http://") || trimmed.startsWith("https://"))) {
            return "";
        }
        return trimmed;
    }

    private static String formatException(Exception ex) {
        String msg = ex.getMessage();
        return (msg != null && !msg.isBlank()) ? (ex.getClass().getSimpleName() + ": " + msg) : ex.getClass().getSimpleName();
    }
}

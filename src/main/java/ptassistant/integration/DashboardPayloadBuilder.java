package ptassistant.integration;

import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import ptassistant.collector.HistoryCollector;
import ptassistant.model.BaselineProfile;
import ptassistant.model.ResultCluster;
import ptassistant.model.ScanResultItem;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Chuyển đổi snapshot kết quả quét (ResultCluster + ScannedTargets) thành gói tin JSON
 * theo hợp đồng POST /api/runs của PT Assistant Web Dashboard (không phụ thuộc thư viện JSON ngoài).
 */
public final class DashboardPayloadBuilder {

    public static final int MAX_EVIDENCE_CHARS = 16_384;
    public static final String TRUNCATED_SUFFIX = "\n... [truncated]";

    public record OperationalAlert(
            String alertType,
            String severity,
            String host,
            String endpoint,
            String message,
            Integer statusCode,
            String source
    ) {
    }

    private DashboardPayloadBuilder() {
        // Utility class
    }

    /**
     * Chuẩn hóa chuỗi host kèm :port cho cổng không mặc định (ví dụ 127.0.0.1:8090),
     * giữ tương thích cho các trường hợp HttpService mock hoặc cổng 80/443 mặc định.
     */
    public static String formatHostWithPort(HttpRequest req, String fallbackHost) {
        String safeFallback = (fallbackHost != null && !fallbackHost.isBlank())
                ? fallbackHost.trim().toLowerCase(Locale.ROOT)
                : "unknown-host";
        if (req == null) {
            return safeFallback;
        }
        try {
            HttpService svc = req.httpService();
            if (svc == null || svc.host() == null || svc.host().isBlank()) {
                return safeFallback;
            }
            String host = svc.host().trim().toLowerCase(Locale.ROOT);
            int port = svc.port();
            boolean secure = svc.secure();
            boolean isDefaultPort = (port <= 0) || (!secure && port == 80) || (secure && port == 443);
            return isDefaultPort ? host : (host + ":" + port);
        } catch (Exception ignored) {
            return safeFallback;
        }
    }

    /**
     * Sinh khóa định danh target đồng nhất giữa scanned_targets và finding_key phía Dashboard:
     * host|METHOD /clean/path|paramName|LOCATION
     */
    public static String buildTargetKey(String host,
                                        String method,
                                        String cleanPath,
                                        String paramName,
                                        String paramLocation) {
        String safeHost = (host != null && !host.isBlank()) ? host.trim().toLowerCase(Locale.ROOT) : "unknown-host";
        String safeMethod = (method != null && !method.isBlank()) ? method.trim().toUpperCase(Locale.ROOT) : "GET";
        String safePath = (cleanPath != null && !cleanPath.isBlank()) ? cleanPath : "/";
        String safeParam = (paramName != null) ? paramName : "";
        String safeLoc = (paramLocation != null && !paramLocation.isBlank()) ? paramLocation.trim().toUpperCase(Locale.ROOT) : "URL";
        return safeHost + "|" + safeMethod + " " + safePath + "|" + safeParam + "|" + safeLoc;
    }

    /**
     * Xây dựng gói JSON hoàn chỉnh cho POST /api/runs.
     */
    public static String buildRunPayloadJson(String projectSlug,
                                             String environment,
                                             String buildVersion,
                                             String sourceLabel,
                                             long durationMs,
                                             int totalRawRequests,
                                             int hiddenParamsFound,
                                             Collection<String> scannedTargets,
                                             List<ResultCluster> clusters,
                                             boolean includeLowTier) {
        Set<String> hostSet = new LinkedHashSet<>();
        Set<String> targetSet = new LinkedHashSet<>();
        if (scannedTargets != null) {
            for (String target : scannedTargets) {
                if (target != null && !target.isBlank()) {
                    String trimmed = target.trim();
                    targetSet.add(trimmed);
                    int pipeIdx = trimmed.indexOf('|');
                    if (pipeIdx > 0) {
                        hostSet.add(trimmed.substring(0, pipeIdx));
                    }
                }
            }
        }

        List<ResultCluster> exportableClusters = new ArrayList<>();
        if (clusters != null) {
            for (ResultCluster cluster : clusters) {
                if (cluster == null || cluster.getRepresentativeItem() == null) {
                    continue;
                }
                String tier = ScanResultItem.normalizeTier(cluster.getTier());
                if (ScanResultItem.TIER_NORMAL.equals(tier)) {
                    continue;
                }
                if (ScanResultItem.TIER_LOW.equals(tier) && !includeLowTier) {
                    continue;
                }
                exportableClusters.add(cluster);
                ScanResultItem rep = cluster.getRepresentativeItem();
                String hostWithPort = formatHostWithPort(rep.getSentRequest(), rep.getHost());
                hostSet.add(hostWithPort);

                String method = (rep.getSentRequest() != null && rep.getSentRequest().method() != null)
                        ? rep.getSentRequest().method().toUpperCase(Locale.ROOT)
                        : "GET";
                String cleanPath = (rep.getSentRequest() != null)
                        ? HistoryCollector.extractCleanPath(rep.getSentRequest())
                        : "/";
                String targetKey = buildTargetKey(
                        hostWithPort,
                        method,
                        cleanPath,
                        rep.getParameter().getName(),
                        rep.getParameter().getType().name()
                );
                targetSet.add(targetKey);
            }
        }

        StringBuilder sb = new StringBuilder(4096);
        sb.append("{");
        appendJsonField(sb, "project_slug", projectSlug != null ? projectSlug : "");
        sb.append(",");
        appendJsonField(sb, "environment", (environment != null && !environment.isBlank()) ? environment : "Staging");
        sb.append(",");
        appendJsonField(sb, "build_version", (buildVersion != null && !buildVersion.isBlank()) ? buildVersion : "v1.0.0");
        sb.append(",");
        appendJsonField(sb, "source_label", sourceLabel != null ? sourceLabel : "");
        sb.append(",");
        sb.append("\"duration_ms\":").append(Math.max(0L, durationMs)).append(",");
        sb.append("\"total_raw_requests\":").append(Math.max(0, totalRawRequests)).append(",");
        sb.append("\"hidden_params_found\":").append(Math.max(0, hiddenParamsFound)).append(",");

        sb.append("\"hosts\":");
        appendStringArray(sb, hostSet);
        sb.append(",");

        sb.append("\"scanned_targets\":");
        appendStringArray(sb, targetSet);
        sb.append(",");

        sb.append("\"clusters\":");
        appendClusterArray(sb, exportableClusters);
        sb.append("}");
        return sb.toString();
    }

    public static String buildStartRunJson(String projectSlug,
                                           String environment,
                                           String buildVersion,
                                           String sourceLabel,
                                           Collection<String> hosts,
                                           Collection<String> plannedTargets,
                                           int totalPlannedRequests) {
        Set<String> hostSet = normalizeStringSet(hosts);
        Set<String> targetSet = normalizeStringSet(plannedTargets);
        StringBuilder sb = new StringBuilder(1024);
        sb.append("{");
        appendJsonField(sb, "project_slug", projectSlug != null ? projectSlug : "");
        sb.append(",");
        appendJsonField(sb, "environment", (environment != null && !environment.isBlank()) ? environment : "Staging");
        sb.append(",");
        appendJsonField(sb, "build_version", (buildVersion != null && !buildVersion.isBlank()) ? buildVersion : "v1.0");
        sb.append(",");
        appendJsonField(sb, "source_label", sourceLabel != null ? sourceLabel : "");
        sb.append(",");
        sb.append("\"hosts\":");
        appendStringArray(sb, hostSet);
        sb.append(",");
        sb.append("\"planned_targets\":");
        appendStringArray(sb, targetSet);
        sb.append(",");
        sb.append("\"total_planned_requests\":").append(Math.max(0, totalPlannedRequests));
        sb.append("}");
        return sb.toString();
    }

    public static String buildEventsBatchJson(Collection<ResultCluster> clusters,
                                              boolean includeLowTier,
                                              Integer completed,
                                              Integer total,
                                              Integer activeWorkers,
                                              String progressState,
                                              String statusMessage,
                                              List<OperationalAlert> operationalAlerts) {
        List<ResultCluster> exportable = filterExportableClusters(clusters, includeLowTier);
        StringBuilder sb = new StringBuilder(2048);
        sb.append("{");
        sb.append("\"clusters\":");
        appendClusterArray(sb, exportable);
        if (completed != null || total != null || progressState != null) {
            sb.append(",\"progress\":{");
            sb.append("\"completed\":").append(completed != null ? Math.max(0, completed) : 0).append(",");
            sb.append("\"total\":").append(total != null ? Math.max(0, total) : 0).append(",");
            sb.append("\"active_workers\":").append(activeWorkers != null ? Math.max(0, activeWorkers) : 0).append(",");
            appendJsonField(sb, "state", "PAUSED".equalsIgnoreCase(progressState) ? "PAUSED" : "RUNNING");
            sb.append(",");
            appendJsonField(sb, "status_message", statusMessage != null ? statusMessage : "");
            sb.append("}");
        }
        sb.append(",\"operational_alerts\":[");
        if (operationalAlerts != null) {
            for (int i = 0; i < operationalAlerts.size(); i++) {
                if (i > 0) {
                    sb.append(",");
                }
                appendAlertJson(sb, operationalAlerts.get(i));
            }
        }
        sb.append("]");
        sb.append("}");
        return sb.toString();
    }

    public static String buildFinishRunJson(Collection<String> hosts,
                                            Collection<String> scannedTargets,
                                            Collection<ResultCluster> finalClusters,
                                            boolean includeLowTier,
                                            int totalRawRequests,
                                            int hiddenParamsFound,
                                            long durationMs,
                                            boolean stoppedByUser) {
        Set<String> hostSet = normalizeStringSet(hosts);
        Set<String> targetSet = normalizeStringSet(scannedTargets);
        List<ResultCluster> exportable = filterExportableClusters(finalClusters, includeLowTier);
        for (ResultCluster cluster : exportable) {
            ScanResultItem rep = cluster.getRepresentativeItem();
            String hostWithPort = formatHostWithPort(rep.getSentRequest(), rep.getHost());
            hostSet.add(hostWithPort);
        }

        StringBuilder sb = new StringBuilder(2048);
        sb.append("{");
        sb.append("\"hosts\":");
        appendStringArray(sb, hostSet);
        sb.append(",\"scanned_targets\":");
        appendStringArray(sb, targetSet);
        sb.append(",\"clusters\":");
        appendClusterArray(sb, exportable);
        sb.append(",\"total_raw_requests\":").append(Math.max(0, totalRawRequests));
        sb.append(",\"hidden_params_found\":").append(Math.max(0, hiddenParamsFound));
        sb.append(",\"duration_ms\":").append(Math.max(0L, durationMs));
        sb.append(",\"stopped_by_user\":").append(stoppedByUser);
        sb.append("}");
        return sb.toString();
    }

    public static String buildStandaloneAlertJson(String projectSlug, OperationalAlert alert) {
        StringBuilder sb = new StringBuilder(512);
        sb.append("{");
        appendJsonField(sb, "project_slug", projectSlug != null ? projectSlug : "");
        sb.append(",\"alert\":");
        appendAlertJson(sb, alert);
        sb.append("}");
        return sb.toString();
    }

    private static Set<String> normalizeStringSet(Collection<String> items) {
        Set<String> set = new LinkedHashSet<>();
        if (items != null) {
            for (String item : items) {
                if (item != null && !item.isBlank()) {
                    set.add(item.trim());
                }
            }
        }
        return set;
    }

    private static List<ResultCluster> filterExportableClusters(Collection<ResultCluster> clusters, boolean includeLowTier) {
        List<ResultCluster> out = new ArrayList<>();
        if (clusters == null) {
            return out;
        }
        for (ResultCluster cluster : clusters) {
            if (cluster == null || cluster.getRepresentativeItem() == null) {
                continue;
            }
            String tier = ScanResultItem.normalizeTier(cluster.getTier());
            if (ScanResultItem.TIER_NORMAL.equals(tier)) {
                continue;
            }
            if (ScanResultItem.TIER_LOW.equals(tier) && !includeLowTier) {
                continue;
            }
            out.add(cluster);
        }
        return out;
    }

    private static void appendClusterArray(StringBuilder sb, List<ResultCluster> clusters) {
        sb.append("[");
        for (int i = 0; i < clusters.size(); i++) {
            if (i > 0) {
                sb.append(",");
            }
            appendClusterJson(sb, clusters.get(i));
        }
        sb.append("]");
    }

    private static void appendAlertJson(StringBuilder sb, OperationalAlert alert) {
        String type = (alert != null && alert.alertType() != null && !alert.alertType().isBlank())
                ? alert.alertType().trim().toUpperCase(Locale.ROOT)
                : "OPERATIONAL";
        String sev = (alert != null && alert.severity() != null && !alert.severity().isBlank())
                ? alert.severity().trim().toUpperCase(Locale.ROOT)
                : "WARNING";
        String host = (alert != null && alert.host() != null) ? alert.host().trim() : "";
        String endpoint = (alert != null && alert.endpoint() != null) ? alert.endpoint().trim() : "";
        String msg = (alert != null && alert.message() != null && !alert.message().isBlank())
                ? alert.message().trim()
                : type;
        String src = (alert != null && alert.source() != null && !alert.source().isBlank())
                ? alert.source().trim()
                : "scanner";

        sb.append("{");
        appendJsonField(sb, "alert_type", type);
        sb.append(",");
        appendJsonField(sb, "severity", sev);
        sb.append(",");
        appendJsonField(sb, "host", host);
        sb.append(",");
        appendJsonField(sb, "endpoint", endpoint);
        sb.append(",");
        appendJsonField(sb, "message", msg);
        if (alert != null && alert.statusCode() != null && alert.statusCode() >= 0) {
            sb.append(",\"status_code\":").append(alert.statusCode());
        }
        sb.append(",");
        appendJsonField(sb, "source", src);
        sb.append("}");
    }

    private static void appendClusterJson(StringBuilder sb, ResultCluster cluster) {
        ScanResultItem rep = cluster.getRepresentativeItem();
        HttpRequest sentReq = rep.getSentRequest();
        String hostWithPort = formatHostWithPort(sentReq, rep.getHost());
        String method = (sentReq != null && sentReq.method() != null)
                ? sentReq.method().toUpperCase(Locale.ROOT)
                : "GET";
        String cleanPath = (sentReq != null) ? HistoryCollector.extractCleanPath(sentReq) : "/";
        String endpointLabel = (rep.getEndpointLabel() != null && !rep.getEndpointLabel().isBlank())
                ? rep.getEndpointLabel()
                : (method + " " + cleanPath);

        String clusterKey = normalizeClusterKeyHost(cluster.getClusterKey(), rep.getHost(), hostWithPort);
        if (clusterKey.isEmpty()) {
            clusterKey = hostWithPort + "|" + endpointLabel + "|" + rep.getParameter().getName()
                    + "|" + rep.getParameter().getType().name() + "|" + rep.getStatusCode();
        }

        BaselineProfile baseline = (rep.getEndpoint() != null) ? rep.getEndpoint().getBaseline() : null;
        HttpResponse baseResp = (baseline != null) ? baseline.getRawResponse() : null;

        String rawReqText = truncateEvidence(serializeHttpRequest(sentReq));
        String rawRespText = truncateEvidence(serializeHttpResponse(rep.getReceivedResponse()));
        String baseRespText = truncateEvidence(serializeHttpResponse(baseResp));

        double roundedDiff = Math.round(rep.getLengthDiffPercent() * 10.0) / 10.0;

        sb.append("{");
        appendJsonField(sb, "cluster_key", clusterKey);
        sb.append(",");
        appendJsonField(sb, "host", hostWithPort);
        sb.append(",");
        appendJsonField(sb, "endpoint_label", endpointLabel);
        sb.append(",");
        appendJsonField(sb, "method", method);
        sb.append(",");
        appendJsonField(sb, "path", cleanPath);
        sb.append(",");
        appendJsonField(sb, "param_name", rep.getParameter().getName());
        sb.append(",");
        appendJsonField(sb, "param_location", rep.getParameter().getType().name());
        sb.append(",");
        appendJsonField(sb, "tier", ScanResultItem.normalizeTier(cluster.getTier()));
        sb.append(",");
        sb.append("\"count\":").append(Math.max(1, cluster.getCount())).append(",");
        appendJsonField(sb, "sample_input", rep.getTestInput());
        sb.append(",");
        sb.append("\"status_code\":").append(rep.getStatusCode()).append(",");
        sb.append("\"content_length\":").append(rep.getContentLength()).append(",");
        sb.append("\"length_diff_percent\":").append(roundedDiff).append(",");
        appendJsonField(sb, "observation", cluster.getReason());
        sb.append(",");
        appendJsonField(sb, "raw_request", rawReqText);
        sb.append(",");
        appendJsonField(sb, "raw_response", rawRespText);
        sb.append(",");
        appendJsonField(sb, "baseline_response", baseRespText);
        sb.append("}");
    }

    private static String normalizeClusterKeyHost(String rawKey, String rawHost, String hostWithPort) {
        if (rawKey == null || rawKey.isBlank()) {
            return "";
        }
        String trimmed = rawKey.trim();
        if (rawHost != null && !rawHost.isBlank() && !hostWithPort.equalsIgnoreCase(rawHost)) {
            String prefix = rawHost.trim().toLowerCase(Locale.ROOT) + "|";
            if (trimmed.toLowerCase(Locale.ROOT).startsWith(prefix)) {
                return hostWithPort + trimmed.substring(rawHost.trim().length());
            }
        }
        return trimmed;
    }

    public static String truncateEvidence(String raw) {
        if (raw == null || raw.isEmpty()) {
            return "";
        }
        if (raw.length() <= MAX_EVIDENCE_CHARS) {
            return raw;
        }
        return raw.substring(0, MAX_EVIDENCE_CHARS) + TRUNCATED_SUFFIX;
    }

    public static String serializeHttpRequest(HttpRequest req) {
        if (req == null) {
            return "";
        }
        try {
            ByteArray bytes = req.toByteArray();
            if (bytes != null && bytes.length() > 0) {
                return new String(bytes.getBytes(), StandardCharsets.UTF_8);
            }
        } catch (Exception ignored) {
            // Fallback cho đối tượng mock
        }
        try {
            String asStr = req.toString();
            if (asStr != null && !asStr.isBlank() && !asStr.startsWith("com.sun.proxy.")) {
                return asStr;
            }
        } catch (Exception ignored) {
            // Fallback tiếp
        }
        String method = req.method() != null ? req.method() : "GET";
        String path = req.path() != null ? req.path() : "/";
        String host = formatHostWithPort(req, "unknown-host");
        String body = req.bodyToString() != null ? req.bodyToString() : "";
        return method + " " + path + " HTTP/1.1\r\nHost: " + host + "\r\n\r\n" + body;
    }

    public static String serializeHttpResponse(HttpResponse resp) {
        if (resp == null) {
            return "";
        }
        try {
            ByteArray bytes = resp.toByteArray();
            if (bytes != null && bytes.length() > 0) {
                return new String(bytes.getBytes(), StandardCharsets.UTF_8);
            }
        } catch (Exception ignored) {
            // Fallback cho đối tượng mock
        }
        try {
            String asStr = resp.toString();
            if (asStr != null && !asStr.isBlank() && !asStr.startsWith("com.sun.proxy.") && !asStr.contains("$Proxy")) {
                return asStr;
            }
        } catch (Exception ignored) {
            // Fallback tiếp
        }
        int status = resp.statusCode();
        String ct = resp.headerValue("Content-Type");
        String body = resp.bodyToString() != null ? resp.bodyToString() : "";
        StringBuilder sb = new StringBuilder();
        sb.append("HTTP/1.1 ").append(status).append("\r\n");
        if (ct != null && !ct.isBlank()) {
            sb.append("Content-Type: ").append(ct).append("\r\n");
        }
        sb.append("\r\n").append(body);
        return sb.toString();
    }

    private static void appendStringArray(StringBuilder sb, Collection<String> items) {
        sb.append("[");
        boolean first = true;
        for (String item : items) {
            if (!first) {
                sb.append(",");
            }
            appendJsonString(sb, item != null ? item : "");
            first = false;
        }
        sb.append("]");
    }

    private static void appendJsonField(StringBuilder sb, String name, String value) {
        appendJsonString(sb, name);
        sb.append(":");
        appendJsonString(sb, value != null ? value : "");
    }

    public static void appendJsonString(StringBuilder sb, String value) {
        sb.append('"');
        if (value != null) {
            for (int i = 0; i < value.length(); i++) {
                char c = value.charAt(i);
                switch (c) {
                    case '"' -> sb.append("\\\"");
                    case '\\' -> sb.append("\\\\");
                    case '\b' -> sb.append("\\b");
                    case '\f' -> sb.append("\\f");
                    case '\n' -> sb.append("\\n");
                    case '\r' -> sb.append("\\r");
                    case '\t' -> sb.append("\\t");
                    default -> {
                        if (c < 0x20) {
                            sb.append(String.format(Locale.ROOT, "\\u%04x", (int) c));
                        } else {
                            sb.append(c);
                        }
                    }
                }
            }
        }
        sb.append('"');
    }
}

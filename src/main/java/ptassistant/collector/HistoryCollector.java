package ptassistant.collector;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.proxy.ProxyHttpRequestResponse;
import ptassistant.model.EndpointTarget;
import ptassistant.model.TargetParameter;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.Predicate;
import java.util.stream.Collectors;

/**
 * Bộ thu thập và lọc tự động các Host & Endpoint từ Burp Proxy HTTP History.
 * Hỗ trợ phát hiện đa Host kèm lý do lọc nguồn nhiễu tường minh, lọc phương thức/tham số tracking,
 * loại bỏ tài nguyên tĩnh và khử trùng lặp theo chữ ký đa Host (host|method|cleanPath|sortedParams).
 */
public class HistoryCollector {

    /**
     * Bản ghi đại diện cho 1 Host phát hiện được trong Proxy History kèm thống kê và lý do lọc (nếu có).
     */
    public static record HostEntry(String host, int requestCount, boolean inScope, String filterReason) {
        public HostEntry {
            host = (host != null) ? host : "";
            filterReason = (filterReason != null) ? filterReason : "";
        }

        public boolean isFilteredOut() {
            return filterReason != null && !filterReason.isEmpty();
        }
    }

    /**
     * Cấu hình bộ lọc thu thập đa Host và tham số đầu vào (an toàn đa luồng).
     */
    public static class FilterConfig {

        private static final List<String> DEFAULT_BLACKLIST_DOMAINS = List.of(
                "google.com",
                "googleapis.com",
                "gstatic.com",
                "googleusercontent.com",
                "googletagmanager.com",
                "google-analytics.com",
                "doubleclick.net",
                "youtube.com",
                "ytimg.com",
                "ggpht.com",
                "mozilla.org",
                "mozilla.com",
                "firefox.com",
                "firefoxusercontent.com",
                "microsoft.com",
                "live.com",
                "msn.com",
                "apple.com",
                "icloud.com",
                "facebook.com",
                "fbcdn.net",
                "cloudflareinsights.com",
                "sentry.io",
                "datadoghq.com",
                "hotjar.com",
                "intercom.io",
                "gvt1.com",
                "gvt2.com",
                "digicert.com",
                "letsencrypt.org"
        );

        private static final List<String> DEFAULT_TRACKING_PARAMS = List.of(
                "utm_source",
                "utm_medium",
                "utm_campaign",
                "utm_term",
                "utm_content",
                "fbclid",
                "gclid",
                "msclkid",
                "_ga",
                "_gid",
                "_gl",
                "mc_cid",
                "mc_eid",
                "cachebuster"
        );

        private static final Set<String> EXCLUDED_METHODS = Set.of(
                "OPTIONS", "HEAD", "TRACE", "CONNECT"
        );

        private boolean inScopeOnly = false;
        private boolean filterNoiseDomains = true;
        private boolean filterNoiseMethods = true;
        private boolean filterTrackingParams = true;
        private final Set<String> blacklistedDomains = new LinkedHashSet<>();
        private final Set<String> trackingParams = new LinkedHashSet<>();

        public FilterConfig() {
            this.blacklistedDomains.addAll(DEFAULT_BLACKLIST_DOMAINS);
            this.trackingParams.addAll(DEFAULT_TRACKING_PARAMS);
        }

        public static Set<String> defaultBlacklist() {
            return new LinkedHashSet<>(DEFAULT_BLACKLIST_DOMAINS);
        }

        public static Set<String> defaultTrackingParams() {
            return new LinkedHashSet<>(DEFAULT_TRACKING_PARAMS);
        }

        public synchronized void resetBlacklistToDefault() {
            this.blacklistedDomains.clear();
            this.blacklistedDomains.addAll(DEFAULT_BLACKLIST_DOMAINS);
        }

        public synchronized FilterConfig copy() {
            FilterConfig clone = new FilterConfig();
            clone.inScopeOnly = this.inScopeOnly;
            clone.filterNoiseDomains = this.filterNoiseDomains;
            clone.filterNoiseMethods = this.filterNoiseMethods;
            clone.filterTrackingParams = this.filterTrackingParams;
            clone.blacklistedDomains.clear();
            clone.blacklistedDomains.addAll(this.blacklistedDomains);
            clone.trackingParams.clear();
            clone.trackingParams.addAll(this.trackingParams);
            return clone;
        }

        public void copyFrom(FilterConfig other) {
            if (other == null || other == this) {
                return;
            }
            FilterConfig snapshot = other.copy();
            synchronized (this) {
                this.inScopeOnly = snapshot.inScopeOnly;
                this.filterNoiseDomains = snapshot.filterNoiseDomains;
                this.filterNoiseMethods = snapshot.filterNoiseMethods;
                this.filterTrackingParams = snapshot.filterTrackingParams;
                this.blacklistedDomains.clear();
                this.blacklistedDomains.addAll(snapshot.blacklistedDomains);
                this.trackingParams.clear();
                this.trackingParams.addAll(snapshot.trackingParams);
            }
        }

        public synchronized boolean isInScopeOnly() {
            return inScopeOnly;
        }

        public synchronized void setInScopeOnly(boolean inScopeOnly) {
            this.inScopeOnly = inScopeOnly;
        }

        public synchronized boolean isFilterNoiseDomains() {
            return filterNoiseDomains;
        }

        public synchronized void setFilterNoiseDomains(boolean filterNoiseDomains) {
            this.filterNoiseDomains = filterNoiseDomains;
        }

        public synchronized boolean isFilterNoiseMethods() {
            return filterNoiseMethods;
        }

        public synchronized void setFilterNoiseMethods(boolean filterNoiseMethods) {
            this.filterNoiseMethods = filterNoiseMethods;
        }

        public synchronized boolean isFilterTrackingParams() {
            return filterTrackingParams;
        }

        public synchronized void setFilterTrackingParams(boolean filterTrackingParams) {
            this.filterTrackingParams = filterTrackingParams;
        }

        public synchronized Set<String> getBlacklistedDomains() {
            return Collections.unmodifiableSet(new LinkedHashSet<>(blacklistedDomains));
        }

        public synchronized void setBlacklistedDomains(Collection<String> domains) {
            this.blacklistedDomains.clear();
            if (domains == null) {
                return;
            }
            for (String domain : domains) {
                String normalized = normalizeDomainRule(domain);
                if (!normalized.isEmpty()) {
                    this.blacklistedDomains.add(normalized);
                }
            }
        }

        public synchronized Set<String> getTrackingParams() {
            return Collections.unmodifiableSet(new LinkedHashSet<>(trackingParams));
        }

        public synchronized void setTrackingParams(Collection<String> params) {
            this.trackingParams.clear();
            if (params == null) {
                return;
            }
            for (String param : params) {
                if (param == null) {
                    continue;
                }
                String normalized = param.trim().toLowerCase(Locale.ROOT);
                if (!normalized.isEmpty()) {
                    this.trackingParams.add(normalized);
                }
            }
        }

        /**
         * Kiểm tra host có khớp với quy tắc blacklist nào không (khớp chính xác hoặc subdomain ".rule").
         */
        public synchronized String matchBlacklistRule(String host) {
            if (host == null || host.isBlank()) {
                return null;
            }
            String normalizedHost = host.trim().toLowerCase(Locale.ROOT);
            for (String rule : blacklistedDomains) {
                if (normalizedHost.equals(rule) || normalizedHost.endsWith("." + rule)) {
                    return rule;
                }
            }
            return null;
        }

        /**
         * Đánh giá lý do lọc một Host (ưu tiên kiểm tra blacklist domain trước, sau đó đến Burp Scope).
         * Trả về chuỗi rỗng "" nếu Host hợp lệ.
         */
        public synchronized String evaluateHostFilterReason(String host, boolean isInScope) {
            if (filterNoiseDomains) {
                String matchedRule = matchBlacklistRule(host);
                if (matchedRule != null) {
                    return "Blacklisted (*." + matchedRule + ")";
                }
            }
            if (inScopeOnly && !isInScope) {
                return "Out of Burp Scope";
            }
            return "";
        }

        public synchronized boolean isExcludedMethod(String method) {
            if (!filterNoiseMethods || method == null || method.isBlank()) {
                return false;
            }
            return EXCLUDED_METHODS.contains(method.trim().toUpperCase(Locale.ROOT));
        }

        public synchronized boolean isTrackingParam(String paramName) {
            if (!filterTrackingParams || paramName == null || paramName.isBlank()) {
                return false;
            }
            String normalized = paramName.trim().toLowerCase(Locale.ROOT);
            return normalized.startsWith("utm_") || trackingParams.contains(normalized);
        }

        private static String normalizeDomainRule(String rawDomain) {
            if (rawDomain == null) {
                return "";
            }
            String normalized = rawDomain.trim().toLowerCase(Locale.ROOT);
            if (normalized.startsWith("*.")) {
                normalized = normalized.substring(2);
            } else if (normalized.startsWith(".")) {
                normalized = normalized.substring(1);
            }
            return normalized.trim();
        }
    }

    /**
     * Danh sách các phần mở rộng tài nguyên tĩnh cần loại bỏ (kiểm tra trên đường dẫn sạch không chứa query string).
     */
    private static final Set<String> STATIC_EXTENSIONS = Set.of(
            ".js", ".css", ".png", ".jpg", ".jpeg",
            ".gif", ".svg", ".ico", ".woff", ".woff2",
            ".ttf", ".eot", ".mp4", ".mp3", ".map"
    );

    private HistoryCollector() {
        // Utility class
    }

    /**
     * Trích xuất tên Host chuẩn hóa từ HttpRequest (trim + lowercase), fallback "unknown-host".
     */
    public static String extractHost(HttpRequest req) {
        if (req == null) {
            return "unknown-host";
        }
        try {
            if (req.httpService() != null) {
                String rawHost = req.httpService().host();
                if (rawHost != null && !rawHost.isBlank()) {
                    return rawHost.trim().toLowerCase(Locale.ROOT);
                }
            }
        } catch (Exception ignored) {
            // Fallback an toàn cho HttpRequest không có HttpService hợp lệ
        }
        return "unknown-host";
    }

    /**
     * Phát hiện toàn bộ Host trong Proxy History theo thứ tự MỚI NHẤT ĐỨNG ĐẦU,
     * kèm số lượng request, trạng thái Burp Scope và lý do lọc nguồn nhiễu theo FilterConfig.
     */
    public static List<HostEntry> discoverHostEntries(MontoyaApi api, FilterConfig config) {
        if (api == null) {
            return new ArrayList<>();
        }

        List<ProxyHttpRequestResponse> historyItems = api.proxy().history();
        if (historyItems == null || historyItems.isEmpty()) {
            return new ArrayList<>();
        }

        FilterConfig effectiveConfig = (config != null) ? config.copy() : new FilterConfig();
        Map<String, Integer> hostCounts = new LinkedHashMap<>();
        Map<String, Boolean> hostInScopeMap = new LinkedHashMap<>();

        for (int i = historyItems.size() - 1; i >= 0; i--) {
            ProxyHttpRequestResponse item = historyItems.get(i);
            if (item == null) {
                continue;
            }

            HttpRequest req = item.finalRequest();
            String rawHost = (req != null && req.httpService() != null)
                    ? req.httpService().host()
                    : (item.httpService() != null ? item.httpService().host() : null);

            if (rawHost == null || rawHost.isBlank()) {
                continue;
            }

            String host = rawHost.trim().toLowerCase(Locale.ROOT);
            hostCounts.merge(host, 1, Integer::sum);

            if (!Boolean.TRUE.equals(hostInScopeMap.get(host))) {
                boolean reqInScope = isRequestInScope(api, req);
                hostInScopeMap.put(host, reqInScope);
            }
        }

        List<HostEntry> entries = new ArrayList<>(hostCounts.size());
        for (Map.Entry<String, Integer> entry : hostCounts.entrySet()) {
            String host = entry.getKey();
            int count = entry.getValue();
            boolean inScope = Boolean.TRUE.equals(hostInScopeMap.get(host));
            String filterReason = effectiveConfig.evaluateHostFilterReason(host, inScope);
            entries.add(new HostEntry(host, count, inScope, filterReason));
        }

        return entries;
    }

    /**
     * Lấy danh sách các Host duy nhất đã xuất hiện trong Proxy History theo thứ tự MỚI NHẤT ĐỨNG ĐẦU.
     */
    public static List<String> collectDistinctHosts(MontoyaApi api) {
        List<HostEntry> entries = discoverHostEntries(api, new FilterConfig());
        List<String> distinctHosts = new ArrayList<>(entries.size());
        for (HostEntry entry : entries) {
            distinctHosts.add(entry.host());
        }
        return distinctHosts;
    }

    /**
     * Thu thập danh sách Endpoint duy nhất từ nhiều Host mục tiêu theo FilterConfig.
     */
    public static List<EndpointTarget> collectByHosts(MontoyaApi api,
                                                      Collection<String> targetHosts,
                                                      FilterConfig config) {
        if (api == null || targetHosts == null || targetHosts.isEmpty()) {
            return new ArrayList<>();
        }

        Set<String> normalizedTargets = new LinkedHashSet<>();
        for (String h : targetHosts) {
            if (h != null && !h.isBlank()) {
                normalizedTargets.add(h.trim().toLowerCase(Locale.ROOT));
            }
        }
        if (normalizedTargets.isEmpty()) {
            return new ArrayList<>();
        }

        FilterConfig effectiveConfig = (config != null) ? config.copy() : null;
        return collectInternal(api, req -> {
            String host = extractHost(req);
            if (!normalizedTargets.contains(host)) {
                return false;
            }
            if (effectiveConfig != null) {
                if (effectiveConfig.isFilterNoiseDomains() && effectiveConfig.matchBlacklistRule(host) != null) {
                    return false;
                }
                if (effectiveConfig.isInScopeOnly() && !isRequestInScope(api, req)) {
                    return false;
                }
            }
            return true;
        }, effectiveConfig);
    }

    /**
     * Thu thập danh sách Endpoint duy nhất từ Proxy History có cùng Host với mục tiêu chỉ định.
     */
    public static List<EndpointTarget> collectByHost(MontoyaApi api, String targetHost) {
        if (api == null || targetHost == null || targetHost.isBlank()) {
            return new ArrayList<>();
        }
        return collectByHosts(api, List.of(targetHost), new FilterConfig());
    }

    /**
     * Thu thập danh sách Endpoint duy nhất từ Proxy History nằm trong Target Scope của Burp Suite.
     */
    public static List<EndpointTarget> collectInScope(MontoyaApi api) {
        if (api == null) {
            return new ArrayList<>();
        }
        FilterConfig defaultConfig = new FilterConfig();
        return collectInternal(api, req -> {
            if (!isRequestInScope(api, req)) {
                return false;
            }
            String host = extractHost(req);
            return !defaultConfig.isFilterNoiseDomains()
                    || defaultConfig.matchBlacklistRule(host) == null;
        }, defaultConfig);
    }

    /**
     * Luồng lọc cốt lõi qua 4 phễu:
     * Phễu 1: Điều kiện Host / Scope / Blacklist Domain.
     * Phễu 2: Loại bỏ HTTP method nhiễu (OPTIONS, HEAD, TRACE, CONNECT) theo FilterConfig.
     * Phễu 3: Lọc bỏ tài nguyên tĩnh dựa trên đường dẫn sạch (trước dấu '?').
     * Phễu 4: Trích xuất tham số (bỏ tracking param) & khử trùng lặp theo chữ ký đa Host:
     *         host|METHOD|cleanPath|sortedParamNames, giữ lại bản Request mới nhất.
     */
    private static List<EndpointTarget> collectInternal(MontoyaApi api,
                                                        Predicate<HttpRequest> scopeFilter,
                                                        FilterConfig config) {
        List<ProxyHttpRequestResponse> historyItems = api.proxy().history();
        if (historyItems == null || historyItems.isEmpty()) {
            return new ArrayList<>();
        }

        Map<String, EndpointTarget> uniqueEndpoints = new LinkedHashMap<>();

        for (ProxyHttpRequestResponse item : historyItems) {
            if (item == null) {
                continue;
            }

            HttpRequest req = item.finalRequest();
            if (req == null) {
                continue;
            }

            // Phễu 1: Kiểm tra Host, Scope và domain blacklist
            if (!scopeFilter.test(req)) {
                continue;
            }

            // Phễu 2: Lọc các phương thức HTTP nhiễu (OPTIONS, HEAD, TRACE, CONNECT)
            if (config != null && config.isExcludedMethod(req.method())) {
                continue;
            }

            // Phễu 3: Tách phần đường dẫn sạch (không tính query string) và lọc đuôi file tĩnh
            // Tuyệt đối không kiểm tra đuôi tĩnh trên toàn URL để tránh lọc nhầm dạng /image?filename=21.jpg
            String cleanPath = extractCleanPath(req);
            if (isStaticResource(cleanPath)) {
                continue;
            }

            // Trích xuất tham số hỗ trợ (URL & BODY), lọc bỏ tracking parameters nếu bật
            List<TargetParameter> params = ParamExtractor.extractSupportedParams(req, config);

            // Phễu 4: Tạo chữ ký đa Host để 2 Host khác nhau có cùng path không ghi đè lẫn nhau
            String host = extractHost(req);
            String signature = buildSignature(host, req.method(), cleanPath, params);
            uniqueEndpoints.put(signature, new EndpointTarget(req, params));
        }

        return new ArrayList<>(uniqueEndpoints.values());
    }

    private static boolean isRequestInScope(MontoyaApi api, HttpRequest req) {
        if (api == null || req == null) {
            return false;
        }
        try {
            String url = req.url();
            return url != null && !url.isBlank() && api.scope().isInScope(url);
        } catch (Exception ignored) {
            return false;
        }
    }

    /**
     * Tách đường dẫn URL trước dấu '?' (không bao gồm query string).
     */
    public static String extractCleanPath(HttpRequest req) {
        if (req == null || req.path() == null || req.path().isEmpty()) {
            return "/";
        }

        String rawPath = req.path();
        int queryIdx = rawPath.indexOf('?');
        String cleanPath = (queryIdx >= 0) ? rawPath.substring(0, queryIdx) : rawPath;
        return cleanPath.isEmpty() ? "/" : cleanPath;
    }

    /**
     * Kiểm tra đường dẫn sạch có kết thúc bằng đuôi tài nguyên tĩnh hay không.
     */
    public static boolean isStaticResource(String cleanPath) {
        if (cleanPath == null || cleanPath.isEmpty()) {
            return false;
        }

        String lowerPath = cleanPath.toLowerCase(Locale.ROOT);
        for (String ext : STATIC_EXTENSIONS) {
            if (lowerPath.endsWith(ext)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Tạo chữ ký định danh duy nhất cho Endpoint đa Host:
     * host|METHOD_IN_HOA|cleanPath|danh_sách_tên_param_đã_sắp_xếp_tăng_dần
     */
    private static String buildSignature(String host,
                                         String method,
                                         String cleanPath,
                                         List<TargetParameter> params) {
        String safeHost = (host != null && !host.isBlank())
                ? host.trim().toLowerCase(Locale.ROOT)
                : "unknown-host";
        String upperMethod = (method != null) ? method.toUpperCase(Locale.ROOT) : "GET";
        String sortedParamNames = params.stream()
                .map(TargetParameter::getName)
                .sorted()
                .collect(Collectors.joining(","));

        return safeHost + "|" + upperMethod + "|" + cleanPath + "|" + sortedParamNames;
    }
}

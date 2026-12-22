package ptassistant.engine;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.RequestOptions;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.params.HttpParameterType;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import ptassistant.collector.HistoryCollector;
import ptassistant.model.EndpointTarget;
import ptassistant.model.HiddenParamResult;
import ptassistant.model.TargetParameter;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.Comparator;
import java.util.Deque;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Động cơ phát hiện và sàng lọc 2 lớp tham số ẩn (PBI-004 & PBI-005).
 * - Bước 1: Thiết lập mốc Dummy Baseline đơn lẻ và mốc Lô tự hạ cỡ (Auto-Shrink Batch Size).
 * - Bước 2: Sàng lọc Lớp 1 bằng gộp lô + chia đôi nhị phân có đệm (Binary Search with Padding),
 *   tích hợp bảo vệ Rate-Limit 429/503, Endpoint Dead Guard và chống bùng nổ drift.
 * - Bước 3: Sàng lọc Lớp 2 kiểm chứng lại 1-param với giá trị khác đối chiếu Fresh Dummy C để phân tách LIKELY và LOW.
 * Tách lớp ProbeTransport để chạy độc lập bằng JUnit 5 hoặc kết nối Montoya API thực tế.
 */
public class HiddenParamMiner {

    public static final String DEFAULT_PROBE_VALUE = "pt_probe_value";
    public static final long DEFAULT_TIMEOUT_MS = 15_000L;
    public static final int DEFAULT_RATE_LIMIT_THRESHOLD = 5;
    public static final int DEFAULT_BATCH_SIZE = 32;
    public static final int MAX_BATCH_SIZE = 64;
    public static final int DEFAULT_DEAD_ENDPOINT_THRESHOLD = 15;

    public enum MinerState {
        IDLE,
        RUNNING,
        PAUSED
    }

    /**
     * Kết quả vận chuyển gọn nhẹ của 1 lần gửi HTTP probe.
     */
    public record ProbeResponse(
            int statusCode,
            String contentType,
            String bodyText,
            int contentLength,
            HttpRequest rawRequest,
            HttpResponse rawResponse,
            boolean timedOut
    ) {
        public boolean isValid() {
            return !timedOut && statusCode > 0;
        }
    }

    /**
     * Giao diện trừu tượng hóa tầng vận chuyển HTTP giúp tách biệt Montoya API khỏi logic phân tích.
     */
    @FunctionalInterface
    public interface ProbeTransport {
        ProbeResponse send(HttpRequest request, long timeoutMs);
    }

    /**
     * Cấu hình cho một phiên phát hiện tham số ẩn.
     */
    public record DiscoveryConfig(
            List<EndpointTarget> endpoints,
            List<String> paramNames,
            String probeValue,
            boolean testUrlQuery,
            boolean testPostBody,
            int threads,
            int delayMs,
            long timeoutMs,
            int rateLimitPauseThreshold,
            int batchSize,
            boolean stopEndpointOnFirstLikely
    ) {
        public DiscoveryConfig {
            endpoints = (endpoints != null) ? List.copyOf(endpoints) : List.of();
            paramNames = (paramNames != null) ? List.copyOf(paramNames) : List.of();
            probeValue = (probeValue != null && !probeValue.isBlank()) ? probeValue.trim() : DEFAULT_PROBE_VALUE;
            threads = Math.max(1, Math.min(20, threads));
            delayMs = Math.max(0, delayMs);
            timeoutMs = Math.max(1000L, timeoutMs);
            rateLimitPauseThreshold = Math.max(1, rateLimitPauseThreshold);
            batchSize = Math.max(1, Math.min(MAX_BATCH_SIZE, batchSize));
        }

        /**
         * Constructor tương thích ngược (chạy chế độ đơn lẻ batchSize=1, tắt stopEndpointOnFirstLikely).
         */
        public DiscoveryConfig(
                List<EndpointTarget> endpoints,
                List<String> paramNames,
                String probeValue,
                boolean testUrlQuery,
                boolean testPostBody,
                int threads,
                int delayMs,
                long timeoutMs,
                int rateLimitPauseThreshold) {
            this(endpoints, paramNames, probeValue, testUrlQuery, testPostBody,
                    threads, delayMs, timeoutMs, rateLimitPauseThreshold,
                    1, false);
        }
    }

    /**
     * Callback nhận sự kiện tiến độ, ứng viên phát hiện và trạng thái vận hành (có thể gọi từ luồng nền).
     */
    public interface DiscoveryListener {
        default void onStateChanged(MinerState state) {}
        default void onEndpointStatusUpdated(EndpointTarget endpoint, String statusText) {}
        default void onCandidateFound(HiddenParamResult result) {}
        default void onProgressUpdated(int completed, int total, int likelyCount, int lowCount, int filteredCount, String statusMessage) {}
        default void onRateLimitPaused(String host, String message) {}
        default void onLog(String message) {}
        default void onFinished(boolean stoppedByUser, int likelyCount, int lowCount, int filteredCount) {}
    }

    private record DummyBaseline(
            EndpointTarget endpoint,
            HttpParameterType paramType,
            int statusA,
            int statusB,
            String mimeGroupA,
            String mimeGroupB,
            String rawBodyA,
            String rawBodyB,
            boolean reflectsParamName,
            boolean reflectsProbeValue,
            String scrubbedA,
            String scrubbedB,
            boolean isStaticDummy,
            int dynamicLenDelta,
            int dynamicLineDelta,
            int dynamicWordDelta,
            double avgDummyLen,
            double avgDummyLines,
            double avgDummyWords,
            int rawContentLengthA,
            HttpResponse rawResponseA
    ) {
    }

    private record DiffOutcome(boolean different, String reason, int lengthDelta) {
    }

    private record BatchBaselineResult(int effectiveBatchSize, DummyBaseline batchDummy) {
    }

    private record BatchProbeEval(
            ProbeResponse resp,
            List<String> sentNames,
            DiffOutcome diff,
            boolean terminalHandled
    ) {
    }

    private static final class TargetContext {
        private final EndpointTarget endpoint;
        private final HttpParameterType paramType;
        private final String host;
        private final String endpointLabel;
        private final String probeValue;
        private final DummyBaseline singleDummy;
        private final int effectiveBatchSize;
        private final DummyBaseline batchDummy;
        private final Set<String> existingParams;

        // Cờ dừng sớm khi tìm thấy LIKELY đầu tiên
        private final AtomicBoolean stoppedEarlyForLikely = new AtomicBoolean(false);
        private final AtomicInteger skippedCandidatesCount = new AtomicInteger(0);

        // Endpoint Dead Guard (theo dõi lỗi 5xx/timeout liên tiếp riêng từng Endpoint+Location)
        private final Object healthLock = new Object();
        private int consecutiveServerErrors = 0;
        private int nextHealthCheckThreshold = DEFAULT_DEAD_ENDPOINT_THRESHOLD;
        private volatile boolean markedDead = false;
        private final AtomicBoolean healthProbing = new AtomicBoolean(false);
        private final AtomicInteger deadSkippedCandidates = new AtomicInteger(0);

        private TargetContext(EndpointTarget endpoint,
                              HttpParameterType paramType,
                              String host,
                              String endpointLabel,
                              String probeValue,
                              DummyBaseline singleDummy,
                              int effectiveBatchSize,
                              DummyBaseline batchDummy,
                              Set<String> existingParams) {
            this.endpoint = endpoint;
            this.paramType = paramType;
            this.host = host;
            this.endpointLabel = endpointLabel;
            this.probeValue = probeValue;
            this.singleDummy = singleDummy;
            this.effectiveBatchSize = effectiveBatchSize;
            this.batchDummy = batchDummy;
            this.existingParams = existingParams;
        }
    }

    private record BatchTask(
            TargetContext context,
            List<String> candidates
    ) {
    }

    private record DispatchedTask(HostBucket bucket, BatchTask task) {
    }

    private static final class HostBucket {
        private final String host;
        private final Deque<BatchTask> queue = new ArrayDeque<>();
        private int inFlight = 0;
        private long nextAllowedAtMs = 0L;
        private int consecutiveRateLimitErrors = 0;

        private HostBucket(String host) {
            this.host = (host != null && !host.isBlank()) ? host : "unknown-host";
        }
    }

    private final ProbeTransport transport;
    private final MontoyaApi montoyaApi;

    private final Object schedulerLock = new Object();
    private final AtomicBoolean running = new AtomicBoolean(false);
    private volatile boolean stopRequested = false;
    private volatile boolean paused = false;
    private volatile int targetThreads = 10;
    private volatile int currentDelayMs = 0;
    private volatile long currentTimeoutMs = DEFAULT_TIMEOUT_MS;
    private volatile int currentRateLimitThreshold = DEFAULT_RATE_LIMIT_THRESHOLD;
    private volatile boolean currentStopOnFirstLikely = false;

    private volatile ThreadPoolExecutor workerPool;
    private volatile Thread coordinatorThread;
    private volatile List<HostBucket> currentActiveBuckets;
    private volatile int[] currentRoundRobinCursor;
    private volatile DiscoveryListener currentListener;
    private volatile int currentTotalTasks = 0;

    private final AtomicInteger activeWorkerLoops = new AtomicInteger(0);
    private final AtomicInteger completedTasks = new AtomicInteger(0);
    private final AtomicInteger actualRequestsSent = new AtomicInteger(0);
    private final AtomicInteger likelyCount = new AtomicInteger(0);
    private final AtomicInteger lowCount = new AtomicInteger(0);
    private final AtomicInteger filteredCount = new AtomicInteger(0);

    private final List<HiddenParamResult> discoveredResults =
            Collections.synchronizedList(new ArrayList<>());

    /**
     * Constructor production sử dụng trực tiếp Montoya API để gửi HTTP Request có timeout.
     */
    public HiddenParamMiner(MontoyaApi montoyaApi) {
        this.montoyaApi = Objects.requireNonNull(montoyaApi, "montoyaApi không được null");
        this.transport = createMontoyaTransport(montoyaApi);
    }

    /**
     * Constructor cho kiểm thử tự động (inject ProbeTransport giả lập hoặc localhost HttpServer).
     */
    public HiddenParamMiner(ProbeTransport transport) {
        this.montoyaApi = null;
        this.transport = Objects.requireNonNull(transport, "transport không được null");
    }

    /**
     * Tạo ProbeTransport production dùng MontoyaApi.http().sendRequest(request, RequestOptions).
     */
    public static ProbeTransport createMontoyaTransport(MontoyaApi api) {
        Objects.requireNonNull(api, "api không được null");
        return (request, timeoutMs) -> {
            if (request == null || Thread.currentThread().isInterrupted()) {
                return new ProbeResponse(-1, "", "", 0, request, null, true);
            }
            try {
                RequestOptions opts = RequestOptions.requestOptions()
                        .withResponseTimeout(Math.max(1000L, timeoutMs));
                HttpRequestResponse reqResp = api.http().sendRequest(request, opts);
                if (reqResp == null || !reqResp.hasResponse() || reqResp.response() == null) {
                    return new ProbeResponse(-1, "", "", 0, request, null, true);
                }
                HttpRequest actualReq = (reqResp.request() != null) ? reqResp.request() : request;
                HttpResponse resp = reqResp.response();
                String contentType = extractResponseContentType(resp);
                String bodyText = (resp.bodyToString() != null) ? resp.bodyToString() : "";
                ByteArray bodyBytes = resp.body();
                int len = (bodyBytes != null) ? bodyBytes.length() : bodyText.getBytes(StandardCharsets.UTF_8).length;
                return new ProbeResponse(resp.statusCode(), contentType, bodyText, len, actualReq, resp, false);
            } catch (Exception ex) {
                return new ProbeResponse(-1, "", "", 0, request, null, true);
            }
        };
    }

    public boolean isRunning() {
        return running.get();
    }

    public boolean isPaused() {
        return paused;
    }

    public List<HiddenParamResult> getDiscoveredResults() {
        synchronized (discoveredResults) {
            return List.copyOf(discoveredResults);
        }
    }

    public int getLikelyCount() {
        return likelyCount.get();
    }

    public int getLowCount() {
        return lowCount.get();
    }

    public int getFilteredCount() {
        return filteredCount.get();
    }

    public int getActualRequestsSent() {
        return actualRequestsSent.get();
    }

    private ProbeResponse sendProbe(HttpRequest request, long timeoutMs) {
        actualRequestsSent.incrementAndGet();
        return transport.send(request, timeoutMs);
    }

    /**
     * Khởi chạy phiên phát hiện tham số ẩn bất đồng bộ trên luồng Coordinator riêng.
     */
    public boolean startDiscovery(DiscoveryConfig config, DiscoveryListener listener) {
        Objects.requireNonNull(config, "config không được null");
        if (!running.compareAndSet(false, true)) {
            emitLog(listener, "[!] Đang có một phiên Hidden Param Discovery khác chạy! Vui lòng đợi xong hoặc bấm Stop.");
            return false;
        }

        stopRequested = false;
        paused = false;
        discoveredResults.clear();
        completedTasks.set(0);
        actualRequestsSent.set(0);
        likelyCount.set(0);
        lowCount.set(0);
        filteredCount.set(0);
        this.currentListener = (listener != null) ? listener : new DiscoveryListener() {};
        this.targetThreads = config.threads();
        this.currentDelayMs = config.delayMs();
        this.currentTimeoutMs = config.timeoutMs();
        this.currentRateLimitThreshold = config.rateLimitPauseThreshold();
        this.currentStopOnFirstLikely = config.stopEndpointOnFirstLikely();
        this.currentTotalTasks = 0;

        Thread coord = new Thread(() -> runCoordinator(config), "PT-ParamMiner-Coordinator");
        coord.setDaemon(true);
        this.coordinatorThread = coord;
        coord.start();
        return true;
    }

    private void runCoordinator(DiscoveryConfig config) {
        DiscoveryListener listener = this.currentListener;
        listener.onStateChanged(MinerState.RUNNING);

        try {
            emitLog(listener, "======================================================================");
            emitLog(listener, String.format(
                    "[*] BẮT ĐẦU HIDDEN PARAM DISCOVERY: %d endpoints | %d param names | URL=%s | BODY=%s | Probe='%s' | Batch=%d | StopOnFirst=%s | Threads=%d | Delay=%dms",
                    config.endpoints().size(),
                    config.paramNames().size(),
                    config.testUrlQuery(),
                    config.testPostBody(),
                    config.probeValue(),
                    config.batchSize(),
                    config.stopEndpointOnFirstLikely(),
                    config.threads(),
                    config.delayMs()
            ));

            if (config.endpoints().isEmpty() || config.paramNames().isEmpty()
                    || (!config.testUrlQuery() && !config.testPostBody())) {
                emitLog(listener, "[!] Thiếu Endpoint, Wordlist hoặc vị trí tham số (URL/BODY). Dừng phiên.");
                listener.onProgressUpdated(0, 1, 0, 0, 0, "Completed (0/0)");
                return;
            }

            // -----------------------------------------------------------------
            // BƯỚC 1: Thiết lập Dummy Baseline đơn lẻ + Batch Dummy (Auto-Shrink)
            // -----------------------------------------------------------------
            List<HttpParameterType> locations = new ArrayList<>(2);
            if (config.testUrlQuery()) {
                locations.add(HttpParameterType.URL);
            }
            if (config.testPostBody()) {
                locations.add(HttpParameterType.BODY);
            }

            Map<String, List<List<BatchTask>>> hostStreams = new LinkedHashMap<>();
            int totalCandidates = 0;
            int totalBatchTasks = 0;

            int epIndex = 0;
            int totalEndpoints = config.endpoints().size();
            for (EndpointTarget endpoint : config.endpoints()) {
                if (stopRequested || Thread.currentThread().isInterrupted()) {
                    break;
                }
                epIndex++;
                HttpRequest baseReq = endpoint.getBaseRequest();
                String host = endpoint.getHost();
                String cleanPath = HistoryCollector.extractCleanPath(baseReq);
                String epLabel = baseReq.method() + " " + cleanPath;

                listener.onProgressUpdated(
                        0,
                        1,
                        0,
                        0,
                        0,
                        String.format("Dummy Baseline (%d/%d): %s %s", epIndex, totalEndpoints, host, epLabel)
                );

                boolean anyLocationEstablished = false;
                boolean anyUnreachable = false;
                List<String> skippedLocations = new ArrayList<>();

                for (HttpParameterType loc : locations) {
                    if (stopRequested || Thread.currentThread().isInterrupted()) {
                        break;
                    }

                    if (loc == HttpParameterType.BODY && !isBodyDiscoveryEligible(baseReq)) {
                        String skipMsg = String.format(
                                "[*] Bỏ qua POST Body discovery cho [%s | %s]: method=%s hoặc Content-Type không phải x-www-form-urlencoded.",
                                host, epLabel, baseReq.method()
                        );
                        emitLog(listener, skipMsg);
                        skippedLocations.add("BODY skipped");
                        continue;
                    }

                    DummyBaseline singleDummy = captureDummyBaseline(endpoint, loc, config.probeValue(), config.timeoutMs());
                    if (stopRequested || Thread.currentThread().isInterrupted()) {
                        break;
                    }

                    if (singleDummy == null) {
                        anyUnreachable = true;
                        emitLog(listener, String.format(
                                "[-] UNREACHABLE [%s | %s | %s]: Cả 2 Dummy Baseline đều lỗi/timeout -> Bỏ qua.",
                                host, epLabel, loc.name()
                        ));
                        continue;
                    }

                    anyLocationEstablished = true;
                    Set<String> existingParams = collectExistingParamNames(endpoint, loc);
                    List<String> candidates = new ArrayList<>();
                    for (String candidateName : config.paramNames()) {
                        if (candidateName == null || candidateName.isBlank()) {
                            continue;
                        }
                        if (existingParams.contains(candidateName)) {
                            continue;
                        }
                        candidates.add(candidateName);
                    }

                    int effectiveBatchSize = 1;
                    DummyBaseline batchDummy = null;
                    if (config.batchSize() > 1 && candidates.size() > 1) {
                        BatchBaselineResult batchRes = captureBatchDummyWithAutoShrink(
                                endpoint, loc, config.probeValue(), config.timeoutMs(),
                                config.batchSize(), singleDummy, host, epLabel, listener
                        );
                        if (stopRequested || Thread.currentThread().isInterrupted()) {
                            break;
                        }
                        effectiveBatchSize = batchRes.effectiveBatchSize();
                        batchDummy = batchRes.batchDummy();
                    }

                    emitLog(listener, String.format(
                            "[+] Dummy Baseline OK [%s | %s | %s]: Status=%d/%d | %s | AvgLen=%.0fB (Δ=%dB, ΔL=%d, ΔW=%d) | Batch=%d%s",
                            host,
                            epLabel,
                            loc.name(),
                            singleDummy.statusA(),
                            singleDummy.statusB(),
                            singleDummy.isStaticDummy() ? "STATIC" : "DYNAMIC",
                            singleDummy.avgDummyLen(),
                            singleDummy.dynamicLenDelta(),
                            singleDummy.dynamicLineDelta(),
                            singleDummy.dynamicWordDelta(),
                            effectiveBatchSize,
                            (batchDummy != null)
                                    ? String.format(" (%s, ReflectName=%s)", batchDummy.isStaticDummy() ? "STATIC" : "DYNAMIC", batchDummy.reflectsParamName())
                                    : ""
                    ));

                    if (!candidates.isEmpty()) {
                        TargetContext ctx = new TargetContext(
                                endpoint,
                                loc,
                                host,
                                epLabel,
                                config.probeValue(),
                                singleDummy,
                                effectiveBatchSize,
                                batchDummy,
                                existingParams
                        );

                        List<BatchTask> stream = new ArrayList<>();
                        for (int idx = 0; idx < candidates.size(); idx += effectiveBatchSize) {
                            int end = Math.min(candidates.size(), idx + effectiveBatchSize);
                            List<String> chunk = List.copyOf(candidates.subList(idx, end));
                            stream.add(new BatchTask(ctx, chunk));
                        }

                        hostStreams.computeIfAbsent(host, ignored -> new ArrayList<>()).add(stream);
                        totalCandidates += candidates.size();
                        totalBatchTasks += stream.size();
                    }
                }

                if (anyLocationEstablished) {
                    listener.onEndpointStatusUpdated(endpoint, "READY");
                } else if (anyUnreachable) {
                    listener.onEndpointStatusUpdated(endpoint, "UNREACHABLE");
                } else if (!skippedLocations.isEmpty()) {
                    listener.onEndpointStatusUpdated(endpoint, "SKIPPED");
                }
            }

            if (stopRequested) {
                emitLog(listener, "[!] Đã dừng Hidden Param Discovery trong giai đoạn lấy Dummy Baseline.");
                listener.onProgressUpdated(0, 1, 0, 0, 0, "Stopped");
                return;
            }

            if (totalCandidates == 0 || hostStreams.isEmpty()) {
                emitLog(listener, "[*] Không còn cặp (Endpoint, Param) hợp lệ nào để rà soát.");
                listener.onProgressUpdated(1, 1, 0, 0, 0, "Completed (0/0)");
                return;
            }

            // Đóng gói xoay vòng từng cặp (Endpoint, Location) vào HostBucket
            List<HostBucket> activeBuckets = new ArrayList<>();
            for (Map.Entry<String, List<List<BatchTask>>> entry : hostStreams.entrySet()) {
                List<List<BatchTask>> streams = entry.getValue();
                HostBucket bucket = new HostBucket(entry.getKey());
                int maxDepth = 0;
                for (List<BatchTask> s : streams) {
                    if (s.size() > maxDepth) {
                        maxDepth = s.size();
                    }
                }
                for (int i = 0; i < maxDepth; i++) {
                    for (List<BatchTask> s : streams) {
                        if (i < s.size()) {
                            bucket.queue.addLast(s.get(i));
                        }
                    }
                }
                if (!bucket.queue.isEmpty()) {
                    activeBuckets.add(bucket);
                }
            }

            // -----------------------------------------------------------------
            // BƯỚC 2 & 3: Thực thi đa luồng Sàng lọc Lớp 1 (Batch/Binary) + Kiểm chứng Lớp 2
            // -----------------------------------------------------------------
            int effectiveThreads = Math.min(config.threads(), Math.max(1, totalBatchTasks));
            this.targetThreads = effectiveThreads;
            this.currentDelayMs = config.delayMs();
            this.currentTotalTasks = totalCandidates;
            this.currentActiveBuckets = activeBuckets;
            this.currentRoundRobinCursor = new int[]{0};
            this.activeWorkerLoops.set(0);

            AtomicInteger workerIdx = new AtomicInteger(1);
            ThreadFactory threadFactory = runnable -> {
                Thread t = new Thread(runnable, "PT-Miner-" + workerIdx.getAndIncrement());
                t.setDaemon(true);
                return t;
            };

            ThreadPoolExecutor pool = new ThreadPoolExecutor(
                    effectiveThreads,
                    effectiveThreads,
                    60L,
                    TimeUnit.SECONDS,
                    new LinkedBlockingQueue<>(),
                    threadFactory
            );
            this.workerPool = pool;

            emitLog(listener, String.format(
                    "[*] Bắt đầu rà soát %,d ứng viên (%,d lô ban đầu) trên %d host (%d workers, delay=%dms)...",
                    totalCandidates, totalBatchTasks, activeBuckets.size(), effectiveThreads, config.delayMs()
            ));
            listener.onProgressUpdated(0, totalCandidates, 0, 0, 0,
                    String.format("Running: 0 / %,d (0%%) | Reqs: %,d | Workers: %d",
                            totalCandidates, actualRequestsSent.get(), effectiveThreads));

            final int finalTotalCandidates = totalCandidates;
            for (int w = 0; w < effectiveThreads; w++) {
                activeWorkerLoops.incrementAndGet();
                try {
                    pool.submit(() -> runWorkerLoop(finalTotalCandidates));
                } catch (RejectedExecutionException rex) {
                    activeWorkerLoops.decrementAndGet();
                    break;
                }
            }

            synchronized (schedulerLock) {
                while (!stopRequested && (hasInFlightOrQueueWorkLocked(activeBuckets) || activeWorkerLoops.get() > 0)) {
                    schedulerLock.wait(250L);
                }
            }

            pool.shutdown();
            if (stopRequested) {
                pool.shutdownNow();
            }
            if (!pool.awaitTermination(2, TimeUnit.SECONDS)) {
                pool.shutdownNow();
            }

            int done = completedTasks.get();
            int reqs = actualRequestsSent.get();
            int likely = likelyCount.get();
            int low = lowCount.get();
            int filtered = filteredCount.get();
            double savedPct = (done > 0) ? Math.max(0.0, ((done - reqs) * 100.0) / done) : 0.0;

            String finalStatus = stopRequested
                    ? String.format(Locale.US,
                            "Stopped: %,d/%,d params with %,d HTTP requests | LIKELY=%d | LOW=%d | Filtered=%,d",
                            done, totalCandidates, reqs, likely, low, filtered)
                    : String.format(Locale.US,
                            "Checked %,d params with %,d HTTP requests (saved %.1f%%) | LIKELY=%d | LOW=%d | Filtered=%,d",
                            done, reqs, savedPct, likely, low, filtered);
            listener.onProgressUpdated(done, totalCandidates, likely, low, filtered, finalStatus);
            emitLog(listener, String.format(Locale.US,
                    "[+] KẾT THÚC HIDDEN PARAM DISCOVERY (%s): Checked %,d/%,d params with %,d HTTP requests (saved %.1f%%) | LIKELY=%d | LOW=%d | Filtered=%,d",
                    stopRequested ? "STOPPED" : "COMPLETED",
                    done, totalCandidates, reqs, savedPct, likely, low, filtered
            ));
            emitLog(listener, "======================================================================");
        } catch (InterruptedException ie) {
            Thread.currentThread().interrupt();
            emitLog(listener, "[!] Luồng Hidden Param Discovery bị ngắt.");
        } catch (Exception ex) {
            emitLog(listener, "[-] Lỗi trong quá trình Hidden Param Discovery: " + ex.getMessage());
        } finally {
            boolean wasStopped = this.stopRequested;
            this.paused = false;
            synchronized (schedulerLock) {
                schedulerLock.notifyAll();
            }
            ThreadPoolExecutor pool = this.workerPool;
            if (pool != null && !pool.isShutdown()) {
                pool.shutdownNow();
            }
            this.workerPool = null;
            this.currentActiveBuckets = null;
            this.currentRoundRobinCursor = null;
            this.activeWorkerLoops.set(0);
            this.coordinatorThread = null;
            running.set(false);
            listener.onStateChanged(MinerState.IDLE);
            listener.onFinished(wasStopped, likelyCount.get(), lowCount.get(), filteredCount.get());
        }
    }

    private void runWorkerLoop(int totalCandidates) {
        boolean decrementedInPoll = false;
        try {
            while (!stopRequested && !Thread.currentThread().isInterrupted()) {
                DispatchedTask dispatched = pollNextTask();
                if (dispatched == null) {
                    decrementedInPoll = true;
                    break;
                }

                try {
                    processBatchTask(dispatched.bucket(), dispatched.task(), totalCandidates);
                } finally {
                    synchronized (schedulerLock) {
                        dispatched.bucket().inFlight = Math.max(0, dispatched.bucket().inFlight - 1);
                        schedulerLock.notifyAll();
                    }
                }
            }
        } finally {
            synchronized (schedulerLock) {
                if (!decrementedInPoll) {
                    activeWorkerLoops.decrementAndGet();
                }
                schedulerLock.notifyAll();
            }
        }
    }

    private DispatchedTask pollNextTask() {
        synchronized (schedulerLock) {
            List<HostBucket> buckets = this.currentActiveBuckets;
            int[] cursorRef = this.currentRoundRobinCursor;
            if (buckets == null || buckets.isEmpty() || cursorRef == null) {
                activeWorkerLoops.decrementAndGet();
                schedulerLock.notifyAll();
                return null;
            }

            int size = buckets.size();
            while (!stopRequested && !Thread.currentThread().isInterrupted()) {
                if (paused) {
                    try {
                        schedulerLock.wait(200L);
                    } catch (InterruptedException ie) {
                        Thread.currentThread().interrupt();
                        activeWorkerLoops.decrementAndGet();
                        schedulerLock.notifyAll();
                        return null;
                    }
                    continue;
                }

                if (activeWorkerLoops.get() > targetThreads) {
                    activeWorkerLoops.decrementAndGet();
                    schedulerLock.notifyAll();
                    return null;
                }

                boolean anyPending = false;
                HostBucket bestBucket = null;
                int bestIdx = -1;
                long minWaitMs = Long.MAX_VALUE;
                long now = System.currentTimeMillis();

                int startCursor = cursorRef[0];
                for (int offset = 0; offset < size; offset++) {
                    int idx = (startCursor + offset) % size;
                    HostBucket bucket = buckets.get(idx);
                    if (bucket.queue.isEmpty()) {
                        continue;
                    }
                    anyPending = true;
                    if (now >= bucket.nextAllowedAtMs) {
                        if (bestBucket == null || bucket.inFlight < bestBucket.inFlight) {
                            bestBucket = bucket;
                            bestIdx = idx;
                        }
                    } else {
                        long waitNeeded = bucket.nextAllowedAtMs - now;
                        if (waitNeeded < minWaitMs) {
                            minWaitMs = waitNeeded;
                        }
                    }
                }

                if (bestBucket != null) {
                    BatchTask task = bestBucket.queue.pollFirst();
                    if (task != null) {
                        bestBucket.inFlight++;
                        int delay = this.currentDelayMs;
                        if (delay > 0) {
                            bestBucket.nextAllowedAtMs = now + delay;
                        }
                        cursorRef[0] = (bestIdx + 1) % size;
                        return new DispatchedTask(bestBucket, task);
                    }
                }

                if (!anyPending) {
                    activeWorkerLoops.decrementAndGet();
                    schedulerLock.notifyAll();
                    return null;
                }

                long waitMs = Math.min(200L, Math.max(1L, minWaitMs));
                try {
                    schedulerLock.wait(waitMs);
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                    activeWorkerLoops.decrementAndGet();
                    schedulerLock.notifyAll();
                    return null;
                }
            }

            activeWorkerLoops.decrementAndGet();
            schedulerLock.notifyAll();
            return null;
        }
    }

    /**
     * Tôn trọng trạng thái Pause/Stop và giãn nhịp per-host giữa các bước đệ quy chia đôi.
     */
    private boolean waitForSubRequestSlot(HostBucket bucket) {
        synchronized (schedulerLock) {
            while (!stopRequested && !Thread.currentThread().isInterrupted()) {
                if (paused) {
                    try {
                        schedulerLock.wait(200L);
                    } catch (InterruptedException ie) {
                        Thread.currentThread().interrupt();
                        return false;
                    }
                    continue;
                }
                int delay = this.currentDelayMs;
                if (delay <= 0) {
                    return true;
                }
                long now = System.currentTimeMillis();
                if (now >= bucket.nextAllowedAtMs) {
                    bucket.nextAllowedAtMs = now + delay;
                    return true;
                }
                long waitMs = Math.min(200L, Math.max(1L, bucket.nextAllowedAtMs - now));
                try {
                    schedulerLock.wait(waitMs);
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                    return false;
                }
            }
            return false;
        }
    }

    private void processBatchTask(HostBucket bucket, BatchTask task, int totalCandidates) {
        if (stopRequested || Thread.currentThread().isInterrupted()) {
            return;
        }

        TargetContext ctx = task.context();
        List<String> chunk = task.candidates();
        if (chunk == null || chunk.isEmpty()) {
            return;
        }

        if (skipIfContextHalted(ctx, chunk.size(), totalCandidates)) {
            return;
        }

        if (ctx.effectiveBatchSize <= 1 || ctx.batchDummy == null || chunk.size() == 1) {
            for (int i = 0; i < chunk.size(); i++) {
                if (stopRequested || Thread.currentThread().isInterrupted()) {
                    return;
                }
                if (skipIfContextHalted(ctx, chunk.size() - i, totalCandidates)) {
                    return;
                }
                processSingleCandidate(bucket, ctx, chunk.get(i), totalCandidates);
            }
            return;
        }

        investigateChunk(bucket, ctx, chunk, totalCandidates, false);
    }

    /**
     * Kiểm tra 1 lô ứng viên (cỡ m <= effectiveBatchSize) có đệm đủ cỡ effectiveBatchSize.
     * - Nếu không khác batchDummy -> loại cả m ứng viên chỉ với 1 request.
     * - Nếu khác batchDummy -> chia đôi nhị phân để tìm đủ mọi tham số ẩn bên trong.
     */
    private void investigateChunk(HostBucket bucket,
                                  TargetContext ctx,
                                  List<String> chunk,
                                  int totalCandidates,
                                  boolean waitBeforeSend) {
        if (stopRequested || Thread.currentThread().isInterrupted() || chunk.isEmpty()) {
            return;
        }
        if (skipIfContextHalted(ctx, chunk.size(), totalCandidates)) {
            return;
        }
        if (chunk.size() == 1) {
            if (waitBeforeSend && !waitForSubRequestSlot(bucket)) {
                return;
            }
            if (skipIfContextHalted(ctx, 1, totalCandidates)) {
                return;
            }
            processSingleCandidate(bucket, ctx, chunk.get(0), totalCandidates);
            return;
        }

        if (waitBeforeSend && !waitForSubRequestSlot(bucket)) {
            return;
        }
        if (skipIfContextHalted(ctx, chunk.size(), totalCandidates)) {
            return;
        }

        BatchProbeEval eval = evaluateBatchChunk(bucket, ctx, chunk, totalCandidates);
        if (eval.terminalHandled() || stopRequested || Thread.currentThread().isInterrupted()) {
            return;
        }
        if (skipIfContextHalted(ctx, chunk.size(), totalCandidates)) {
            return;
        }

        if (!eval.diff().different()) {
            filteredCount.addAndGet(chunk.size());
            reportProgress(this.currentListener, completedTasks.addAndGet(chunk.size()), totalCandidates);
            return;
        }

        splitAndInvestigate(bucket, ctx, chunk, totalCandidates);
    }

    /**
     * Chia đôi nhị phân 1 lô đã biết có khác biệt với batchDummy (chunk.size() >= 2).
     * Tích hợp chống bùng nổ drift: khi cả 2 nửa đều khác batchDummy, kiểm chứng bằng 1 phát freshBatchDummy
     * cỡ effectiveBatchSize trước khi đệ quy sâu hơn.
     */
    private void splitAndInvestigate(HostBucket bucket,
                                     TargetContext ctx,
                                     List<String> chunk,
                                     int totalCandidates) {
        if (stopRequested || Thread.currentThread().isInterrupted() || chunk.isEmpty()) {
            return;
        }
        if (skipIfContextHalted(ctx, chunk.size(), totalCandidates)) {
            return;
        }

        int mid = chunk.size() / 2;
        List<String> left = chunk.subList(0, mid);
        List<String> right = chunk.subList(mid, chunk.size());

        // Trường hợp kích thước 2 hoặc 3: ít nhất nửa trái chỉ còn 1 lá -> kiểm chứng lá sạch ngay
        if (left.size() == 1) {
            if (waitForSubRequestSlot(bucket)) {
                if (!skipIfContextHalted(ctx, 1, totalCandidates)) {
                    processSingleCandidate(bucket, ctx, left.get(0), totalCandidates);
                }
            }
            if (stopRequested || Thread.currentThread().isInterrupted()) {
                return;
            }
            if (right.size() == 1) {
                if (waitForSubRequestSlot(bucket)) {
                    if (!skipIfContextHalted(ctx, 1, totalCandidates)) {
                        processSingleCandidate(bucket, ctx, right.get(0), totalCandidates);
                    }
                }
            } else {
                investigateChunk(bucket, ctx, right, totalCandidates, true);
            }
            return;
        }

        // Cả 2 nửa đều có kích thước >= 2: thăm dò song song từng nửa để kiểm soát bùng nổ drift
        if (!waitForSubRequestSlot(bucket)) {
            return;
        }
        if (skipIfContextHalted(ctx, chunk.size(), totalCandidates)) {
            return;
        }
        BatchProbeEval leftEval = evaluateBatchChunk(bucket, ctx, left, totalCandidates);
        if (stopRequested || Thread.currentThread().isInterrupted()) {
            return;
        }
        if (isContextHalted(ctx)) {
            int remaining = (leftEval.terminalHandled() ? 0 : left.size()) + right.size();
            skipIfContextHalted(ctx, remaining, totalCandidates);
            return;
        }

        if (!waitForSubRequestSlot(bucket)) {
            return;
        }
        if (isContextHalted(ctx)) {
            int remaining = (leftEval.terminalHandled() ? 0 : left.size()) + right.size();
            skipIfContextHalted(ctx, remaining, totalCandidates);
            return;
        }
        BatchProbeEval rightEval = evaluateBatchChunk(bucket, ctx, right, totalCandidates);
        if (stopRequested || Thread.currentThread().isInterrupted()) {
            return;
        }
        if (isContextHalted(ctx)) {
            int remaining = (leftEval.terminalHandled() ? 0 : left.size())
                    + (rightEval.terminalHandled() ? 0 : right.size());
            skipIfContextHalted(ctx, remaining, totalCandidates);
            return;
        }

        DiscoveryListener listener = this.currentListener;
        boolean leftResolved = leftEval.terminalHandled();
        boolean rightResolved = rightEval.terminalHandled();

        if (!leftResolved && !leftEval.diff().different()) {
            filteredCount.addAndGet(left.size());
            reportProgress(listener, completedTasks.addAndGet(left.size()), totalCandidates);
            leftResolved = true;
        }
        if (!rightResolved && !rightEval.diff().different()) {
            filteredCount.addAndGet(right.size());
            reportProgress(listener, completedTasks.addAndGet(right.size()), totalCandidates);
            rightResolved = true;
        }

        // Chống bùng nổ khi cả 2 nửa đều khác batchDummy: bắn 1 phát freshBatchDummy (cỡ effectiveBatchSize)
        if (!leftResolved && !rightResolved) {
            if (!waitForSubRequestSlot(bucket)) {
                return;
            }
            if (skipIfContextHalted(ctx, left.size() + right.size(), totalCandidates)) {
                return;
            }

            int randBc = 100000 + ThreadLocalRandom.current().nextInt(900000);
            Map<String, String> freshBatchMap = buildDummyBatchParams(
                    "pt_dummy_bc_" + randBc + "_", ctx.effectiveBatchSize, ctx.probeValue);
            HttpRequest freshBatchReq = RequestMutator.attachParametersBatch(
                    ctx.endpoint.getBaseRequest(), ctx.paramType, freshBatchMap, null);
            ProbeResponse freshBatchResp = sendProbe(freshBatchReq, currentTimeoutMs);
            if (stopRequested || Thread.currentThread().isInterrupted()) {
                return;
            }

            if (freshBatchResp != null && freshBatchResp.isValid()
                    && isRateLimitStatus(freshBatchResp.statusCode(), ctx.singleDummy)) {
                handleRateLimitHit(bucket, freshBatchResp.statusCode(), listener);
                int both = left.size() + right.size();
                filteredCount.addAndGet(both);
                reportProgress(listener, completedTasks.addAndGet(both), totalCandidates);
                return;
            }

            if (recordEndpointHealthResult(bucket, ctx, freshBatchResp, listener, totalCandidates)) {
                skipIfContextHalted(ctx, left.size() + right.size(), totalCandidates);
                return;
            }

            if (freshBatchResp != null && freshBatchResp.isValid()) {
                resetRateLimitCounter(bucket);
                List<String> freshNames = new ArrayList<>(freshBatchMap.keySet());
                DiffOutcome leftVsFresh = compareBatchAgainstFreshDummy(
                        ctx.batchDummy, freshBatchResp, freshNames,
                        leftEval.resp(), leftEval.sentNames(), ctx.probeValue);
                DiffOutcome rightVsFresh = compareBatchAgainstFreshDummy(
                        ctx.batchDummy, freshBatchResp, freshNames,
                        rightEval.resp(), rightEval.sentNames(), ctx.probeValue);

                if (!leftVsFresh.different()) {
                    filteredCount.addAndGet(left.size());
                    reportProgress(listener, completedTasks.addAndGet(left.size()), totalCandidates);
                    leftResolved = true;
                }
                if (!rightVsFresh.different()) {
                    filteredCount.addAndGet(right.size());
                    reportProgress(listener, completedTasks.addAndGet(right.size()), totalCandidates);
                    rightResolved = true;
                }
            }
        }

        if (!leftResolved) {
            if (!skipIfContextHalted(ctx, left.size(), totalCandidates)) {
                splitAndInvestigate(bucket, ctx, left, totalCandidates);
            }
        }
        if (stopRequested || Thread.currentThread().isInterrupted()) {
            return;
        }
        if (!rightResolved) {
            if (!skipIfContextHalted(ctx, right.size(), totalCandidates)) {
                splitAndInvestigate(bucket, ctx, right, totalCandidates);
            }
        }
    }

    /**
     * Gửi đúng 1 HTTP Request cho lô ứng viên (có đệm pt_pad_* đủ effectiveBatchSize)
     * và đối chiếu với batchDummy (chặn trùng bản thô trước khi scrub).
     */
    private BatchProbeEval evaluateBatchChunk(HostBucket bucket,
                                              TargetContext ctx,
                                              List<String> chunk,
                                              int totalCandidates) {
        DiscoveryListener listener = this.currentListener;
        Map<String, String> batchParams = buildPaddedBatchParams(
                chunk, ctx.effectiveBatchSize, ctx.probeValue, ctx.existingParams);
        List<String> sentNames = new ArrayList<>(batchParams.keySet());

        HttpRequest batchReq = RequestMutator.attachParametersBatch(
                ctx.endpoint.getBaseRequest(), ctx.paramType, batchParams, null);
        ProbeResponse resp = sendProbe(batchReq, currentTimeoutMs);
        if (stopRequested || Thread.currentThread().isInterrupted()) {
            return new BatchProbeEval(resp, sentNames, new DiffOutcome(false, "", 0), true);
        }

        // Bảo vệ Rate-Limit 429/503: KHÔNG đánh nhầm thành LIKELY và không tách lô
        if (resp != null && resp.isValid() && isRateLimitStatus(resp.statusCode(), ctx.singleDummy)) {
            handleRateLimitHit(bucket, resp.statusCode(), listener);
            filteredCount.addAndGet(chunk.size());
            reportProgress(listener, completedTasks.addAndGet(chunk.size()), totalCandidates);
            return new BatchProbeEval(resp, sentNames, new DiffOutcome(false, "", 0), true);
        }

        // Endpoint Dead Guard: ghi nhận 5xx / timeout liên tiếp
        boolean becameDead = recordEndpointHealthResult(bucket, ctx, resp, listener, totalCandidates);
        if (becameDead) {
            skipIfContextHalted(ctx, chunk.size(), totalCandidates);
            return new BatchProbeEval(resp, sentNames, new DiffOutcome(false, "", 0), true);
        }

        if (resp == null || !resp.isValid()) {
            filteredCount.addAndGet(chunk.size());
            reportProgress(listener, completedTasks.addAndGet(chunk.size()), totalCandidates);
            return new BatchProbeEval(resp, sentNames, new DiffOutcome(false, "", 0), true);
        }

        resetRateLimitCounter(bucket);

        // Chặn trùng bản thô trước khi scrub (bảo toàn 100% cơ chế chống FP)
        if (matchesRawBaseline(ctx.batchDummy, resp)) {
            return new BatchProbeEval(resp, sentNames, new DiffOutcome(false, "", 0), false);
        }

        String scrubbed = scrubBatchParamsAndValue(
                resp.bodyText(),
                sentNames,
                ctx.probeValue,
                ctx.batchDummy.reflectsParamName(),
                ctx.batchDummy.reflectsProbeValue(),
                ctx.batchDummy.rawBodyA()
        );
        DiffOutcome diff = detectDifference(ctx.batchDummy, resp, scrubbed);
        return new BatchProbeEval(resp, sentNames, diff, false);
    }

    /**
     * Kiểm chứng đơn lẻ 1 tham số ứng viên (Lớp 1 so với singleDummy + Lớp 2 so với Fresh Dummy C 1-param),
     * tạo HiddenParamResult sạch sẽ với request/response chỉ chứa đúng 1 tham số đó.
     */
    private void processSingleCandidate(HostBucket bucket,
                                        TargetContext ctx,
                                        String paramName,
                                        int totalCandidates) {
        if (stopRequested || Thread.currentThread().isInterrupted()) {
            return;
        }
        if (skipIfContextHalted(ctx, 1, totalCandidates)) {
            return;
        }

        DiscoveryListener listener = this.currentListener;
        DummyBaseline dummy = ctx.singleDummy;
        EndpointTarget endpoint = ctx.endpoint;
        HttpRequest baseReq = endpoint.getBaseRequest();
        HttpParameterType paramType = ctx.paramType;
        String probeVal1 = ctx.probeValue;

        // Bước 2: Gửi probe 1 (Lớp 1 - 1 tham số sạch)
        HttpRequest probeReq1 = RequestMutator.mutateParameter(
                baseReq,
                new TargetParameter(paramName, probeVal1, paramType),
                probeVal1
        );
        ProbeResponse resp1 = sendProbe(probeReq1, currentTimeoutMs);
        if (stopRequested) {
            return;
        }

        // Bảo vệ Rate-Limit 429/503: KHÔNG đánh nhầm thành LIKELY
        if (resp1 != null && resp1.isValid() && isRateLimitStatus(resp1.statusCode(), dummy)) {
            handleRateLimitHit(bucket, resp1.statusCode(), listener);
            filteredCount.incrementAndGet();
            reportProgress(listener, completedTasks.incrementAndGet(), totalCandidates);
            return;
        }

        // Endpoint Dead Guard: ghi nhận 5xx / timeout liên tiếp
        if (recordEndpointHealthResult(bucket, ctx, resp1, listener, totalCandidates)) {
            skipIfContextHalted(ctx, 1, totalCandidates);
            return;
        }

        if (resp1 == null || !resp1.isValid()) {
            filteredCount.incrementAndGet();
            reportProgress(listener, completedTasks.incrementAndGet(), totalCandidates);
            return;
        }

        resetRateLimitCounter(bucket);

        // Short-circuit 2.2: Chặn ngay nếu phản hồi thô giống y hệt Dummy A hoặc Dummy B (không chạy scrub)
        if (matchesRawBaseline(dummy, resp1)) {
            filteredCount.incrementAndGet();
            reportProgress(listener, completedTasks.incrementAndGet(), totalCandidates);
            return;
        }

        String scrubbed1 = scrubParamAndValue(
                resp1.bodyText(),
                paramName,
                probeVal1,
                dummy.reflectsParamName(),
                dummy.reflectsProbeValue(),
                dummy.rawBodyA()
        );
        DiffOutcome diff1 = detectDifference(dummy, resp1, scrubbed1);

        if (!diff1.different()) {
            filteredCount.incrementAndGet();
            reportProgress(listener, completedTasks.incrementAndGet(), totalCandidates);
            return;
        }

        // Bước 3: Kiểm chứng lại (Lớp 2 - PBI-005) với cặp verifyProbe + Fresh Dummy C sử dụng giá trị khác
        String probeVal2 = probeVal1 + "_v2";
        HttpRequest probeReq2 = RequestMutator.mutateParameter(
                baseReq,
                new TargetParameter(paramName, probeVal2, paramType),
                probeVal2
        );
        ProbeResponse resp2 = sendProbe(probeReq2, currentTimeoutMs);
        if (stopRequested) {
            return;
        }

        HiddenParamResult.Confidence confidence;
        String finalReason;

        if (resp2 != null && resp2.isValid() && isRateLimitStatus(resp2.statusCode(), dummy)) {
            handleRateLimitHit(bucket, resp2.statusCode(), listener);
            filteredCount.incrementAndGet();
            reportProgress(listener, completedTasks.incrementAndGet(), totalCandidates);
            return;
        }

        if (recordEndpointHealthResult(bucket, ctx, resp2, listener, totalCandidates)) {
            skipIfContextHalted(ctx, 1, totalCandidates);
            return;
        }

        if (resp2 == null || !resp2.isValid()) {
            confidence = HiddenParamResult.Confidence.LOW;
            finalReason = "Unstable on re-verify (no response)";
        } else {
            int randC = 100000 + ThreadLocalRandom.current().nextInt(900000);
            String dummyNameC = "pt_dummy_c_" + randC;
            HttpRequest freshDummyReq = RequestMutator.mutateParameter(
                    baseReq,
                    new TargetParameter(dummyNameC, probeVal2, paramType),
                    probeVal2
            );
            ProbeResponse freshDummy = sendProbe(freshDummyReq, currentTimeoutMs);
            if (stopRequested) {
                return;
            }

            if (freshDummy != null && freshDummy.isValid() && isRateLimitStatus(freshDummy.statusCode(), dummy)) {
                handleRateLimitHit(bucket, freshDummy.statusCode(), listener);
                filteredCount.incrementAndGet();
                reportProgress(listener, completedTasks.incrementAndGet(), totalCandidates);
                return;
            }

            if (recordEndpointHealthResult(bucket, ctx, freshDummy, listener, totalCandidates)) {
                skipIfContextHalted(ctx, 1, totalCandidates);
                return;
            }

            resetRateLimitCounter(bucket);

            if (freshDummy == null || !freshDummy.isValid()) {
                boolean matchesOriginal = matchesRawBaseline(dummy, resp2);
                if (!matchesOriginal) {
                    String scrubbed2Fallback = scrubParamAndValue(
                            resp2.bodyText(),
                            paramName,
                            probeVal2,
                            dummy.reflectsParamName(),
                            dummy.reflectsProbeValue(),
                            dummy.rawBodyA()
                    );
                    matchesOriginal = !detectDifference(dummy, resp2, scrubbed2Fallback).different();
                }
                confidence = HiddenParamResult.Confidence.LOW;
                finalReason = matchesOriginal
                        ? "Unstable on re-verify"
                        : "Unstable on re-verify (fresh dummy unavailable)";
            } else {
                // Đối chiếu trực tiếp verifyProbe với Fresh Dummy C (áp dụng chặn trùng bản thô trước khi scrub)
                DiffOutcome diffVsFresh;
                if (matchesRawResponse(resp2, freshDummy)) {
                    diffVsFresh = new DiffOutcome(false, "", 0);
                } else {
                    String freshRawBody = freshDummy.bodyText();
                    boolean freshReflectsName = containsTokenOrUrlEncoded(freshRawBody, dummyNameC);
                    boolean freshReflectsVal = containsTokenOrUrlEncoded(freshRawBody, probeVal2);
                    String scrubbedFresh = scrubParamAndValue(
                            freshRawBody,
                            dummyNameC,
                            probeVal2,
                            freshReflectsName,
                            freshReflectsVal,
                            null
                    );
                    String scrubbedVerifyForFresh = scrubParamAndValue(
                            resp2.bodyText(),
                            paramName,
                            probeVal2,
                            freshReflectsName,
                            freshReflectsVal,
                            freshRawBody
                    );
                    diffVsFresh = detectDifferenceAgainstFreshDummy(
                            dummy,
                            freshDummy,
                            scrubbedFresh,
                            resp2,
                            scrubbedVerifyForFresh
                    );
                }

                // Kiểm tra bản thân Fresh Dummy C có trôi nội dung (drift) so với mốc Dummy ban đầu hay không
                boolean freshDrifted;
                if (matchesRawBaseline(dummy, freshDummy)) {
                    freshDrifted = false;
                } else {
                    String scrubbedFreshForDummy = scrubParamAndValue(
                            freshDummy.bodyText(),
                            dummyNameC,
                            probeVal2,
                            dummy.reflectsParamName(),
                            dummy.reflectsProbeValue(),
                            dummy.rawBodyA()
                    );
                    freshDrifted = detectDifference(dummy, freshDummy, scrubbedFreshForDummy).different();
                }

                if (!diffVsFresh.different()) {
                    if (freshDrifted) {
                        // Khác biệt ở Lớp 1 chỉ do trang tự đổi nội dung theo thời gian/trạng thái (drift) -> loại bỏ hoàn toàn
                        filteredCount.incrementAndGet();
                        reportProgress(listener, completedTasks.incrementAndGet(), totalCandidates);
                        return;
                    }
                    // Mốc Fresh Dummy không đổi nhưng ứng viên không lặp lại được bất thường -> chập chờn (LOW)
                    confidence = HiddenParamResult.Confidence.LOW;
                    finalReason = "Unstable on re-verify";
                } else {
                    DiffOutcome diffVsOriginal;
                    if (matchesRawBaseline(dummy, resp2)) {
                        diffVsOriginal = new DiffOutcome(false, "", 0);
                    } else {
                        String scrubbed2 = scrubParamAndValue(
                                resp2.bodyText(),
                                paramName,
                                probeVal2,
                                dummy.reflectsParamName(),
                                dummy.reflectsProbeValue(),
                                dummy.rawBodyA()
                        );
                        diffVsOriginal = detectDifference(dummy, resp2, scrubbed2);
                    }

                    if (diffVsOriginal.different()) {
                        if (resp1.statusCode() != resp2.statusCode()) {
                            confidence = HiddenParamResult.Confidence.LOW;
                            finalReason = "Unstable on re-verify (inconsistent status)";
                        } else {
                            confidence = HiddenParamResult.Confidence.LIKELY;
                            finalReason = diff1.reason() + " (verified)";
                        }
                    } else {
                        confidence = HiddenParamResult.Confidence.LOW;
                        finalReason = "Unstable on re-verify";
                    }
                }
            }
        }

        // Nếu đang bật Stop-on-first-LIKELY và 1 luồng khác đã xác nhận LIKELY trước đó cho cùng Endpoint+Location
        if (currentStopOnFirstLikely && ctx.stoppedEarlyForLikely.get()) {
            ctx.skippedCandidatesCount.incrementAndGet();
            reportProgress(listener, completedTasks.incrementAndGet(), totalCandidates);
            return;
        }

        int rawLengthDelta = resp1.contentLength() - dummy.rawContentLengthA();
        int reportedDelta = (diff1.lengthDelta() != 0) ? diff1.lengthDelta() : rawLengthDelta;

        HiddenParamResult result = new HiddenParamResult(
                ctx.host,
                endpoint,
                ctx.endpointLabel,
                paramName,
                paramType,
                probeVal1,
                confidence,
                resp1.statusCode(),
                dummy.statusA(),
                resp1.contentLength(),
                reportedDelta,
                finalReason,
                (resp1.rawRequest() != null) ? resp1.rawRequest() : probeReq1,
                resp1.rawResponse(),
                dummy.rawResponseA()
        );

        discoveredResults.add(result);
        if (confidence == HiddenParamResult.Confidence.LIKELY) {
            likelyCount.incrementAndGet();
        } else {
            lowCount.incrementAndGet();
        }

        emitLog(listener, String.format(
                "[%s] [%s] %s | %s (%s) -> Status=%d (Base=%d) | LenΔ=%+dB | %s",
                confidence.name(),
                ctx.host,
                ctx.endpointLabel,
                paramName,
                paramType.name(),
                resp1.statusCode(),
                dummy.statusA(),
                reportedDelta,
                finalReason
        ));

        listener.onCandidateFound(result);
        int doneNow = completedTasks.incrementAndGet();

        // Tùy chọn 2.2: Dừng sớm riêng cặp (Endpoint, Location) khi xác nhận được LIKELY đầu tiên
        if (confidence == HiddenParamResult.Confidence.LIKELY
                && currentStopOnFirstLikely
                && ctx.stoppedEarlyForLikely.compareAndSet(false, true)) {
            int drained = drainQueuedCandidatesForContext(bucket, ctx);
            if (drained > 0) {
                ctx.skippedCandidatesCount.addAndGet(drained);
                doneNow = completedTasks.addAndGet(drained);
            }
            emitLog(listener, String.format(
                    "[*] STOP ON FIRST LIKELY [%s | %s | %s]: Đã xác nhận tham số '%s' -> Dừng sớm cặp này, bỏ qua %,d ứng viên còn lại trong hàng đợi.",
                    ctx.host, ctx.endpointLabel, ctx.paramType.name(), paramName, drained
            ));
        }

        reportProgress(listener, doneNow, totalCandidates);
    }

    private boolean isContextHalted(TargetContext ctx) {
        return ctx.markedDead || (currentStopOnFirstLikely && ctx.stoppedEarlyForLikely.get());
    }

    private boolean skipIfContextHalted(TargetContext ctx, int candidateCount, int totalCandidates) {
        if (ctx.markedDead) {
            if (candidateCount > 0) {
                ctx.deadSkippedCandidates.addAndGet(candidateCount);
                reportProgress(this.currentListener, completedTasks.addAndGet(candidateCount), totalCandidates);
            }
            return true;
        }
        if (currentStopOnFirstLikely && ctx.stoppedEarlyForLikely.get()) {
            if (candidateCount > 0) {
                ctx.skippedCandidatesCount.addAndGet(candidateCount);
                reportProgress(this.currentListener, completedTasks.addAndGet(candidateCount), totalCandidates);
            }
            return true;
        }
        return false;
    }

    private int drainQueuedCandidatesForContext(HostBucket bucket, TargetContext ctx) {
        int skipped = 0;
        synchronized (schedulerLock) {
            Iterator<BatchTask> it = bucket.queue.iterator();
            while (it.hasNext()) {
                BatchTask queued = it.next();
                if (queued.context() == ctx) {
                    skipped += queued.candidates().size();
                    it.remove();
                }
            }
            schedulerLock.notifyAll();
        }
        return skipped;
    }

    /**
     * Endpoint Dead Guard (2.3): Theo dõi lỗi 5xx (khi singleDummy không phải 5xx) hoặc timeout liên tiếp.
     * Khi chạm ngưỡng (mặc định 15), gửi lại 1 singleDummy kiểm tra sức khỏe:
     * - Nếu vẫn 5xx/timeout -> đánh dấu DEAD, cập nhật Status="DEAD", bỏ qua toàn bộ lô còn lại của Endpoint+Location đó.
     * - Nếu vẫn sống -> nới ngưỡng kiểm tra lần sau (15 -> 60 -> 240).
     *
     * @return true nếu Endpoint+Location đã được đánh dấu DEAD
     */
    private boolean recordEndpointHealthResult(HostBucket bucket,
                                               TargetContext ctx,
                                               ProbeResponse resp,
                                               DiscoveryListener listener,
                                               int totalCandidates) {
        if (ctx.markedDead) {
            return true;
        }
        if (!isEndpointError(resp, ctx.singleDummy)) {
            synchronized (ctx.healthLock) {
                ctx.consecutiveServerErrors = 0;
            }
            return false;
        }

        boolean shouldProbeHealth = false;
        int reachedCount = 0;
        synchronized (ctx.healthLock) {
            if (ctx.markedDead) {
                return true;
            }
            ctx.consecutiveServerErrors++;
            if (ctx.consecutiveServerErrors >= ctx.nextHealthCheckThreshold
                    && ctx.healthProbing.compareAndSet(false, true)) {
                shouldProbeHealth = true;
                reachedCount = ctx.consecutiveServerErrors;
            }
        }

        if (!shouldProbeHealth) {
            return ctx.markedDead;
        }

        try {
            int randH = 100000 + ThreadLocalRandom.current().nextInt(900000);
            String healthDummyName = "pt_dummy_health_" + randH;
            HttpRequest healthReq = RequestMutator.mutateParameter(
                    ctx.endpoint.getBaseRequest(),
                    new TargetParameter(healthDummyName, ctx.probeValue, ctx.paramType),
                    ctx.probeValue
            );
            ProbeResponse healthResp = sendProbe(healthReq, currentTimeoutMs);
            if (stopRequested || Thread.currentThread().isInterrupted()) {
                return false;
            }

            if (isEndpointError(healthResp, ctx.singleDummy)) {
                ctx.markedDead = true;
                int drained = drainQueuedCandidatesForContext(bucket, ctx);
                if (drained > 0) {
                    ctx.deadSkippedCandidates.addAndGet(drained);
                    completedTasks.addAndGet(drained);
                }
                listener.onEndpointStatusUpdated(ctx.endpoint, "DEAD");
                String healthStatusStr = (healthResp == null || !healthResp.isValid())
                        ? "TIMEOUT/ERR" : ("HTTP " + healthResp.statusCode());
                emitLog(listener, String.format(
                        "[!] ENDPOINT DEAD GUARD [%s | %s | %s]: Gặp %d lỗi 5xx/timeout liên tiếp & kiểm tra singleDummy thất bại (%s) -> Đánh dấu DEAD, bỏ qua %,d ứng viên còn lại trong hàng đợi.",
                        ctx.host, ctx.endpointLabel, ctx.paramType.name(), reachedCount, healthStatusStr, drained
                ));
                reportProgress(listener, completedTasks.get(), totalCandidates);
                return true;
            }

            int nextThreshold;
            synchronized (ctx.healthLock) {
                ctx.consecutiveServerErrors = 0;
                ctx.nextHealthCheckThreshold = Math.min(240, ctx.nextHealthCheckThreshold * 4);
                nextThreshold = ctx.nextHealthCheckThreshold;
            }
            emitLog(listener, String.format(
                    "[*] ENDPOINT HEALTH OK [%s | %s | %s]: singleDummy phản hồi bình thường (HTTP %d) sau %d lỗi -> Nới ngưỡng kiểm tra tiếp theo lên %d.",
                    ctx.host, ctx.endpointLabel, ctx.paramType.name(), healthResp.statusCode(), reachedCount, nextThreshold
            ));
            return false;
        } finally {
            ctx.healthProbing.set(false);
        }
    }

    private static boolean isEndpointError(ProbeResponse resp, DummyBaseline singleDummy) {
        if (resp == null || !resp.isValid()) {
            return true;
        }
        int status = resp.statusCode();
        if (status >= 500 && status <= 599) {
            boolean dummyIs5xx = (singleDummy.statusA() >= 500 && singleDummy.statusA() <= 599)
                    || (singleDummy.statusB() >= 500 && singleDummy.statusB() <= 599);
            return !dummyIs5xx;
        }
        return false;
    }

    private DummyBaseline captureDummyBaseline(EndpointTarget endpoint,
                                               HttpParameterType paramType,
                                               String probeValue,
                                               long timeoutMs) {
        HttpRequest baseReq = endpoint.getBaseRequest();
        int randA = 100000 + ThreadLocalRandom.current().nextInt(900000);
        int randB = 100000 + ThreadLocalRandom.current().nextInt(900000);
        if (randB == randA) {
            randB = (randA == 999999) ? 100000 : randA + 1;
        }

        String dummyNameA = "pt_dummy_a_" + randA;
        String dummyNameB = "pt_dummy_b_" + randB;

        HttpRequest reqA = RequestMutator.mutateParameter(
                baseReq, new TargetParameter(dummyNameA, probeValue, paramType), probeValue);
        HttpRequest reqB = RequestMutator.mutateParameter(
                baseReq, new TargetParameter(dummyNameB, probeValue, paramType), probeValue);

        ProbeResponse respA = sendProbe(reqA, timeoutMs);
        if (stopRequested || Thread.currentThread().isInterrupted()) {
            return null;
        }
        ProbeResponse respB = sendProbe(reqB, timeoutMs);
        if (stopRequested || Thread.currentThread().isInterrupted()) {
            return null;
        }

        boolean validA = (respA != null && respA.isValid());
        boolean validB = (respB != null && respB.isValid());

        if (!validA && !validB) {
            return null;
        }
        if (!validA) {
            respA = respB;
            dummyNameA = dummyNameB;
        } else if (!validB) {
            respB = respA;
            dummyNameB = dummyNameA;
        }

        String rawBodyA = respA.bodyText();
        String rawBodyB = respB.bodyText();
        boolean reflectsParamName = containsTokenOrUrlEncoded(rawBodyA, dummyNameA)
                || containsTokenOrUrlEncoded(rawBodyB, dummyNameB);
        boolean reflectsProbeValue = containsTokenOrUrlEncoded(rawBodyA, probeValue)
                || containsTokenOrUrlEncoded(rawBodyB, probeValue);

        String scrubbedA = scrubParamAndValue(
                rawBodyA, dummyNameA, probeValue, reflectsParamName, reflectsProbeValue, null);
        String scrubbedB = scrubParamAndValue(
                rawBodyB, dummyNameB, probeValue, reflectsParamName, reflectsProbeValue, null);

        int statusA = respA.statusCode();
        int statusB = respB.statusCode();
        String mimeA = normalizeMimeGroup(respA.contentType());
        String mimeB = normalizeMimeGroup(respB.contentType());

        boolean isStatic = (statusA == statusB) && mimeA.equals(mimeB) && scrubbedA.equals(scrubbedB);

        int lenA = scrubbedA.length();
        int lenB = scrubbedB.length();
        int linesA = countLines(scrubbedA);
        int linesB = countLines(scrubbedB);
        int wordsA = countWords(scrubbedA);
        int wordsB = countWords(scrubbedB);

        return new DummyBaseline(
                endpoint,
                paramType,
                statusA,
                statusB,
                mimeA,
                mimeB,
                rawBodyA,
                rawBodyB,
                reflectsParamName,
                reflectsProbeValue,
                scrubbedA,
                scrubbedB,
                isStatic,
                Math.abs(lenA - lenB),
                Math.abs(linesA - linesB),
                Math.abs(wordsA - wordsB),
                (lenA + lenB) / 2.0,
                (linesA + linesB) / 2.0,
                (wordsA + wordsB) / 2.0,
                respA.contentLength(),
                respA.rawResponse()
        );
    }

    /**
     * Thiết lập Batch Dummy Baseline với cơ chế tự động hạ cỡ lô (Auto-Shrink: k -> k/2 -> ... -> 1)
     * khi server từ chối lô lớn (414, 413, 431, 400 khác singleDummy, hoặc timeout).
     */
    private BatchBaselineResult captureBatchDummyWithAutoShrink(EndpointTarget endpoint,
                                                                HttpParameterType paramType,
                                                                String probeValue,
                                                                long timeoutMs,
                                                                int requestedBatchSize,
                                                                DummyBaseline singleDummy,
                                                                String host,
                                                                String epLabel,
                                                                DiscoveryListener listener) {
        HttpRequest baseReq = endpoint.getBaseRequest();
        int k = Math.max(1, Math.min(MAX_BATCH_SIZE, requestedBatchSize));

        while (k > 1 && !stopRequested && !Thread.currentThread().isInterrupted()) {
            int randA = 100000 + ThreadLocalRandom.current().nextInt(900000);
            int randB = 100000 + ThreadLocalRandom.current().nextInt(900000);
            if (randB == randA) {
                randB = (randA == 999999) ? 100000 : randA + 1;
            }

            Map<String, String> mapA = buildDummyBatchParams("pt_dummy_a_" + randA + "_", k, probeValue);
            Map<String, String> mapB = buildDummyBatchParams("pt_dummy_b_" + randB + "_", k, probeValue);

            HttpRequest reqA = RequestMutator.attachParametersBatch(baseReq, paramType, mapA, null);
            ProbeResponse respA = sendProbe(reqA, timeoutMs);
            if (stopRequested || Thread.currentThread().isInterrupted()) {
                return new BatchBaselineResult(1, null);
            }

            if (isBatchRejected(respA, singleDummy)) {
                int nextK = Math.max(1, k / 2);
                String reasonStr = (respA == null || !respA.isValid()) ? "TIMEOUT/ERR" : ("HTTP " + respA.statusCode());
                emitLog(listener, String.format(
                        "[!] Endpoint [%s | %s | %s] từ chối lô %d params (%s) -> Tự hạ xuống %d",
                        host, epLabel, paramType.name(), k, reasonStr, nextK
                ));
                k = nextK;
                continue;
            }

            HttpRequest reqB = RequestMutator.attachParametersBatch(baseReq, paramType, mapB, null);
            ProbeResponse respB = sendProbe(reqB, timeoutMs);
            if (stopRequested || Thread.currentThread().isInterrupted()) {
                return new BatchBaselineResult(1, null);
            }

            if (isBatchRejected(respB, singleDummy)) {
                int nextK = Math.max(1, k / 2);
                String reasonStr = (respB == null || !respB.isValid()) ? "TIMEOUT/ERR" : ("HTTP " + respB.statusCode());
                emitLog(listener, String.format(
                        "[!] Endpoint [%s | %s | %s] từ chối lô %d params (%s) -> Tự hạ xuống %d",
                        host, epLabel, paramType.name(), k, reasonStr, nextK
                ));
                k = nextK;
                continue;
            }

            String rawBodyA = respA.bodyText();
            String rawBodyB = respB.bodyText();
            boolean reflectsParamName = containsAnyTokenOrUrlEncoded(rawBodyA, mapA.keySet())
                    || containsAnyTokenOrUrlEncoded(rawBodyB, mapB.keySet());
            boolean reflectsProbeValue = containsTokenOrUrlEncoded(rawBodyA, probeValue)
                    || containsTokenOrUrlEncoded(rawBodyB, probeValue);

            String scrubbedA = scrubBatchParamsAndValue(
                    rawBodyA, mapA.keySet(), probeValue, reflectsParamName, reflectsProbeValue, null);
            String scrubbedB = scrubBatchParamsAndValue(
                    rawBodyB, mapB.keySet(), probeValue, reflectsParamName, reflectsProbeValue, null);

            int statusA = respA.statusCode();
            int statusB = respB.statusCode();
            String mimeA = normalizeMimeGroup(respA.contentType());
            String mimeB = normalizeMimeGroup(respB.contentType());

            boolean isStatic = (statusA == statusB) && mimeA.equals(mimeB) && scrubbedA.equals(scrubbedB);

            int lenA = scrubbedA.length();
            int lenB = scrubbedB.length();
            int linesA = countLines(scrubbedA);
            int linesB = countLines(scrubbedB);
            int wordsA = countWords(scrubbedA);
            int wordsB = countWords(scrubbedB);

            DummyBaseline batchDummy = new DummyBaseline(
                    endpoint,
                    paramType,
                    statusA,
                    statusB,
                    mimeA,
                    mimeB,
                    rawBodyA,
                    rawBodyB,
                    reflectsParamName,
                    reflectsProbeValue,
                    scrubbedA,
                    scrubbedB,
                    isStatic,
                    Math.abs(lenA - lenB),
                    Math.abs(linesA - linesB),
                    Math.abs(wordsA - wordsB),
                    (lenA + lenB) / 2.0,
                    (linesA + linesB) / 2.0,
                    (wordsA + wordsB) / 2.0,
                    respA.contentLength(),
                    respA.rawResponse()
            );
            return new BatchBaselineResult(k, batchDummy);
        }

        return new BatchBaselineResult(1, null);
    }

    private static boolean isBatchRejected(ProbeResponse resp, DummyBaseline singleDummy) {
        if (resp == null || !resp.isValid()) {
            return true;
        }
        int status = resp.statusCode();
        if (status == 414 || status == 413 || status == 431) {
            return true;
        }
        return status == 400 && singleDummy.statusA() != 400 && singleDummy.statusB() != 400;
    }

    private static Map<String, String> buildDummyBatchParams(String prefix, int count, String probeValue) {
        Map<String, String> map = new LinkedHashMap<>(count);
        for (int i = 0; i < count; i++) {
            map.put(String.format(Locale.ROOT, "%s%02d", prefix, i), probeValue);
        }
        return map;
    }

    private static Map<String, String> buildPaddedBatchParams(List<String> chunk,
                                                              int targetSize,
                                                              String probeValue,
                                                              Set<String> existingParams) {
        Map<String, String> map = new LinkedHashMap<>(targetSize);
        for (String name : chunk) {
            map.put(name, probeValue);
        }
        int padIdx = 0;
        while (map.size() < targetSize) {
            String padName = String.format(Locale.ROOT, "pt_pad_%02d", padIdx++);
            if (!map.containsKey(padName) && (existingParams == null || !existingParams.contains(padName))) {
                map.put(padName, probeValue);
            }
        }
        return map;
    }

    /**
     * Chuẩn hóa phản xạ cho request lô gồm nhiều tên tham số, tuân thủ tuyệt đối quy tắc chống FP:
     * - Chỉ xóa cặp (name + dấu ngăn + probeValue) khi có phản xạ tên hoặc probeValue xuất hiện mới.
     * - Không bao giờ xóa từ khóa HTML tĩnh khi reflectsParamName == false hoặc số lần xuất hiện <= baseline.
     */
    private static String scrubBatchParamsAndValue(String bodyText,
                                                   Collection<String> paramNames,
                                                   String probeValue,
                                                   boolean reflectsParamName,
                                                   boolean reflectsProbeValue,
                                                   String baselineRawBody) {
        if (bodyText == null || bodyText.isEmpty()) {
            return "";
        }

        String scrubbed = bodyText;
        String safeVal = (probeValue != null) ? probeValue : "";
        boolean bodyContainsProbeVal = !safeVal.isEmpty() && containsTokenOrUrlEncoded(bodyText, safeVal);
        boolean baselineContainsProbeVal = (baselineRawBody != null)
                && !safeVal.isEmpty()
                && containsTokenOrUrlEncoded(baselineRawBody, safeVal);

        // Sắp xếp tên tham số theo độ dài GIẢM DẦN để tránh tên ngắn chạm nhầm vào tên dài hơn
        List<String> sortedNames = new ArrayList<>();
        if (paramNames != null) {
            for (String n : paramNames) {
                if (n != null && !n.isEmpty()) {
                    sortedNames.add(n);
                }
            }
        }
        sortedNames.sort(Comparator.comparingInt(String::length).reversed());

        // 1. Xóa cặp kết hợp (paramName + dấu ngăn + probeValue) và chiều ngược lại
        boolean shouldScrubPairs = !safeVal.isEmpty()
                && !sortedNames.isEmpty()
                && (reflectsParamName || (bodyContainsProbeVal && !baselineContainsProbeVal));
        if (shouldScrubPairs) {
            String encodedVal = urlEncodeSafe(safeVal);
            for (String safeName : sortedNames) {
                String encodedName = urlEncodeSafe(safeName);
                boolean namePresent = scrubbed.contains(safeName)
                        || (!encodedName.equals(safeName) && scrubbed.contains(encodedName));
                if (!namePresent) {
                    continue;
                }
                Pattern forwardPair = Pattern.compile(
                        "(?<![A-Za-z0-9_])" + Pattern.quote(safeName)
                                + "([\\s=:\"'/,;\\-]{1,8})"
                                + Pattern.quote(safeVal)
                );
                scrubbed = forwardPair.matcher(scrubbed)
                        .replaceAll(mr -> "<IN>" + Matcher.quoteReplacement(mr.group(1)) + "<IN>");

                Pattern reversePair = Pattern.compile(
                        Pattern.quote(safeVal)
                                + "([\\s=:\"'/,;\\-]{1,8})"
                                + Pattern.quote(safeName) + "(?![A-Za-z0-9_])"
                );
                scrubbed = reversePair.matcher(scrubbed)
                        .replaceAll(mr -> "<IN>" + Matcher.quoteReplacement(mr.group(1)) + "<IN>");

                scrubbed = ResponseAnalyzer.scrubReflectedInput(scrubbed, safeName + "=" + safeVal);
                scrubbed = ResponseAnalyzer.scrubReflectedInput(scrubbed, safeName + "%3D" + safeVal);

                if (!encodedName.equals(safeName) || !encodedVal.equals(safeVal)) {
                    scrubbed = ResponseAnalyzer.scrubReflectedInput(scrubbed, encodedName + "=" + encodedVal);
                    scrubbed = ResponseAnalyzer.scrubReflectedInput(scrubbed, encodedName + "%3D" + encodedVal);
                }
            }
        }

        // 2. Xóa riêng probeValue khi Dummy Baseline phản xạ giá trị hoặc xuất hiện mới
        boolean shouldScrubStandaloneVal = !safeVal.isEmpty()
                && (reflectsProbeValue || (bodyContainsProbeVal && !baselineContainsProbeVal));
        if (shouldScrubStandaloneVal) {
            scrubbed = ResponseAnalyzer.scrubReflectedInput(scrubbed, safeVal);
            String encodedVal = urlEncodeSafe(safeVal);
            if (!encodedVal.equals(safeVal)) {
                scrubbed = ResponseAnalyzer.scrubReflectedInput(scrubbed, encodedVal);
            }
        }

        // 3. TUYỆT ĐỐI KHÔNG xóa độc lập tên tham số khi reflectsParamName == false
        if (reflectsParamName && !sortedNames.isEmpty()) {
            for (String safeName : sortedNames) {
                boolean allowStandaloneNameScrub;
                if (baselineRawBody == null) {
                    allowStandaloneNameScrub = scrubbed.contains(safeName);
                } else {
                    int rawCount = countOccurrences(bodyText, safeName);
                    int remainingCount = countOccurrences(scrubbed, safeName);
                    int baselineCount = countOccurrences(baselineRawBody, safeName);
                    allowStandaloneNameScrub = (rawCount > baselineCount) && (remainingCount > baselineCount);
                }
                if (allowStandaloneNameScrub) {
                    scrubbed = ResponseAnalyzer.scrubReflectedInput(scrubbed, safeName);
                    String encodedName = urlEncodeSafe(safeName);
                    if (!encodedName.equals(safeName)) {
                        scrubbed = ResponseAnalyzer.scrubReflectedInput(scrubbed, encodedName);
                    }
                }
            }
        }

        return scrubbed;
    }

    private static DiffOutcome compareBatchAgainstFreshDummy(DummyBaseline originalBatchDummy,
                                                             ProbeResponse freshBatchResp,
                                                             List<String> freshNames,
                                                             ProbeResponse candidateResp,
                                                             List<String> candidateNames,
                                                             String probeValue) {
        if (matchesRawResponse(candidateResp, freshBatchResp)) {
            return new DiffOutcome(false, "", 0);
        }
        String freshRawBody = freshBatchResp.bodyText();
        boolean freshReflectsName = containsAnyTokenOrUrlEncoded(freshRawBody, freshNames);
        boolean freshReflectsVal = containsTokenOrUrlEncoded(freshRawBody, probeValue);

        String scrubbedFresh = scrubBatchParamsAndValue(
                freshRawBody, freshNames, probeValue, freshReflectsName, freshReflectsVal, null);
        String scrubbedCand = scrubBatchParamsAndValue(
                candidateResp.bodyText(), candidateNames, probeValue, freshReflectsName, freshReflectsVal, freshRawBody);

        return detectDifferenceAgainstFreshDummy(
                originalBatchDummy, freshBatchResp, scrubbedFresh, candidateResp, scrubbedCand);
    }

    private static boolean containsAnyTokenOrUrlEncoded(String body, Collection<String> tokens) {
        if (body == null || body.isEmpty() || tokens == null || tokens.isEmpty()) {
            return false;
        }
        for (String token : tokens) {
            if (containsTokenOrUrlEncoded(body, token)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Kiểm tra điều kiện áp dụng vị trí POST Body: chỉ hỗ trợ POST, PUT, PATCH
     * và Content-Type không phải application/json hay multipart/form-data.
     */
    public static boolean isBodyDiscoveryEligible(HttpRequest baseRequest) {
        if (baseRequest == null || baseRequest.method() == null) {
            return false;
        }
        String method = baseRequest.method().trim().toUpperCase(Locale.ROOT);
        if (!("POST".equals(method) || "PUT".equals(method) || "PATCH".equals(method))) {
            return false;
        }
        String contentType = extractRequestContentType(baseRequest).toLowerCase(Locale.ROOT);
        if (contentType.contains("application/json") || contentType.contains("multipart/form-data")) {
            return false;
        }
        return true;
    }

    /**
     * Chuẩn hóa phản xạ an toàn mặc định (không tự ý xóa tên tham số độc lập trên toàn HTML).
     */
    public static String scrubParamAndValue(String bodyText, String paramName, String probeValue) {
        return scrubParamAndValue(bodyText, paramName, probeValue, false, false, null);
    }

    /**
     * Chuẩn hóa phản xạ trên bản sao body dựa theo dấu hiệu phản chiếu thực tế của Dummy Baseline,
     * đảm bảo không bao giờ làm biến dạng từ ngữ/thẻ HTML tĩnh trùng tên tham số (Email, Name, Upload, table...).
     */
    public static String scrubParamAndValue(String bodyText,
                                            String paramName,
                                            String probeValue,
                                            boolean reflectsParamName,
                                            boolean reflectsProbeValue,
                                            String baselineRawBody) {
        if (bodyText == null || bodyText.isEmpty()) {
            return "";
        }

        String scrubbed = bodyText;
        String safeName = (paramName != null) ? paramName : "";
        String safeVal = (probeValue != null) ? probeValue : "";
        boolean bodyContainsProbeVal = !safeVal.isEmpty() && containsTokenOrUrlEncoded(bodyText, safeVal);
        boolean baselineContainsProbeVal = (baselineRawBody != null)
                && !safeVal.isEmpty()
                && containsTokenOrUrlEncoded(baselineRawBody, safeVal);

        // 1. Chỉ xóa cặp kết hợp (paramName + dấu ngăn cách ngắn + probeValue) và chiều ngược lại
        // khi Dummy Baseline ghi nhận phản xạ tên tham số hoặc probeValue xuất hiện mới trong phản hồi.
        boolean shouldScrubPairs = !safeName.isEmpty()
                && !safeVal.isEmpty()
                && (reflectsParamName || (bodyContainsProbeVal && !baselineContainsProbeVal));
        if (shouldScrubPairs) {
            Pattern forwardPair = Pattern.compile(
                    "(?<![A-Za-z0-9_])" + Pattern.quote(safeName)
                            + "([\\s=:\"'/,;\\-]{1,8})"
                            + Pattern.quote(safeVal)
            );
            scrubbed = forwardPair.matcher(scrubbed)
                    .replaceAll(mr -> "<IN>" + Matcher.quoteReplacement(mr.group(1)) + "<IN>");

            Pattern reversePair = Pattern.compile(
                    Pattern.quote(safeVal)
                            + "([\\s=:\"'/,;\\-]{1,8})"
                            + Pattern.quote(safeName) + "(?![A-Za-z0-9_])"
            );
            scrubbed = reversePair.matcher(scrubbed)
                    .replaceAll(mr -> "<IN>" + Matcher.quoteReplacement(mr.group(1)) + "<IN>");

            scrubbed = ResponseAnalyzer.scrubReflectedInput(scrubbed, safeName + "=" + safeVal);
            scrubbed = ResponseAnalyzer.scrubReflectedInput(scrubbed, safeName + "%3D" + safeVal);

            String encodedName = urlEncodeSafe(safeName);
            String encodedVal = urlEncodeSafe(safeVal);
            if (!encodedName.equals(safeName) || !encodedVal.equals(safeVal)) {
                scrubbed = ResponseAnalyzer.scrubReflectedInput(scrubbed, encodedName + "=" + encodedVal);
                scrubbed = ResponseAnalyzer.scrubReflectedInput(scrubbed, encodedName + "%3D" + encodedVal);
            }
        }

        // 2. Chỉ xóa riêng probeValue khi Dummy Baseline phản xạ probeValue,
        // hoặc probeValue xuất hiện mới trong bodyText mà không có trong rawBody gốc.
        boolean shouldScrubStandaloneVal = !safeVal.isEmpty()
                && (reflectsProbeValue || (bodyContainsProbeVal && !baselineContainsProbeVal));
        if (shouldScrubStandaloneVal) {
            scrubbed = ResponseAnalyzer.scrubReflectedInput(scrubbed, safeVal);
            String encodedVal = urlEncodeSafe(safeVal);
            if (!encodedVal.equals(safeVal)) {
                scrubbed = ResponseAnalyzer.scrubReflectedInput(scrubbed, encodedVal);
            }
        }

        // 3. TUYỆT ĐỐI KHÔNG xóa độc lập paramName trên toàn HTML khi reflectsParamName == false.
        // Kể cả khi reflectsParamName == true, chỉ xóa nếu số lần xuất hiện vượt quá mốc rawBody gốc.
        if (reflectsParamName && !safeName.isEmpty()) {
            boolean allowStandaloneNameScrub;
            if (baselineRawBody == null) {
                allowStandaloneNameScrub = true;
            } else {
                int rawCount = countOccurrences(bodyText, safeName);
                int remainingCount = countOccurrences(scrubbed, safeName);
                int baselineCount = countOccurrences(baselineRawBody, safeName);
                allowStandaloneNameScrub = (rawCount > baselineCount) && (remainingCount > baselineCount);
            }
            if (allowStandaloneNameScrub) {
                scrubbed = ResponseAnalyzer.scrubReflectedInput(scrubbed, safeName);
                String encodedName = urlEncodeSafe(safeName);
                if (!encodedName.equals(safeName)) {
                    scrubbed = ResponseAnalyzer.scrubReflectedInput(scrubbed, encodedName);
                }
            }
        }

        return scrubbed;
    }

    private static DiffOutcome detectDifference(DummyBaseline dummy, ProbeResponse resp, String scrubbedBody) {
        if (matchesRawBaseline(dummy, resp)) {
            return new DiffOutcome(false, "", 0);
        }

        int status = resp.statusCode();
        String mimeGroup = normalizeMimeGroup(resp.contentType());

        if (status != dummy.statusA() && status != dummy.statusB()) {
            int delta = (int) Math.round(scrubbedBody.length() - dummy.avgDummyLen());
            return new DiffOutcome(true, "Status " + dummy.statusA() + " -> " + status, delta);
        }

        if (!mimeGroup.equals(dummy.mimeGroupA()) && !mimeGroup.equals(dummy.mimeGroupB())) {
            int delta = (int) Math.round(scrubbedBody.length() - dummy.avgDummyLen());
            String baseMime = dummy.mimeGroupA().isEmpty() ? "(none)" : dummy.mimeGroupA();
            String curMime = mimeGroup.isEmpty() ? "(none)" : mimeGroup;
            return new DiffOutcome(true, "Content-Type " + baseMime + " -> " + curMime, delta);
        }

        if (dummy.isStaticDummy()) {
            if (!scrubbedBody.equals(dummy.scrubbedA())) {
                int lenDelta = scrubbedBody.length() - dummy.scrubbedA().length();
                if (lenDelta != 0) {
                    return new DiffOutcome(true, String.format(Locale.US, "Length Δ %+dB", lenDelta), lenDelta);
                }
                return new DiffOutcome(true, "Body changed", 0);
            }
            return new DiffOutcome(false, "", 0);
        }

        // Trang động: áp dụng ngưỡng biên động theo đặc tả
        int len = scrubbedBody.length();
        int lines = countLines(scrubbedBody);
        int words = countWords(scrubbedBody);

        double lenDiff = Math.abs(len - dummy.avgDummyLen());
        double lenThreshold = Math.max(24, dummy.dynamicLenDelta() * 3 + 16);
        if (lenDiff > lenThreshold) {
            int signedDelta = (int) Math.round(len - dummy.avgDummyLen());
            return new DiffOutcome(true, String.format(Locale.US, "Length Δ %+dB", signedDelta), signedDelta);
        }

        double lineDiff = Math.abs(lines - dummy.avgDummyLines());
        double lineThreshold = Math.max(2, dummy.dynamicLineDelta() * 2 + 1);
        if (lineDiff > lineThreshold) {
            int signedLineDelta = (int) Math.round(lines - dummy.avgDummyLines());
            int signedLenDelta = (int) Math.round(len - dummy.avgDummyLen());
            return new DiffOutcome(true, String.format(Locale.US, "Lines Δ %+d", signedLineDelta), signedLenDelta);
        }

        double wordDiff = Math.abs(words - dummy.avgDummyWords());
        double wordThreshold = Math.max(5, dummy.dynamicWordDelta() * 2 + 3);
        if (wordDiff > wordThreshold) {
            int signedWordDelta = (int) Math.round(words - dummy.avgDummyWords());
            int signedLenDelta = (int) Math.round(len - dummy.avgDummyLen());
            return new DiffOutcome(true, String.format(Locale.US, "Words Δ %+d", signedWordDelta), signedLenDelta);
        }

        return new DiffOutcome(false, "", 0);
    }

    private static DiffOutcome detectDifferenceAgainstFreshDummy(DummyBaseline originalDummy,
                                                                 ProbeResponse freshDummy,
                                                                 String scrubbedFreshDummy,
                                                                 ProbeResponse verifyResp,
                                                                 String scrubbedVerifyResp) {
        if (matchesRawResponse(verifyResp, freshDummy)) {
            return new DiffOutcome(false, "", 0);
        }

        int verifyStatus = verifyResp.statusCode();
        int freshStatus = freshDummy.statusCode();
        String verifyMime = normalizeMimeGroup(verifyResp.contentType());
        String freshMime = normalizeMimeGroup(freshDummy.contentType());

        if (verifyStatus != freshStatus) {
            int delta = scrubbedVerifyResp.length() - scrubbedFreshDummy.length();
            return new DiffOutcome(true, "Status " + freshStatus + " -> " + verifyStatus, delta);
        }

        if (!verifyMime.equals(freshMime)) {
            int delta = scrubbedVerifyResp.length() - scrubbedFreshDummy.length();
            String baseMime = freshMime.isEmpty() ? "(none)" : freshMime;
            String curMime = verifyMime.isEmpty() ? "(none)" : verifyMime;
            return new DiffOutcome(true, "Content-Type " + baseMime + " -> " + curMime, delta);
        }

        if (originalDummy.isStaticDummy()) {
            if (!scrubbedVerifyResp.equals(scrubbedFreshDummy)) {
                int lenDelta = scrubbedVerifyResp.length() - scrubbedFreshDummy.length();
                if (lenDelta != 0) {
                    return new DiffOutcome(true, String.format(Locale.US, "Length Δ %+dB", lenDelta), lenDelta);
                }
                return new DiffOutcome(true, "Body changed", 0);
            }
            return new DiffOutcome(false, "", 0);
        }

        int len = scrubbedVerifyResp.length();
        int freshLen = scrubbedFreshDummy.length();
        int lines = countLines(scrubbedVerifyResp);
        int freshLines = countLines(scrubbedFreshDummy);
        int words = countWords(scrubbedVerifyResp);
        int freshWords = countWords(scrubbedFreshDummy);

        double lenDiff = Math.abs(len - freshLen);
        double lenThreshold = Math.max(24, originalDummy.dynamicLenDelta() * 3 + 16);
        if (lenDiff > lenThreshold) {
            int signedDelta = len - freshLen;
            return new DiffOutcome(true, String.format(Locale.US, "Length Δ %+dB", signedDelta), signedDelta);
        }

        double lineDiff = Math.abs(lines - freshLines);
        double lineThreshold = Math.max(2, originalDummy.dynamicLineDelta() * 2 + 1);
        if (lineDiff > lineThreshold) {
            return new DiffOutcome(true, String.format(Locale.US, "Lines Δ %+d", lines - freshLines), len - freshLen);
        }

        double wordDiff = Math.abs(words - freshWords);
        double wordThreshold = Math.max(5, originalDummy.dynamicWordDelta() * 2 + 3);
        if (wordDiff > wordThreshold) {
            return new DiffOutcome(true, String.format(Locale.US, "Words Δ %+d", words - freshWords), len - freshLen);
        }

        return new DiffOutcome(false, "", 0);
    }

    private static boolean matchesRawBaseline(DummyBaseline dummy, ProbeResponse resp) {
        if (dummy == null || resp == null) {
            return false;
        }
        int status = resp.statusCode();
        String mimeGroup = normalizeMimeGroup(resp.contentType());
        String rawBody = resp.bodyText();
        if (status == dummy.statusA()
                && mimeGroup.equals(dummy.mimeGroupA())
                && rawBody.equals(dummy.rawBodyA())) {
            return true;
        }
        return status == dummy.statusB()
                && mimeGroup.equals(dummy.mimeGroupB())
                && rawBody.equals(dummy.rawBodyB());
    }

    private static boolean matchesRawResponse(ProbeResponse a, ProbeResponse b) {
        if (a == null || b == null) {
            return false;
        }
        return a.statusCode() == b.statusCode()
                && normalizeMimeGroup(a.contentType()).equals(normalizeMimeGroup(b.contentType()))
                && a.bodyText().equals(b.bodyText());
    }

    private static boolean containsTokenOrUrlEncoded(String body, String token) {
        if (body == null || body.isEmpty() || token == null || token.isEmpty()) {
            return false;
        }
        if (body.contains(token)) {
            return true;
        }
        String formEncoded = urlEncodeSafe(token);
        if (!formEncoded.equals(token) && body.contains(formEncoded)) {
            return true;
        }
        String percentSpaceEncoded = formEncoded.replace("+", "%20");
        return !percentSpaceEncoded.equals(formEncoded) && body.contains(percentSpaceEncoded);
    }

    private static String urlEncodeSafe(String value) {
        if (value == null || value.isEmpty()) {
            return "";
        }
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }

    private static int countOccurrences(String text, String token) {
        if (text == null || text.isEmpty() || token == null || token.isEmpty()) {
            return 0;
        }
        int count = 0;
        int idx = 0;
        while ((idx = text.indexOf(token, idx)) >= 0) {
            count++;
            idx += token.length();
        }
        return count;
    }

    private static boolean isRateLimitStatus(int statusCode, DummyBaseline dummy) {
        if (statusCode != 429 && statusCode != 503) {
            return false;
        }
        return dummy.statusA() != statusCode && dummy.statusB() != statusCode;
    }

    private void handleRateLimitHit(HostBucket bucket, int statusCode, DiscoveryListener listener) {
        boolean shouldAutoPause = false;
        int threshold = this.currentRateLimitThreshold;
        synchronized (schedulerLock) {
            if (!stopRequested) {
                bucket.consecutiveRateLimitErrors++;
                if (bucket.consecutiveRateLimitErrors >= threshold && !paused) {
                    bucket.consecutiveRateLimitErrors = 0;
                    paused = true;
                    shouldAutoPause = true;
                    schedulerLock.notifyAll();
                }
            }
        }

        if (shouldAutoPause) {
            String msg = String.format(
                    "Host [%s] nhận %d phản hồi HTTP %d (429/503) liên tiếp -> Đã Auto-Pause. Hãy giảm Threads hoặc tăng Delay (ms) rồi bấm Continue.",
                    bucket.host, threshold, statusCode
            );
            emitLog(listener, "[!] RATE_LIMIT (Param Discovery): " + msg);
            listener.onStateChanged(MinerState.PAUSED);
            listener.onRateLimitPaused(bucket.host, msg);
            int done = completedTasks.get();
            listener.onProgressUpdated(
                    done,
                    Math.max(1, currentTotalTasks),
                    likelyCount.get(),
                    lowCount.get(),
                    filteredCount.get(),
                    String.format("Paused (Rate-Limit %d/%d)", done, currentTotalTasks)
            );
        }
    }

    private void resetRateLimitCounter(HostBucket bucket) {
        synchronized (schedulerLock) {
            bucket.consecutiveRateLimitErrors = 0;
        }
    }

    public void pause() {
        DiscoveryListener listener = this.currentListener;
        synchronized (schedulerLock) {
            if (!running.get() || paused || stopRequested) {
                return;
            }
            ThreadPoolExecutor pool = this.workerPool;
            if (pool == null || pool.isShutdown()) {
                return;
            }
            paused = true;
            schedulerLock.notifyAll();
        }
        if (listener != null) {
            listener.onStateChanged(MinerState.PAUSED);
            int done = completedTasks.get();
            listener.onProgressUpdated(
                    done,
                    Math.max(1, currentTotalTasks),
                    likelyCount.get(),
                    lowCount.get(),
                    filteredCount.get(),
                    String.format("Paused (%d/%d)", done, currentTotalTasks)
            );
            emitLog(listener, "[!] Đã tạm dừng Hidden Param Discovery (có thể chỉnh Threads / Delay rồi bấm Continue).");
        }
    }

    public void resume(int newThreads, int newDelayMs) {
        int safeThreads = Math.max(1, Math.min(20, newThreads));
        int safeDelayMs = Math.max(0, newDelayMs);
        DiscoveryListener listener = this.currentListener;

        synchronized (schedulerLock) {
            if (!running.get() || !paused) {
                return;
            }
            ThreadPoolExecutor pool = this.workerPool;
            if (pool == null || pool.isShutdown()) {
                return;
            }

            this.targetThreads = safeThreads;
            this.currentDelayMs = safeDelayMs;

            if (safeThreads > pool.getMaximumPoolSize()) {
                pool.setMaximumPoolSize(safeThreads);
                pool.setCorePoolSize(safeThreads);
            } else {
                pool.setCorePoolSize(safeThreads);
                pool.setMaximumPoolSize(safeThreads);
            }

            List<HostBucket> buckets = this.currentActiveBuckets;
            int totalTasks = this.currentTotalTasks;
            int toAdd = 0;
            if (buckets != null && hasPendingQueueWorkLocked(buckets)) {
                int active = activeWorkerLoops.get();
                if (active < safeThreads) {
                    toAdd = safeThreads - active;
                }
            }

            for (int i = 0; i < toAdd; i++) {
                activeWorkerLoops.incrementAndGet();
                try {
                    pool.submit(() -> runWorkerLoop(totalTasks));
                } catch (RejectedExecutionException rex) {
                    activeWorkerLoops.decrementAndGet();
                    break;
                }
            }

            paused = false;
            schedulerLock.notifyAll();
        }

        if (listener != null) {
            listener.onStateChanged(MinerState.RUNNING);
            reportProgress(listener, completedTasks.get(), currentTotalTasks);
            emitLog(listener, String.format("[+] Tiếp tục Hidden Param Discovery với Threads=%d | Delay=%dms", safeThreads, safeDelayMs));
        }
    }

    public void stop() {
        if (!running.get()) {
            return;
        }
        stopRequested = true;
        paused = false;
        emitLog(currentListener, "[!] Đã nhận lệnh dừng Hidden Param Discovery...");

        synchronized (schedulerLock) {
            schedulerLock.notifyAll();
        }

        ThreadPoolExecutor pool = this.workerPool;
        if (pool != null) {
            pool.shutdownNow();
        }

        Thread coord = this.coordinatorThread;
        if (coord != null) {
            coord.interrupt();
        }
    }

    public void shutdown() {
        stopRequested = true;
        paused = false;

        synchronized (schedulerLock) {
            schedulerLock.notifyAll();
        }

        ThreadPoolExecutor pool = this.workerPool;
        if (pool != null) {
            pool.shutdownNow();
            try {
                pool.awaitTermination(2, TimeUnit.SECONDS);
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
            }
        }

        Thread coord = this.coordinatorThread;
        if (coord != null) {
            coord.interrupt();
            try {
                coord.join(2000);
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
            }
        }

        running.set(false);
    }

    private void reportProgress(DiscoveryListener listener, int done, int total) {
        if (listener == null) {
            return;
        }
        int safeTotal = Math.max(1, total);
        int pct = (int) Math.round((Math.min(done, safeTotal) * 100.0) / safeTotal);
        int reqs = actualRequestsSent.get();
        String status = paused
                ? String.format(Locale.US, "Paused (%,d/%,d) | Reqs: %,d", done, total, reqs)
                : String.format(Locale.US, "Running: %,d / %,d (%d%%) | Reqs: %,d | Workers: %d",
                        done, total, pct, reqs, Math.max(1, activeWorkerLoops.get()));
        listener.onProgressUpdated(done, total, likelyCount.get(), lowCount.get(), filteredCount.get(), status);
    }

    private void emitLog(DiscoveryListener listener, String msg) {
        if (montoyaApi != null && montoyaApi.logging() != null) {
            montoyaApi.logging().logToOutput(msg);
        }
        if (listener != null) {
            listener.onLog(msg);
        }
    }

    private static Set<String> collectExistingParamNames(EndpointTarget endpoint, HttpParameterType paramType) {
        Set<String> names = new HashSet<>();
        for (TargetParameter p : endpoint.getParameters()) {
            if (p != null && p.getType() == paramType && p.getName() != null) {
                names.add(p.getName());
            }
        }
        HttpRequest req = endpoint.getBaseRequest();
        if (req != null && req.parameters() != null) {
            for (var p : req.parameters()) {
                if (p != null && p.type() == paramType && p.name() != null) {
                    names.add(p.name());
                }
            }
        }
        return names;
    }

    private static boolean hasPendingQueueWorkLocked(List<HostBucket> buckets) {
        for (HostBucket b : buckets) {
            if (!b.queue.isEmpty()) {
                return true;
            }
        }
        return false;
    }

    private static boolean hasInFlightOrQueueWorkLocked(List<HostBucket> buckets) {
        for (HostBucket b : buckets) {
            if (!b.queue.isEmpty() || b.inFlight > 0) {
                return true;
            }
        }
        return false;
    }

    private static String extractRequestContentType(HttpRequest req) {
        if (req == null) {
            return "";
        }
        String ct = req.headerValue("Content-Type");
        if (ct == null || ct.isBlank()) {
            ct = req.headerValue("content-type");
        }
        if ((ct == null || ct.isBlank()) && req.headers() != null) {
            for (HttpHeader h : req.headers()) {
                if (h != null && "Content-Type".equalsIgnoreCase(h.name()) && h.value() != null) {
                    ct = h.value();
                    break;
                }
            }
        }
        return (ct != null) ? ct.trim() : "";
    }

    private static String extractResponseContentType(HttpResponse resp) {
        if (resp == null) {
            return "";
        }
        String ct = resp.headerValue("Content-Type");
        if (ct == null || ct.isBlank()) {
            ct = resp.headerValue("content-type");
        }
        return (ct != null) ? ct.trim() : "";
    }

    private static String normalizeMimeGroup(String rawContentType) {
        if (rawContentType == null || rawContentType.isBlank()) {
            return "";
        }
        String mime = rawContentType.split(";")[0].trim().toLowerCase(Locale.ROOT);
        int slashIdx = mime.indexOf('/');
        return (slashIdx > 0) ? mime.substring(0, slashIdx) : mime;
    }

    private static int countLines(String text) {
        if (text == null || text.isEmpty()) {
            return 0;
        }
        return (int) text.lines().count();
    }

    private static int countWords(String text) {
        if (text == null || text.isEmpty()) {
            return 0;
        }
        String trimmed = text.trim();
        return trimmed.isEmpty() ? 0 : trimmed.split("\\s+").length;
    }
}

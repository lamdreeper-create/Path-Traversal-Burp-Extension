package ptassistant.engine;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.proxy.ProxyHttpRequestResponse;
import ptassistant.collector.HistoryCollector;
import ptassistant.integration.DashboardPayloadBuilder;
import ptassistant.integration.LiveDashboardBridge;
import ptassistant.model.AuthHeaders;
import ptassistant.model.BaselineProfile;
import ptassistant.model.EndpointTarget;
import ptassistant.model.ResultCluster;
import ptassistant.model.ScanResultItem;
import ptassistant.model.TargetParameter;
import ptassistant.ui.MainTabPanel;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Bộ điều phối quét đa luồng đa Host (Coordinator + Baseline Pool + Worker Pool xen kẽ).
 * - Hỗ trợ Capture Baselines độc lập (Timeout cấu hình + 1 Retry tự động, bỏ tick nếu UNREACHABLE) và tái sử dụng.
 * - Hỗ trợ Pause / Continue 3 trạng thái, chỉnh động Threads (scale-up/scale-down ThreadPoolExecutor) & Delay(ms).
 * - Hỗ trợ Stop param on Confirmed (bỏ qua payload còn lại của cặp Endpoint+Param ngay khi đạt CONFIRMED).
 * - Tích hợp Health Guard (5xx Re-probe + Exponential Backoff + Dead Demotion, 429/503 Rate-Limit Auto-Pause)
 *   và Auth Expiry Detection + Refresh Auth & Continue từ Proxy History.
 */
public class ScanManager {

    private record ScanTask(
            EndpointTarget endpoint,
            TargetParameter parameter,
            String inputVal,
            String paramKey
    ) {
    }

    private record DispatchedTask(
            HostBucket bucket,
            ScanTask task
    ) {
    }

    private static final class HostBucket {
        private final String host;
        private final Deque<ScanTask> queue = new ArrayDeque<>();
        private int inFlight = 0;
        private long nextAllowedAtMs = 0L;
        private int consecutiveRateLimitErrors = 0;
        private int consecutiveAuthErrors = 0;
        private final AtomicBoolean authProbing = new AtomicBoolean(false);

        private HostBucket(String host) {
            this.host = (host != null && !host.isBlank()) ? host : "unknown-host";
        }
    }

    private static final class EndpointHealthTracker {
        private int consecutive5xx = 0;
        private int nextProbeThreshold;
        private String last5xxClusterKey = null;
        private String shifted5xxClusterKey = null;
        private int consecutiveShifted5xx = 0;
        private final AtomicBoolean probing = new AtomicBoolean(false);

        private EndpointHealthTracker(int initialThreshold) {
            this.nextProbeThreshold = Math.max(1, initialThreshold);
        }
    }

    private final MontoyaApi api;
    private final BaselineEngine baselineEngine;
    private final TestInputManager testInputManager;
    private final MainTabPanel mainTabPanel;
    private volatile LiveDashboardBridge liveBridge;

    private final Object schedulerLock = new Object();
    private final AtomicBoolean scanning = new AtomicBoolean(false);
    private volatile boolean stopRequested = false;
    private volatile boolean paused = false;
    private volatile int currentDelayMs = 0;
    private volatile int targetThreads = 10;
    private volatile boolean stopOnConfirmed = false;
    private volatile int healthCheckThreshold = 15;
    private volatile int rateLimitThreshold = 10;
    private volatile int authExpireThreshold = 5;
    private volatile long currentBaselineTimeoutMs = BaselineEngine.DEFAULT_BASELINE_TIMEOUT_MS;

    private volatile ExecutorService baselinePool;
    private volatile ThreadPoolExecutor workerPool;
    private volatile Thread coordinatorThread;

    private final AtomicInteger activeWorkerLoops = new AtomicInteger(0);
    private final AtomicBoolean authRefreshing = new AtomicBoolean(false);
    private volatile List<HostBucket> currentActiveBuckets;
    private volatile int[] currentRoundRobinCursor;
    private volatile AtomicInteger currentCompletedTasks;
    private volatile int currentTotalTasks;
    private final Set<String> confirmedParamKeys = ConcurrentHashMap.newKeySet();
    private final Map<String, AuthHeaders> hostAuthOverrides = new ConcurrentHashMap<>();
    private final Map<String, EndpointHealthTracker> endpointHealthTrackers = new ConcurrentHashMap<>();
    private final Set<String> deadEndpointKeys = ConcurrentHashMap.newKeySet();
    private final Set<String> authExpiredHosts = ConcurrentHashMap.newKeySet();

    private final List<ScanResultItem> collectedResults =
            Collections.synchronizedList(new ArrayList<>());

    public ScanManager(MontoyaApi api,
                       BaselineEngine baselineEngine,
                       TestInputManager testInputManager,
                       MainTabPanel mainTabPanel) {
        this.api = Objects.requireNonNull(api, "api không được null");
        this.baselineEngine = Objects.requireNonNull(baselineEngine, "baselineEngine không được null");
        this.testInputManager = Objects.requireNonNull(testInputManager, "testInputManager không được null");
        this.mainTabPanel = Objects.requireNonNull(mainTabPanel, "mainTabPanel không được null");
    }

    public boolean isRunning() {
        return scanning.get();
    }

    public void setLiveDashboardBridge(LiveDashboardBridge liveBridge) {
        this.liveBridge = liveBridge;
    }

    /**
     * Trả về bản sao danh sách kết quả đã thu thập được một cách an toàn luồng.
     */
    public List<ScanResultItem> getCollectedResults() {
        synchronized (collectedResults) {
            return List.copyOf(collectedResults);
        }
    }

    /**
     * Thu thập trước Fresh Baseline & Error Baseline độc lập theo timeout cấu hình (cộng 1 lần tự thử lại),
     * đánh dấu READY hoặc UNREACHABLE (và tự bỏ tick Inject? nếu UNREACHABLE).
     */
    public void captureBaselinesStandalone(List<EndpointTarget> endpoints, long timeoutMs) {
        if (!scanning.compareAndSet(false, true)) {
            logBoth("[!] Đang có một phiên quét hoặc Capture Baselines khác thực thi! Vui lòng đợi hoàn tất hoặc nhấn Stop.");
            return;
        }

        stopRequested = false;
        paused = false;
        final List<EndpointTarget> safeEndpoints = (endpoints != null) ? new ArrayList<>(endpoints) : List.of();
        final long effectiveTimeoutMs = Math.max(1000L, timeoutMs);

        Thread coordinator = new Thread(
                () -> runStandaloneBaselineLoop(safeEndpoints, effectiveTimeoutMs),
                "PT-Baseline-Coordinator"
        );
        coordinator.setDaemon(true);
        this.coordinatorThread = coordinator;
        coordinator.start();
    }

    private void runStandaloneBaselineLoop(List<EndpointTarget> endpoints, long timeoutMs) {
        mainTabPanel.setScanState(MainTabPanel.ScanUiState.RUNNING);
        try {
            if (endpoints.isEmpty()) {
                logBoth("[!] Chưa có Endpoint nào được tick chọn để Capture Baselines.");
                mainTabPanel.setProgressStatus(0, 1, "Ready");
                return;
            }

            int threads = mainTabPanel.getThreads();
            logBoth("\n======================================================================");
            logBoth(String.format(
                    "[*] CAPTURE BASELINES ĐỘC LẬP cho %d endpoint (Timeout: %ds + 1 Retry)...",
                    endpoints.size(), Math.max(1L, timeoutMs / 1000L)
            ));

            List<EndpointTarget> validTargets = executeBaselinePoolPhase(endpoints, threads, timeoutMs, false);
            int readyCount = validTargets.size();
            int totalCount = endpoints.size();

            if (stopRequested) {
                logBoth(String.format("[!] Đã dừng Capture Baselines (%d/%d READY).", readyCount, totalCount));
                mainTabPanel.setProgressStatus(readyCount, totalCount,
                        String.format("Baseline Stopped (%d/%d READY)", readyCount, totalCount));
            } else {
                logBoth(String.format("[+] CAPTURE BASELINES HOÀN TẤT: %d/%d endpoint READY (%d UNREACHABLE).",
                        readyCount, totalCount, Math.max(0, totalCount - readyCount)));
                mainTabPanel.setProgressStatus(totalCount, totalCount,
                        String.format("Baselines Ready (%d/%d READY)", readyCount, totalCount));
            }
            logBoth("======================================================================");
        } catch (InterruptedException ie) {
            Thread.currentThread().interrupt();
            logBoth("[!] Luồng Capture Baselines bị ngắt (Interrupted).");
            mainTabPanel.setProgressStatus(0, 1, "Stopped");
        } catch (Exception ex) {
            api.logging().logToError("[-] ScanManager lỗi khi Capture Baselines: " + ex.getMessage());
            logBoth("[-] Lỗi khi Capture Baselines: " + ex.getMessage());
            mainTabPanel.setProgressStatus(0, 1, "Error");
        } finally {
            ExecutorService bPool = this.baselinePool;
            if (bPool != null && !bPool.isShutdown()) {
                bPool.shutdownNow();
            }
            this.baselinePool = null;
            this.coordinatorThread = null;
            this.paused = false;
            mainTabPanel.setScanState(MainTabPanel.ScanUiState.IDLE);
            scanning.set(false);
        }
    }

    /**
     * Khởi chạy một phiên quét mới trên luồng Coordinator-Thread.
     * Nếu đang có phiên quét khác chạy thì từ chối chạy chồng và ghi thông báo lên Log.
     */
    public void startBatchScan(List<EndpointTarget> targets, String triggerTitle) {
        if (!scanning.compareAndSet(false, true)) {
            logBoth("[!] Đang có một phiên quét khác thực thi! Vui lòng đợi hoàn tất hoặc nhấn Stop.");
            return;
        }

        stopRequested = false;
        paused = false;
        final List<EndpointTarget> safeTargets = (targets != null) ? new ArrayList<>(targets) : List.of();
        final String safeTitle = (triggerTitle != null && !triggerTitle.isBlank()) ? triggerTitle : "Selected Inputs Scan";

        Thread coordinator = new Thread(() -> runCoordinatorLoop(safeTargets, safeTitle), "Coordinator-Thread");
        coordinator.setDaemon(true);
        this.coordinatorThread = coordinator;
        coordinator.start();
    }

    private void runCoordinatorLoop(List<EndpointTarget> targets, String triggerTitle) {
        mainTabPanel.setScanState(MainTabPanel.ScanUiState.RUNNING);
        mainTabPanel.clearOperationalAlert();
        mainTabPanel.clearResultsForNewScan();
        collectedResults.clear();
        confirmedParamKeys.clear();
        endpointHealthTrackers.clear();
        deadEndpointKeys.clear();
        authExpiredHosts.clear();

        int doneCount = 0;
        int totalTasks = 0;
        long scanStartMs = System.currentTimeMillis();
        boolean liveRunStarted = false;
        List<EndpointTarget> paramTargetsForFinish = List.of();
        List<EndpointTarget> validTargetsForFinish = List.of();

        try {
            List<String> baseInputs = testInputManager.getInputs();
            int numThreads = mainTabPanel.getThreads();
            int delayMs = mainTabPanel.getDelayMs();
            long baselineTimeoutMs = Math.max(1000L, mainTabPanel.getBaselineTimeoutSeconds() * 1000L);
            this.currentBaselineTimeoutMs = baselineTimeoutMs;
            boolean preservePrefix = mainTabPanel.isPreservePrefixEnabled();
            boolean appendExt = mainTabPanel.isAppendExtensionEnabled();
            this.stopOnConfirmed = mainTabPanel.isStopOnConfirmedEnabled();
            this.healthCheckThreshold = Math.max(1, mainTabPanel.getHealthCheckThreshold());
            this.rateLimitThreshold = Math.max(1, mainTabPanel.getRateLimitThreshold());
            this.authExpireThreshold = Math.max(1, mainTabPanel.getAuthExpireThreshold());

            logBoth("\n======================================================================");
            logBoth("[*] BẮT ĐẦU PHIÊN QUÉT: " + triggerTitle);
            logBoth(String.format(
                    "    Nguồn Input : %s | PreservePrefix: %s | AppendExt: %s | Threads: %d | Delay: %dms | BaseTimeout: %ds | StopOnConfirmed: %s | Guard(5xx=%d,429=%d,401=%d)",
                    testInputManager.getSourceDescription(), preservePrefix, appendExt,
                    numThreads, delayMs, baselineTimeoutMs / 1000L, stopOnConfirmed,
                    healthCheckThreshold, rateLimitThreshold, authExpireThreshold
            ));

            if (targets.isEmpty()) {
                logBoth("[!] Không có Endpoint / Tham số nào được chọn để quét.");
                mainTabPanel.setProgressStatus(0, 1, "Completed (0/0)");
                logBoth("======================================================================");
                return;
            }

            List<EndpointTarget> paramTargets = new ArrayList<>();
            List<EndpointTarget> zeroParamTargets = new ArrayList<>();
            for (EndpointTarget target : targets) {
                if (target.hasVisibleParams()) {
                    paramTargets.add(target);
                } else {
                    zeroParamTargets.add(target);
                }
            }

            if (!zeroParamTargets.isEmpty()) {
                logBoth("[*] Ghi nhận " + zeroParamTargets.size()
                        + " endpoint (0 tham số hiển thị) để chờ bước Hidden Parameter Discovery:");
                for (EndpointTarget candidate : zeroParamTargets) {
                    HttpRequest req = candidate.getBaseRequest();
                    logBoth("    - [" + candidate.getHost() + " | " + req.method() + "] "
                            + HistoryCollector.extractCleanPath(req));
                }
            }

            if (paramTargets.isEmpty()) {
                logBoth("[!] Không có tham số URL/Body nào trong danh sách quét.");
                mainTabPanel.setProgressStatus(0, 1, "Completed (0/0)");
                logBoth("======================================================================");
                return;
            }

            if (baseInputs.isEmpty()) {
                logBoth("[-] Danh sách chuỗi kiểm thử đang rỗng (0 items). Hãy chọn file .txt khác hoặc bấm 'Built-in'.");
                mainTabPanel.setProgressStatus(0, 1, "Completed (0/0)");
                logBoth("======================================================================");
                return;
            }

            paramTargetsForFinish = paramTargets;
            LiveDashboardBridge bridgeAtStart = this.liveBridge;
            if (bridgeAtStart != null) {
                Set<String> plannedHosts = collectHostPortSet(paramTargets);
                Set<String> plannedTargets = collectTargetKeySet(paramTargets, false);
                int estimatedRequests = Math.max(plannedTargets.size(), plannedTargets.size() * baseInputs.size());
                bridgeAtStart.startLiveRun(triggerTitle, plannedHosts, plannedTargets, estimatedRequests);
                liveRunStarted = true;
            }

            // -----------------------------------------------------------------
            // BƯỚC 1: Thu thập/Tái sử dụng Fresh Baseline & Error Baseline
            // -----------------------------------------------------------------
            logBoth(String.format(
                    "\n[*] BƯỚC 1: Kiểm tra & thiết lập Fresh Baseline / Error Baseline cho %d endpoint (Timeout=%ds, tái sử dụng nếu đã READY)...",
                    paramTargets.size(), baselineTimeoutMs / 1000L
            ));

            List<EndpointTarget> validTargets = executeBaselinePoolPhase(paramTargets, numThreads, baselineTimeoutMs, true);
            validTargetsForFinish = validTargets;

            if (stopRequested) {
                logBoth("[!] Phiên quét đã dừng trong giai đoạn lấy Baseline.");
                mainTabPanel.setProgressStatus(0, 1, "Stopped (0/0)");
                logBoth("======================================================================");
                return;
            }

            if (validTargets.isEmpty()) {
                logBoth("[-] Không có Endpoint nào lấy được Fresh Baseline hợp lệ. Dừng phiên quét.");
                mainTabPanel.setProgressStatus(0, 1, "Completed (0/0)");
                logBoth("======================================================================");
                return;
            }

            // -----------------------------------------------------------------
            // BƯỚC 2: Đóng gói tác vụ vào HostBucket theo từng Host (xoay vòng từng cặp Endpoint+Param bên trong mỗi Host)
            // -----------------------------------------------------------------
            Map<String, List<List<ScanTask>>> hostParamStreams = new LinkedHashMap<>();
            int totalSelectedParams = 0;
            totalTasks = 0;

            synchronized (validTargets) {
                for (EndpointTarget endpoint : validTargets) {
                    String hostKey = endpoint.getHost();
                    List<List<ScanTask>> streamsForHost = hostParamStreams.computeIfAbsent(hostKey, ignored -> new ArrayList<>());
                    String endpointKey = endpoint.getEndpointKey();
                    for (TargetParameter param : endpoint.getParameters()) {
                        List<String> paramInputs = ContextInputBuilder.buildInputsForParam(
                                param, baseInputs, preservePrefix, appendExt
                        );
                        if (!paramInputs.isEmpty()) {
                            totalSelectedParams++;
                            totalTasks += paramInputs.size();
                            String paramKey = endpointKey + "|" + param.getType().name() + "|" + param.getName();
                            List<ScanTask> paramTaskList = new ArrayList<>(paramInputs.size());
                            for (String inputVal : paramInputs) {
                                paramTaskList.add(new ScanTask(endpoint, param, inputVal, paramKey));
                            }
                            streamsForHost.add(paramTaskList);
                        }
                    }
                }
            }

            Map<String, HostBucket> bucketMap = new LinkedHashMap<>();
            for (Map.Entry<String, List<List<ScanTask>>> entry : hostParamStreams.entrySet()) {
                List<List<ScanTask>> streams = entry.getValue();
                if (streams.isEmpty()) {
                    continue;
                }

                HostBucket bucket = bucketMap.computeIfAbsent(entry.getKey(), HostBucket::new);
                int maxDepth = 0;
                for (List<ScanTask> stream : streams) {
                    if (stream.size() > maxDepth) {
                        maxDepth = stream.size();
                    }
                }

                for (int idx = 0; idx < maxDepth; idx++) {
                    for (List<ScanTask> stream : streams) {
                        if (idx < stream.size()) {
                            bucket.queue.addLast(stream.get(idx));
                        }
                    }
                }
            }

            List<HostBucket> activeBuckets = new ArrayList<>();
            for (HostBucket bucket : bucketMap.values()) {
                if (!bucket.queue.isEmpty()) {
                    activeBuckets.add(bucket);
                }
            }

            if (totalTasks == 0 || activeBuckets.isEmpty()) {
                logBoth("[-] Không sinh được tác vụ kiểm thử nào. Dừng phiên quét.");
                mainTabPanel.setProgressStatus(0, 1, "Completed (0/0)");
                logBoth("======================================================================");
                return;
            }

            int clampedThreads = Math.max(1, Math.min(20, numThreads));
            int effectiveThreads = Math.min(clampedThreads, Math.max(1, totalTasks));
            this.targetThreads = effectiveThreads;
            this.currentDelayMs = Math.max(0, delayMs);
            this.paused = false;

            AtomicInteger completedTasks = new AtomicInteger(0);
            this.currentCompletedTasks = completedTasks;
            this.currentTotalTasks = totalTasks;
            this.currentActiveBuckets = activeBuckets;
            this.currentRoundRobinCursor = new int[]{0};
            this.activeWorkerLoops.set(0);

            AtomicInteger threadIndex = new AtomicInteger(1);
            ThreadFactory customThreadFactory = runnable -> {
                Thread worker = new Thread(runnable, "PT-Worker-" + threadIndex.getAndIncrement());
                worker.setDaemon(true);
                return worker;
            };

            logBoth(String.format(
                    "\n[*] BƯỚC 2: Bắt đầu bắn kiểm thử xen kẽ đa Host (%d hosts | %d endpoints | %d selected params | %d total requests | %d workers)...",
                    activeBuckets.size(), validTargets.size(), totalSelectedParams, totalTasks, effectiveThreads
            ));

            ThreadPoolExecutor pool = new ThreadPoolExecutor(
                    effectiveThreads,
                    effectiveThreads,
                    60L,
                    TimeUnit.SECONDS,
                    new LinkedBlockingQueue<>(),
                    customThreadFactory
            );
            this.workerPool = pool;
            mainTabPanel.updateProgress(0, totalTasks, effectiveThreads);
            LiveDashboardBridge bridgeStep2 = this.liveBridge;
            if (bridgeStep2 != null) {
                bridgeStep2.onProgress(0, totalTasks, effectiveThreads, "RUNNING", "Đang quét...");
            }

            final int finalTotalTasks = totalTasks;
            for (int w = 0; w < effectiveThreads; w++) {
                activeWorkerLoops.incrementAndGet();
                try {
                    pool.submit(() -> runInterleavedWorkerLoop(finalTotalTasks));
                } catch (RejectedExecutionException rex) {
                    activeWorkerLoops.decrementAndGet();
                    break;
                }
            }

            // -----------------------------------------------------------------
            // BƯỚC 3: Chờ toàn bộ Worker hoàn tất (không gọi pool.shutdown trước khi xong để hỗ trợ scale-UP lúc PAUSED)
            // -----------------------------------------------------------------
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

            doneCount = completedTasks.get();
            int collectedCount;
            int confirmedCount = 0;
            int notableCount = 0;
            int lowCount = 0;
            int normalCount = 0;
            synchronized (collectedResults) {
                collectedCount = collectedResults.size();
                for (ScanResultItem item : collectedResults) {
                    String tier = item.getFlag();
                    if (ScanResultItem.TIER_CONFIRMED.equalsIgnoreCase(tier)) {
                        confirmedCount++;
                    } else if (ScanResultItem.TIER_NOTABLE.equalsIgnoreCase(tier)) {
                        notableCount++;
                    } else if (ScanResultItem.TIER_LOW.equalsIgnoreCase(tier)) {
                        lowCount++;
                    } else {
                        normalCount++;
                    }
                }
            }

            logBoth("\n----------------------------------------------------------------------");
            if (stopRequested) {
                logBoth(String.format("[!] ĐÃ DỪNG PHIÊN QUÉT: Hoàn thành %d/%d tác vụ | Thu giữ %d kết quả hợp lệ.",
                        doneCount, totalTasks, collectedCount));
                mainTabPanel.setProgressStatus(doneCount, totalTasks,
                        "Stopped (" + doneCount + "/" + totalTasks + ")");
            } else {
                logBoth(String.format("[+] HOÀN TẤT PHIÊN QUÉT: Đã thực thi %d/%d tác vụ | Thu giữ %d kết quả trong bộ nhớ.",
                        doneCount, totalTasks, collectedCount));
                mainTabPanel.setProgressStatus(doneCount, totalTasks,
                        "Completed (" + doneCount + "/" + totalTasks + ")");
            }
            logBoth(String.format("    [TỔNG KẾT PHÂN TẦNG] CONFIRMED: %d | NOTABLE: %d | LOW: %d | NORMAL: %d (Tổng: %d)",
                    confirmedCount, notableCount, lowCount, normalCount, collectedCount));
            logBoth("======================================================================");

        } catch (InterruptedException ie) {
            Thread.currentThread().interrupt();
            logBoth("[!] Luồng điều phối bị ngắt (Interrupted).");
            mainTabPanel.setProgressStatus(doneCount, totalTasks,
                    "Stopped (" + doneCount + "/" + totalTasks + ")");
        } catch (Exception ex) {
            api.logging().logToError("[-] ScanManager lỗi ngoài dự kiến: " + ex.getMessage());
            logBoth("[-] Lỗi trong quá trình điều phối quét: " + ex.getMessage());
            mainTabPanel.setProgressStatus(doneCount, totalTasks, "Error");
        } finally {
            if (liveRunStarted) {
                LiveDashboardBridge finishBridge = this.liveBridge;
                if (finishBridge != null) {
                    Set<String> finalHosts = !validTargetsForFinish.isEmpty()
                            ? collectHostPortSet(validTargetsForFinish)
                            : collectHostPortSet(paramTargetsForFinish);
                    Set<String> scannedTargets = collectTargetKeySet(validTargetsForFinish, true);
                    List<ResultCluster> finalClusters = mainTabPanel.getClustersSnapshotSafe();
                    int rawReqs = Math.max(doneCount, mainTabPanel.getTotalRawRequestsCountSafe());
                    int hiddenCount = mainTabPanel.getHiddenParamsCountSafe();
                    long elapsedDurationMs = Math.max(0L, System.currentTimeMillis() - scanStartMs);
                    finishBridge.finishLiveRun(
                            finalHosts,
                            scannedTargets,
                            finalClusters,
                            rawReqs,
                            hiddenCount,
                            elapsedDurationMs,
                            stopRequested
                    );
                }
            }
            this.paused = false;
            synchronized (schedulerLock) {
                schedulerLock.notifyAll();
            }
            ExecutorService bPool = this.baselinePool;
            if (bPool != null && !bPool.isShutdown()) {
                bPool.shutdownNow();
            }
            this.baselinePool = null;

            ThreadPoolExecutor pool = this.workerPool;
            if (pool != null && !pool.isShutdown()) {
                pool.shutdownNow();
            }
            this.workerPool = null;
            this.currentActiveBuckets = null;
            this.currentRoundRobinCursor = null;
            this.currentCompletedTasks = null;
            this.currentTotalTasks = 0;
            this.activeWorkerLoops.set(0);
            this.confirmedParamKeys.clear();
            this.endpointHealthTrackers.clear();
            this.deadEndpointKeys.clear();
            this.authExpiredHosts.clear();
            this.coordinatorThread = null;
            mainTabPanel.setScanState(MainTabPanel.ScanUiState.IDLE);
            scanning.set(false);
        }
    }

    /**
     * Điều phối luồng nền chạy Baseline Pool (song song đa Host, tuần tự trong từng Host).
     */
    private List<EndpointTarget> executeBaselinePoolPhase(List<EndpointTarget> endpoints,
                                                          int requestedThreads,
                                                          long timeoutMs,
                                                          boolean reuseExisting) throws InterruptedException {
        Map<String, List<EndpointTarget>> targetsByHost = new LinkedHashMap<>();
        for (EndpointTarget endpoint : endpoints) {
            targetsByHost.computeIfAbsent(endpoint.getHost(), ignored -> new ArrayList<>()).add(endpoint);
        }

        int hostCount = targetsByHost.size();
        int baselineThreads = Math.min(hostCount, Math.max(1, requestedThreads));
        int totalBaselineEndpoints = endpoints.size();

        List<EndpointTarget> validTargets = new ArrayList<>();
        AtomicInteger baselineProcessed = new AtomicInteger(0);
        Object baselineProgressLock = new Object();

        mainTabPanel.setProgressStatus(
                0,
                totalBaselineEndpoints,
                String.format("Capturing Baselines (0/%d across %d hosts | timeout=%ds)...",
                        totalBaselineEndpoints, hostCount, Math.max(1L, timeoutMs / 1000L))
        );

        AtomicInteger baselineThreadIdx = new AtomicInteger(1);
        ThreadFactory baselineThreadFactory = runnable -> {
            Thread thread = new Thread(runnable, "PT-Baseline-" + baselineThreadIdx.getAndIncrement());
            thread.setDaemon(true);
            return thread;
        };

        ExecutorService bPool = Executors.newFixedThreadPool(baselineThreads, baselineThreadFactory);
        this.baselinePool = bPool;
        try {
            for (Map.Entry<String, List<EndpointTarget>> entry : targetsByHost.entrySet()) {
                if (stopRequested || Thread.currentThread().isInterrupted()) {
                    break;
                }
                String host = entry.getKey();
                List<EndpointTarget> hostEndpoints = entry.getValue();
                bPool.submit(() -> captureBaselinesForHost(
                        host,
                        hostEndpoints,
                        validTargets,
                        baselineProcessed,
                        totalBaselineEndpoints,
                        baselineProgressLock,
                        timeoutMs,
                        reuseExisting
                ));
            }

            bPool.shutdown();
            while (!bPool.awaitTermination(250, TimeUnit.MILLISECONDS)) {
                if (stopRequested) {
                    bPool.shutdownNow();
                    bPool.awaitTermination(2, TimeUnit.SECONDS);
                    break;
                }
            }
        } finally {
            bPool.shutdownNow();
            this.baselinePool = null;
        }
        return validTargets;
    }

    /**
     * Thu thập tuần tự Valid Baseline & Error Baseline cho các endpoint thuộc cùng 1 Host.
     */
    private void captureBaselinesForHost(String host,
                                         List<EndpointTarget> hostEndpoints,
                                         List<EndpointTarget> validTargets,
                                         AtomicInteger baselineProcessed,
                                         int totalBaselineEndpoints,
                                         Object baselineProgressLock,
                                         long timeoutMs,
                                         boolean reuseExisting) {
        for (EndpointTarget endpoint : hostEndpoints) {
            if (stopRequested || Thread.currentThread().isInterrupted()) {
                break;
            }

            HttpRequest baseReq = endpoint.getBaseRequest();
            String cleanPath = HistoryCollector.extractCleanPath(baseReq);

            try {
                BaselineProfile validBaseline = reuseExisting && endpoint.hasValidBaseline()
                        ? endpoint.getBaseline()
                        : null;

                if (validBaseline != null) {
                    endpoint.setBaseStatusText(BaselineEngine.formatBaseStatus(validBaseline));
                    logBoth(String.format("    [*] Tái sử dụng Valid Baseline [%s | %s %s] -> %s",
                            host, baseReq.method(), cleanPath, validBaseline.toSummaryString()));
                } else {
                    validBaseline = baselineEngine.captureFreshBaseline(
                            api, baseReq, timeoutMs, hostAuthOverrides.get(host)
                    );
                    if (stopRequested || Thread.currentThread().isInterrupted()) {
                        break;
                    }
                    if (validBaseline != null) {
                        endpoint.setBaseline(validBaseline);
                        endpoint.setBaseStatusText(BaselineEngine.formatBaseStatus(validBaseline));
                        endpoint.setHealthState(EndpointTarget.HealthState.READY);
                        logBoth(String.format("    [+] Valid Baseline OK [%s | %s %s] -> %s",
                                host, baseReq.method(), cleanPath, validBaseline.toSummaryString()));
                    } else {
                        endpoint.setBaseStatusText("TIMEOUT / ERR");
                        endpoint.setHealthState(EndpointTarget.HealthState.UNREACHABLE);
                        mainTabPanel.notifyEndpointBaselineUpdated(endpoint, true);
                        String errMsg = String.format(
                                "Endpoint [%s | %s %s] unreachable/timeout sau 2 lần thử Capture Baseline -> Tự bỏ tick Inject?.",
                                host, baseReq.method(), cleanPath
                        );
                        logBoth("    [!] UNREACHABLE [" + host + " | " + baseReq.method() + " " + cleanPath + "]: Timeout/Lỗi sau 2 lần thử -> Tự động bỏ tick Inject?.");
                        emitOperationalAlert(
                                "BASELINE_UNREACHABLE",
                                "WARNING",
                                DashboardPayloadBuilder.formatHostWithPort(baseReq, host),
                                baseReq.method() + " " + cleanPath,
                                errMsg,
                                null
                        );
                        continue;
                    }
                }

                for (TargetParameter param : endpoint.getParameters()) {
                    if (stopRequested || Thread.currentThread().isInterrupted()) {
                        break;
                    }
                    if (reuseExisting && endpoint.getErrorBaseline(param) != null) {
                        logBoth(String.format("        [*] Tái sử dụng Error Baseline [%s | param=%s (%s)]",
                                host, param.getName(), param.getType().name()));
                        continue;
                    }
                    BaselineProfile errProfile = baselineEngine.captureErrorBaseline(api, baseReq, param, timeoutMs);
                    if (stopRequested || Thread.currentThread().isInterrupted()) {
                        break;
                    }
                    if (errProfile != null) {
                        endpoint.setErrorBaseline(param, errProfile);
                        logBoth(String.format("        [+] Error Baseline OK [%s | param=%s (%s)] -> %s",
                                host, param.getName(), param.getType().name(), errProfile.toSummaryString()));
                    } else {
                        logBoth(String.format("        [-] Không lấy được Error Baseline [%s | param=%s (%s)]",
                                host, param.getName(), param.getType().name()));
                    }
                }

                if (!stopRequested && !Thread.currentThread().isInterrupted()) {
                    synchronized (validTargets) {
                        validTargets.add(endpoint);
                    }
                    mainTabPanel.notifyEndpointBaselineUpdated(endpoint, false);
                }
            } finally {
                synchronized (baselineProgressLock) {
                    int doneBaselines = baselineProcessed.incrementAndGet();
                    mainTabPanel.setProgressStatus(
                            doneBaselines,
                            totalBaselineEndpoints,
                            String.format("Capturing Baselines (%d/%d): %s %s %s",
                                    doneBaselines, totalBaselineEndpoints, host, baseReq.method(), cleanPath)
                    );
                }
            }
        }
    }

    private static boolean hasPendingQueueWorkLocked(List<HostBucket> buckets) {
        if (buckets == null) {
            return false;
        }
        for (HostBucket bucket : buckets) {
            if (!bucket.queue.isEmpty()) {
                return true;
            }
        }
        return false;
    }

    private static boolean hasInFlightOrQueueWorkLocked(List<HostBucket> buckets) {
        if (buckets == null) {
            return false;
        }
        for (HostBucket bucket : buckets) {
            if (!bucket.queue.isEmpty() || bucket.inFlight > 0) {
                return true;
            }
        }
        return false;
    }

    /**
     * Vòng lặp của mỗi PT-Worker-X lấy tác vụ xen kẽ từ các HostBucket
     * và luôn đảm bảo gọi onTaskFinished(...) trong khối finally.
     */
    private void runInterleavedWorkerLoop(int totalTasks) {
        boolean decrementedInPoll = false;
        try {
            while (!stopRequested && !Thread.currentThread().isInterrupted()) {
                DispatchedTask dispatched = pollNextInterleavedTask();
                if (dispatched == null) {
                    decrementedInPoll = true;
                    break;
                }

                int responseStatusCode = -1;
                String hostWithPort = DashboardPayloadBuilder.formatHostWithPort(
                        dispatched.task().endpoint().getBaseRequest(),
                        dispatched.bucket().host
                );
                try {
                    responseStatusCode = executeSingleTestTask(dispatched.task(), dispatched.bucket(), totalTasks);
                } finally {
                    try {
                        evaluateRateLimitGuard(dispatched.bucket(), hostWithPort, responseStatusCode);
                    } finally {
                        onTaskFinished(dispatched.bucket());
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

    /**
     * Chọn tác vụ tiếp theo theo chiến lược Least-In-Flight Round-Robin trên schedulerLock,
     * đồng thời hỗ trợ Pause/Continue, giảm luồng động, đọc Delay động và bỏ qua Dead Endpoint / Stop-param-on-Confirmed.
     */
    private DispatchedTask pollNextInterleavedTask() {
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

                // Giảm luồng động êm đẹp sau khi thoát Pause (hoặc khi targetThreads < activeWorkerLoops)
                if (activeWorkerLoops.get() > targetThreads) {
                    activeWorkerLoops.decrementAndGet();
                    schedulerLock.notifyAll();
                    return null;
                }

                boolean anyPendingWork = false;
                HostBucket bestBucket = null;
                int bestIndex = -1;
                long minWaitMs = Long.MAX_VALUE;
                long now = System.currentTimeMillis();

                int startCursor = cursorRef[0];
                for (int offset = 0; offset < size; offset++) {
                    int idx = (startCursor + offset) % size;
                    HostBucket bucket = buckets.get(idx);
                    if (bucket.queue.isEmpty()) {
                        continue;
                    }

                    anyPendingWork = true;
                    if (now >= bucket.nextAllowedAtMs) {
                        if (bestBucket == null || bucket.inFlight < bestBucket.inFlight) {
                            bestBucket = bucket;
                            bestIndex = idx;
                        }
                    } else {
                        long waitNeeded = bucket.nextAllowedAtMs - now;
                        if (waitNeeded < minWaitMs) {
                            minWaitMs = waitNeeded;
                        }
                    }
                }

                if (bestBucket != null) {
                    ScanTask task = bestBucket.queue.pollFirst();
                    if (task != null) {
                        if (deadEndpointKeys.contains(task.endpoint().getEndpointKey())
                                || (stopOnConfirmed && confirmedParamKeys.contains(task.paramKey()))) {
                            int done = (currentCompletedTasks != null)
                                    ? currentCompletedTasks.incrementAndGet()
                                    : 0;
                            int activeW = Math.max(1, activeWorkerLoops.get());
                            mainTabPanel.updateProgress(done, currentTotalTasks, activeW);
                            LiveDashboardBridge bridgeSkip = this.liveBridge;
                            if (bridgeSkip != null) {
                                bridgeSkip.onProgress(done, currentTotalTasks, activeW, paused ? "PAUSED" : "RUNNING", "");
                            }
                            cursorRef[0] = (bestIndex + 1) % size;
                            continue;
                        }

                        bestBucket.inFlight++;
                        int baseDelayMs = this.currentDelayMs;
                        if (baseDelayMs > 0) {
                            bestBucket.nextAllowedAtMs = now + baseDelayMs;
                        }
                        cursorRef[0] = (bestIndex + 1) % size;
                        return new DispatchedTask(bestBucket, task);
                    }
                }

                if (!anyPendingWork) {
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
     * Module 2.2: Theo dõi chuỗi lỗi 429/503/Timeout liên tiếp trên HostBucket để Auto-Pause khi vượt ngưỡng.
     */
    private void evaluateRateLimitGuard(HostBucket bucket, String hostWithPort, int statusCode) {
        if (bucket == null || stopRequested) {
            return;
        }

        boolean triggerRateLimitPause = false;
        int limitThreshold = Math.max(1, this.rateLimitThreshold);

        synchronized (schedulerLock) {
            if (!stopRequested) {
                if (statusCode == 429 || statusCode == 503 || statusCode == -1) {
                    bucket.consecutiveRateLimitErrors++;
                    if (bucket.consecutiveRateLimitErrors >= limitThreshold && !paused) {
                        bucket.consecutiveRateLimitErrors = 0;
                        triggerRateLimitPause = true;
                    }
                } else {
                    bucket.consecutiveRateLimitErrors = 0;
                }
            }
        }

        if (triggerRateLimitPause) {
            String msg = String.format(
                    "Host [%s] gặp %d lỗi 429/503/Timeout liên tiếp -> Auto-Pause. Hãy giảm Threads hoặc tăng Delay (ms) rồi bấm Continue.",
                    bucket.host, limitThreshold
            );
            pauseScanWithAlert(
                    "RATE_LIMIT",
                    msg,
                    hostWithPort,
                    "",
                    statusCode > 0 ? statusCode : null
            );
        }
    }

    /**
     * Cập nhật trạng thái HostBucket sau khi hoàn tất 1 request (giảm inFlight và đánh thức worker).
     */
    private void onTaskFinished(HostBucket bucket) {
        if (bucket == null) {
            return;
        }

        synchronized (schedulerLock) {
            bucket.inFlight = Math.max(0, bucket.inFlight - 1);
            schedulerLock.notifyAll();
        }
    }

    /**
     * Thực thi 1 tác vụ kiểm thử đơn lẻ trên luồng PT-Worker-X và trả về HTTP status code (hoặc -1 nếu lỗi/không phản hồi).
     */
    private int executeSingleTestTask(ScanTask task, HostBucket bucket, int totalTasks) {
        if (stopRequested || Thread.currentThread().isInterrupted()) {
            return -1;
        }

        EndpointTarget endpoint = task.endpoint();
        TargetParameter param = task.parameter();
        String inputVal = task.inputVal();
        String workerName = Thread.currentThread().getName();
        HttpRequest baseReq = endpoint.getBaseRequest();
        String host = endpoint.getHost();
        String cleanPath = HistoryCollector.extractCleanPath(baseReq);
        AtomicInteger completedCounter = this.currentCompletedTasks;

        try {
            AuthHeaders authOverride = hostAuthOverrides.get(host);
            HttpRequest mutatedReq = RequestMutator.mutateParameter(baseReq, param, inputVal, authOverride);

            long startMs = System.currentTimeMillis();
            HttpRequestResponse reqResp = api.http().sendRequest(mutatedReq);
            long elapsedMs = System.currentTimeMillis() - startMs;

            if (stopRequested) {
                return -1;
            }

            int done = (completedCounter != null) ? completedCounter.incrementAndGet() : 0;
            int activeW = Math.max(1, activeWorkerLoops.get());
            mainTabPanel.updateProgress(done, totalTasks, activeW);
            LiveDashboardBridge bridgeProg = this.liveBridge;
            if (bridgeProg != null) {
                bridgeProg.onProgress(done, totalTasks, activeW, paused ? "PAUSED" : "RUNNING", "");
            }

            if (reqResp != null && reqResp.hasResponse() && reqResp.response() != null) {
                HttpRequest actualSentReq = (reqResp.request() != null) ? reqResp.request() : mutatedReq;
                HttpResponse rawResponse = reqResp.response();
                ScanResultItem resultItem = new ScanResultItem(
                        workerName,
                        endpoint,
                        param,
                        inputVal,
                        actualSentReq,
                        rawResponse,
                        elapsedMs
                );
                int statusCode = resultItem.getStatusCode();

                ResponseAnalyzer.evaluate(
                        resultItem,
                        endpoint.getBaseline(),
                        endpoint.getErrorBaseline(param)
                );

                collectedResults.add(resultItem);
                mainTabPanel.addScanResultRow(resultItem);

                if (stopOnConfirmed && ScanResultItem.TIER_CONFIRMED.equalsIgnoreCase(resultItem.getFlag())) {
                    if (confirmedParamKeys.add(task.paramKey())) {
                        logBoth(String.format(
                                "[+] CONFIRMED trên [%s | %s | param=%s] -> Sẽ bỏ qua các payload còn lại của tham số này.",
                                host, cleanPath, param.getName()
                        ));
                    }
                }

                logBoth(String.format(
                        Locale.US,
                        "[%s] [%s] %s %s | param=%s | input=%s -> Status=%d | Len=%d (%+.1f%%) | Lines=%d | Words=%d | %dms | [%s: %s]",
                        workerName,
                        host,
                        baseReq.method(),
                        cleanPath,
                        param.getName(),
                        inputVal,
                        statusCode,
                        resultItem.getContentLength(),
                        resultItem.getLengthDiffPercent(),
                        resultItem.getLineCount(),
                        resultItem.getWordCount(),
                        resultItem.getResponseTimeMs(),
                        resultItem.getFlag(),
                        resultItem.getReason()
                ));

                // Module 2.1: Endpoint Health Guard (500/502/504 Re-probe & Dead Endpoint Demotion)
                evaluateEndpointHealthGuard(endpoint, resultItem, cleanPath);

                // Module 4.1: Auth Expiry Detection (401 / Login Redirect)
                evaluateAuthExpiryGuard(endpoint, bucket, rawResponse);

                return statusCode;
            } else {
                logBoth(String.format(
                        "[%s] [%s] %s %s | param=%s | input=%s -> [NO RESPONSE] | %dms",
                        workerName,
                        host,
                        baseReq.method(),
                        cleanPath,
                        param.getName(),
                        inputVal,
                        elapsedMs
                ));
                return -1;
            }
        } catch (Exception ex) {
            if (!stopRequested) {
                int done = (completedCounter != null) ? completedCounter.incrementAndGet() : 0;
                mainTabPanel.updateProgress(done, totalTasks, Math.max(1, activeWorkerLoops.get()));
                logBoth(String.format(
                        "[%s] [%s] %s %s | param=%s | input=%s -> [ERROR: %s]",
                        workerName,
                        host,
                        baseReq.method(),
                        cleanPath,
                        param.getName(),
                        inputVal,
                        ex.getMessage()
                ));
            }
            return -1;
        }
    }

    /**
     * Module 2.1: Giám sát sức khỏe từng Endpoint qua chuỗi lỗi 500/502/504 liên tiếp và ngoại lệ đổi ClusterKey.
     */
    private void evaluateEndpointHealthGuard(EndpointTarget endpoint, ScanResultItem item, String cleanPath) {
        if (endpoint == null || item == null || stopRequested) {
            return;
        }
        String endpointKey = endpoint.getEndpointKey();
        if (deadEndpointKeys.contains(endpointKey)) {
            return;
        }

        int status = item.getStatusCode();
        boolean isHealth5xx = (status == 500 || status == 502 || status == 504);
        int baseThreshold = Math.max(1, this.healthCheckThreshold);
        EndpointHealthTracker tracker = endpointHealthTrackers.computeIfAbsent(
                endpointKey, k -> new EndpointHealthTracker(baseThreshold)
        );

        boolean triggerProbe = false;
        synchronized (tracker) {
            if (!isHealth5xx) {
                tracker.consecutive5xx = 0;
                tracker.shifted5xxClusterKey = null;
                tracker.consecutiveShifted5xx = 0;
                return;
            }

            tracker.consecutive5xx++;
            String clusterKey = item.getClusterKey();
            if (tracker.nextProbeThreshold > baseThreshold
                    && tracker.last5xxClusterKey != null
                    && !tracker.last5xxClusterKey.equals(clusterKey)) {
                if (Objects.equals(tracker.shifted5xxClusterKey, clusterKey)) {
                    tracker.consecutiveShifted5xx++;
                } else {
                    tracker.shifted5xxClusterKey = clusterKey;
                    tracker.consecutiveShifted5xx = 1;
                }
                if (tracker.consecutiveShifted5xx >= baseThreshold) {
                    triggerProbe = true;
                }
            } else {
                tracker.shifted5xxClusterKey = null;
                tracker.consecutiveShifted5xx = 0;
            }

            if (tracker.consecutive5xx >= tracker.nextProbeThreshold) {
                triggerProbe = true;
            }
        }

        if (!triggerProbe || !tracker.probing.compareAndSet(false, true)) {
            return;
        }

        String host = endpoint.getHost();
        HttpRequest baseReq = endpoint.getBaseRequest();
        try {
            if (stopRequested || deadEndpointKeys.contains(endpointKey)) {
                return;
            }

            AuthHeaders authOverride = hostAuthOverrides.get(host);
            BaselineProfile reProbe = baselineEngine.captureFreshBaseline(
                    api, baseReq, currentBaselineTimeoutMs, authOverride
            );
            BaselineProfile validBaseline = endpoint.getBaseline();

            boolean probeFailed = (reProbe == null)
                    || (reProbe.getStatusCode() >= 500)
                    || (validBaseline != null
                        && validBaseline.getStatusCode() < 400
                        && reProbe.getStatusCode() != validBaseline.getStatusCode());

            if (probeFailed) {
                endpoint.setHealthState(EndpointTarget.HealthState.DEAD);
                if (reProbe != null) {
                    endpoint.setBaseStatusText(reProbe.getStatusCode() + " (DEAD)");
                } else {
                    endpoint.setBaseStatusText("TIMEOUT / DEAD");
                }
                mainTabPanel.notifyEndpointBaselineUpdated(endpoint, false);

                boolean newlyMarkedDead = deadEndpointKeys.add(endpointKey);
                mainTabPanel.demoteEndpoint5xxClusters(
                        endpoint,
                        "INFRA_ERROR: Endpoint died during scan (Re-probe failed)"
                );

                if (newlyMarkedDead) {
                    String msg = String.format(
                            "Endpoint [%s | %s %s] đã chết trong lúc quét (Re-probe=%s) -> Bỏ qua payload còn lại và hạ cụm 5xx sang LOW.",
                            host, baseReq.method(), cleanPath,
                            (reProbe != null) ? String.valueOf(reProbe.getStatusCode()) : "TIMEOUT"
                    );
                    logBoth("[-] ENDPOINT_DEAD: " + msg);
                    mainTabPanel.showOperationalAlert("ENDPOINT_DEAD", msg);
                    String hostWithPort = DashboardPayloadBuilder.formatHostWithPort(baseReq, host);
                    emitOperationalAlert(
                            "ENDPOINT_DEAD",
                            "CRITICAL",
                            hostWithPort,
                            baseReq.method() + " " + cleanPath,
                            msg,
                            (reProbe != null) ? reProbe.getStatusCode() : null
                    );
                    synchronized (schedulerLock) {
                        schedulerLock.notifyAll();
                    }
                }
            } else {
                int updatedThreshold;
                synchronized (tracker) {
                    if (tracker.nextProbeThreshold >= 10_000) {
                        tracker.consecutive5xx = 0;
                    }
                    tracker.nextProbeThreshold = Math.min(10_000, tracker.nextProbeThreshold * 4);
                    tracker.last5xxClusterKey = item.getClusterKey();
                    tracker.shifted5xxClusterKey = null;
                    tracker.consecutiveShifted5xx = 0;
                    updatedThreshold = tracker.nextProbeThreshold;
                }
                logBoth(String.format(
                        "[i] Health Guard [%s | %s]: Re-probe OK (Endpoint vẫn sống). Tăng ngưỡng kiểm tra tiếp theo lên %d.",
                        host, cleanPath, updatedThreshold
                ));
            }
        } finally {
            tracker.probing.set(false);
        }
    }

    /**
     * Module 4.1: Phát hiện hết hạn phiên (401 hoặc Redirect về /login, /signin, /auth) trên Host.
     */
    private void evaluateAuthExpiryGuard(EndpointTarget endpoint, HostBucket bucket, HttpResponse rawResponse) {
        if (endpoint == null || bucket == null || rawResponse == null || stopRequested) {
            return;
        }
        BaselineProfile validBaseline = endpoint.getBaseline();
        if (validBaseline == null || isAuthExpiredResponse(validBaseline.getRawResponse())) {
            return;
        }

        String host = endpoint.getHost();
        int threshold = Math.max(1, this.authExpireThreshold);
        boolean expired = isAuthExpiredResponse(rawResponse);
        boolean triggerAuthProbe = false;

        synchronized (schedulerLock) {
            if (!stopRequested) {
                if (expired) {
                    bucket.consecutiveAuthErrors++;
                    if (bucket.consecutiveAuthErrors >= threshold
                            && !paused
                            && !authExpiredHosts.contains(host)) {
                        triggerAuthProbe = true;
                    }
                } else {
                    bucket.consecutiveAuthErrors = 0;
                }
            }
        }

        if (!triggerAuthProbe || !bucket.authProbing.compareAndSet(false, true)) {
            return;
        }

        try {
            if (stopRequested || paused) {
                return;
            }
            AuthHeaders currentAuth = hostAuthOverrides.get(host);
            BaselineProfile reProbe = baselineEngine.captureFreshBaseline(
                    api, endpoint.getBaseRequest(), currentBaselineTimeoutMs, currentAuth
            );

            synchronized (schedulerLock) {
                bucket.consecutiveAuthErrors = 0;
            }

            if (reProbe != null && isAuthExpiredResponse(reProbe.getRawResponse()) && !stopRequested) {
                authExpiredHosts.add(host);
                String hostWithPort = DashboardPayloadBuilder.formatHostWithPort(endpoint.getBaseRequest(), host);
                String epLabel = endpoint.getBaseRequest().method() + " " + HistoryCollector.extractCleanPath(endpoint.getBaseRequest());
                pauseScanWithAlert(
                        "AUTH_EXPIRED",
                        String.format(
                                "Host [%s] có dấu hiệu hết hạn phiên đăng nhập (Re-probe HTTP %d). Hãy đăng nhập lại trên Burp Browser rồi bấm 'Refresh Auth & Continue'.",
                                host, reProbe.getStatusCode()
                        ),
                        hostWithPort,
                        epLabel,
                        reProbe.getStatusCode()
                );
            }
        } finally {
            bucket.authProbing.set(false);
        }
    }

    public boolean isPaused() {
        return paused;
    }

    /**
     * Tạm dừng phiên quét đang chạy ở bước Worker (không dừng tiến trình đang bay dở, giữ nguyên trạng thái để chỉnh Threads/Delay).
     */
    public void pauseScan() {
        if (!scanning.get() || paused) {
            return;
        }
        ThreadPoolExecutor pool = this.workerPool;
        if (pool == null || pool.isShutdown()) {
            logBoth("[!] Chỉ có thể Pause khi đang ở giai đoạn Scan Worker (dùng Stop để hủy lúc Capture Baselines).");
            return;
        }
        pauseScanWithAlert(null, "Đã tạm dừng phiên quét (có thể chỉnh Threads / Delay rồi bấm Continue).");
    }

    private void pauseScanWithAlert(String alertType, String alertMessage) {
        pauseScanWithAlert(alertType, alertMessage, "", "", null);
    }

    private void pauseScanWithAlert(String alertType,
                                    String alertMessage,
                                    String hostWithPort,
                                    String endpointLabel,
                                    Integer statusCode) {
        synchronized (schedulerLock) {
            if (!scanning.get() || paused || stopRequested) {
                return;
            }
            ThreadPoolExecutor pool = this.workerPool;
            if (pool == null || pool.isShutdown()) {
                return;
            }
            paused = true;
            schedulerLock.notifyAll();
        }

        mainTabPanel.setScanState(MainTabPanel.ScanUiState.PAUSED);

        int done = (currentCompletedTasks != null) ? currentCompletedTasks.get() : 0;
        int total = Math.max(0, currentTotalTasks);
        mainTabPanel.setProgressStatus(done, Math.max(1, total), String.format("Paused (%d/%d)", done, total));

        LiveDashboardBridge bridgePause = this.liveBridge;
        if (bridgePause != null) {
            bridgePause.onProgress(done, Math.max(1, total), 0, "PAUSED", alertMessage);
        }

        if (alertType != null && !alertType.isBlank()) {
            mainTabPanel.showOperationalAlert(alertType, alertMessage);
            logBoth("[!] " + alertType + ": " + alertMessage);
            String sev = ("ENDPOINT_DEAD".equals(alertType) || "AUTH_EXPIRED".equals(alertType))
                    ? "CRITICAL"
                    : ("RATE_LIMIT".equals(alertType) ? "HIGH" : "INFO");
            emitOperationalAlert(alertType, sev, hostWithPort, endpointLabel, alertMessage, statusCode);
        } else if (alertMessage != null && !alertMessage.isBlank()) {
            logBoth("[!] " + alertMessage);
            emitOperationalAlert("SCAN_PAUSED", "INFO", hostWithPort, endpointLabel, alertMessage, statusCode);
        }
    }

    /**
     * Làm mới Cookie/Authorization từ Proxy History (trên luồng nền) cho các Host hết hạn phiên (hoặc toàn bộ Host đang quét),
     * áp dụng vào hostAuthOverrides và tự động tiếp tục phiên quét nếu tìm thấy Auth hợp lệ mới.
     */
    public void refreshAuthAndContinue(int newThreads, int newDelayMs) {
        if (!scanning.get() || !paused) {
            logBoth("[!] Refresh Auth & Continue chỉ khả dụng khi phiên quét đang ở trạng thái PAUSED.");
            return;
        }
        if (!authRefreshing.compareAndSet(false, true)) {
            return;
        }

        Thread refreshThread = new Thread(() -> {
            try {
                Set<String> targetHosts = new LinkedHashSet<>(authExpiredHosts);
                if (targetHosts.isEmpty()) {
                    List<HostBucket> buckets = this.currentActiveBuckets;
                    if (buckets != null) {
                        for (HostBucket b : buckets) {
                            targetHosts.add(b.host);
                        }
                    }
                }

                if (targetHosts.isEmpty()) {
                    logBoth("[!] Không có Host mục tiêu nào đang hoạt động để làm mới Auth.");
                    return;
                }

                List<ProxyHttpRequestResponse> history = api.proxy().history();
                if (history == null || history.isEmpty()) {
                    logBoth("[!] Proxy History đang trống. Hãy đăng nhập lại trên Burp Browser rồi thử bấm 'Refresh Auth & Continue'.");
                    mainTabPanel.showOperationalAlert(
                            "AUTH_EXPIRED",
                            "Proxy History đang trống. Hãy đăng nhập lại trên Burp Browser rồi bấm 'Refresh Auth & Continue'."
                    );
                    return;
                }

                int refreshedCount = 0;
                for (String host : targetHosts) {
                    AuthHeaders foundAuth = findLatestValidAuthForHost(history, host);
                    if (foundAuth != null && foundAuth.hasAny()) {
                        hostAuthOverrides.put(host, foundAuth);
                        authExpiredHosts.remove(host);

                        synchronized (schedulerLock) {
                            List<HostBucket> buckets = this.currentActiveBuckets;
                            if (buckets != null) {
                                for (HostBucket b : buckets) {
                                    if (host.equalsIgnoreCase(b.host)) {
                                        b.consecutiveAuthErrors = 0;
                                    }
                                }
                            }
                        }

                        logBoth("[+] Đã cập nhật Cookie/Authorization mới cho Host '" + host
                                + "' từ request [" + foundAuth.sourceLabel() + "]");
                        refreshedCount++;
                    }
                }

                if (refreshedCount > 0) {
                    mainTabPanel.clearOperationalAlert();
                    emitOperationalAlert(
                            "AUTH_REFRESHED",
                            "INFO",
                            String.join(", ", targetHosts),
                            "",
                            "Đã làm mới Cookie/Authorization từ Proxy History và tự động tiếp tục quét.",
                            null
                    );
                    resumeScan(newThreads, newDelayMs);
                } else {
                    String msg = "Không tìm thấy request đăng nhập hợp lệ (Cookie/Authorization mới) trong Proxy History cho: "
                            + String.join(", ", targetHosts) + ". Hãy đăng nhập lại trên Burp Browser trước!";
                    logBoth("[!] " + msg);
                    mainTabPanel.showOperationalAlert("AUTH_EXPIRED", msg);
                }
            } catch (Exception ex) {
                logBoth("[-] Lỗi khi Refresh Auth từ Proxy History: " + ex.getMessage());
            } finally {
                authRefreshing.set(false);
            }
        }, "PT-Auth-Refresh");
        refreshThread.setDaemon(true);
        refreshThread.start();
    }

    private static AuthHeaders findLatestValidAuthForHost(List<ProxyHttpRequestResponse> history, String targetHost) {
        if (history == null || targetHost == null || targetHost.isBlank()) {
            return null;
        }

        for (int i = history.size() - 1; i >= 0; i--) {
            ProxyHttpRequestResponse item = history.get(i);
            if (item == null) {
                continue;
            }
            HttpRequest req = (item.finalRequest() != null) ? item.finalRequest() : item.request();
            if (req == null) {
                continue;
            }

            String reqHost = HistoryCollector.extractHost(req);
            if ("unknown-host".equals(reqHost) && item.httpService() != null && item.httpService().host() != null) {
                reqHost = item.httpService().host().trim().toLowerCase(Locale.ROOT);
            }
            if (!targetHost.equalsIgnoreCase(reqHost)) {
                continue;
            }

            HttpResponse resp = item.hasResponse() ? item.response() : null;
            if (resp != null && isAuthExpiredResponse(resp)) {
                continue;
            }

            String cookie = readHeaderIgnoreCase(req, "Cookie");
            String authorization = readHeaderIgnoreCase(req, "Authorization");
            String label = req.method() + " " + HistoryCollector.extractCleanPath(req);
            AuthHeaders headers = new AuthHeaders(cookie, authorization, label);
            if (headers.hasAny()) {
                return headers;
            }
        }
        return null;
    }

    private static String readHeaderIgnoreCase(HttpRequest req, String headerName) {
        if (req == null || headerName == null) {
            return "";
        }
        String val = req.headerValue(headerName);
        if (val == null || val.isBlank()) {
            val = req.headerValue(headerName.toLowerCase(Locale.ROOT));
        }
        if ((val == null || val.isBlank()) && req.headers() != null) {
            for (var header : req.headers()) {
                if (header != null && headerName.equalsIgnoreCase(header.name())
                        && header.value() != null && !header.value().isBlank()) {
                    val = header.value();
                    break;
                }
            }
        }
        return (val != null) ? val.trim() : "";
    }

    /**
     * Kiểm tra phản hồi có dấu hiệu hết hạn phiên đăng nhập (401 hoặc Redirect tới trang login/signin/auth) hay không.
     */
    public static boolean isAuthExpiredResponse(HttpResponse resp) {
        if (resp == null) {
            return false;
        }
        int status = resp.statusCode();
        if (status == 401) {
            return true;
        }
        if (status == 301 || status == 302 || status == 303 || status == 307) {
            String location = resp.headerValue("Location");
            if (location == null) {
                location = resp.headerValue("location");
            }
            if (location != null) {
                String lower = location.toLowerCase(Locale.ROOT);
                return lower.contains("/login") || lower.contains("/signin") || lower.contains("/auth");
            }
        }
        return false;
    }

    /**
     * Tiếp tục phiên quét đang PAUSED với cấu hình Threads và Delay (ms) mới nhất.
     */
    public void resumeScan(int newThreads, int newDelayMs) {
        int safeThreads = Math.max(1, Math.min(20, newThreads));
        int safeDelayMs = Math.max(0, newDelayMs);

        synchronized (schedulerLock) {
            if (!scanning.get() || !paused) {
                return;
            }
            ThreadPoolExecutor pool = this.workerPool;
            if (pool == null || pool.isShutdown()) {
                return;
            }

            this.currentDelayMs = safeDelayMs;
            this.targetThreads = safeThreads;

            if (safeThreads > pool.getMaximumPoolSize()) {
                pool.setMaximumPoolSize(safeThreads);
                pool.setCorePoolSize(safeThreads);
            } else {
                pool.setCorePoolSize(safeThreads);
                pool.setMaximumPoolSize(safeThreads);
            }

            List<HostBucket> buckets = this.currentActiveBuckets;
            int totalTasks = this.currentTotalTasks;
            int workersToAdd = 0;
            if (buckets != null && hasPendingQueueWorkLocked(buckets)) {
                int active = activeWorkerLoops.get();
                if (active < safeThreads) {
                    workersToAdd = safeThreads - active;
                }
            }

            for (int i = 0; i < workersToAdd; i++) {
                activeWorkerLoops.incrementAndGet();
                try {
                    pool.submit(() -> runInterleavedWorkerLoop(totalTasks));
                } catch (RejectedExecutionException rex) {
                    activeWorkerLoops.decrementAndGet();
                    break;
                }
            }

            paused = false;
            schedulerLock.notifyAll();
        }

        mainTabPanel.setScanState(MainTabPanel.ScanUiState.RUNNING);
        int done = (currentCompletedTasks != null) ? currentCompletedTasks.get() : 0;
        int total = Math.max(0, currentTotalTasks);
        int activeW = Math.max(1, activeWorkerLoops.get());
        if (total > 0) {
            mainTabPanel.updateProgress(done, total, activeW);
        }
        LiveDashboardBridge bridgeResume = this.liveBridge;
        if (bridgeResume != null) {
            bridgeResume.onProgress(done, total, activeW, "RUNNING", "Resumed");
            bridgeResume.onOperationalAlert(
                    "SCAN_RESUMED",
                    "INFO",
                    "",
                    "",
                    String.format("Tiếp tục phiên quét với Threads=%d | Delay=%dms", safeThreads, safeDelayMs),
                    null,
                    "scanner"
            );
        }
        logBoth(String.format("[+] Tiếp tục phiên quét với Threads=%d | Delay=%dms", safeThreads, safeDelayMs));
    }

    /**
     * Dừng phiên quét hiện tại theo yêu cầu từ nút Stop trên giao diện.
     */
    public void stopScan() {
        if (!scanning.get()) {
            return;
        }
        stopRequested = true;
        paused = false;
        logBoth("[!] Đã nhận lệnh dừng từ người dùng...");

        synchronized (schedulerLock) {
            schedulerLock.notifyAll();
        }

        ExecutorService bPool = this.baselinePool;
        if (bPool != null) {
            bPool.shutdownNow();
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

    /**
     * Giải phóng toàn bộ luồng ngầm an toàn khi người dùng gỡ hoặc reload Extension trong Burp Suite.
     */
    public void shutdown() {
        stopRequested = true;
        paused = false;

        synchronized (schedulerLock) {
            schedulerLock.notifyAll();
        }

        ExecutorService bPool = this.baselinePool;
        if (bPool != null) {
            bPool.shutdownNow();
            try {
                bPool.awaitTermination(2, TimeUnit.SECONDS);
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
            }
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

        scanning.set(false);
    }

    private void emitOperationalAlert(String alertType,
                                      String severity,
                                      String host,
                                      String endpoint,
                                      String message,
                                      Integer statusCode) {
        LiveDashboardBridge bridge = this.liveBridge;
        if (bridge != null) {
            bridge.onOperationalAlert(alertType, severity, host, endpoint, message, statusCode, "scanner");
        }
    }

    private static Set<String> collectHostPortSet(Collection<EndpointTarget> endpoints) {
        Set<String> hosts = new LinkedHashSet<>();
        if (endpoints == null) {
            return hosts;
        }
        for (EndpointTarget ep : endpoints) {
            if (ep == null) {
                continue;
            }
            hosts.add(DashboardPayloadBuilder.formatHostWithPort(ep.getBaseRequest(), ep.getHost()));
        }
        return hosts;
    }

    private Set<String> collectTargetKeySet(Collection<EndpointTarget> endpoints, boolean excludeDead) {
        Set<String> keys = new LinkedHashSet<>();
        if (endpoints == null) {
            return keys;
        }
        for (EndpointTarget ep : endpoints) {
            if (ep == null || ep.getBaseRequest() == null) {
                continue;
            }
            if (excludeDead && deadEndpointKeys.contains(ep.getEndpointKey())) {
                continue;
            }
            HttpRequest baseReq = ep.getBaseRequest();
            String hostWithPort = DashboardPayloadBuilder.formatHostWithPort(baseReq, ep.getHost());
            String method = (baseReq.method() != null) ? baseReq.method().toUpperCase(Locale.ROOT) : "GET";
            String cleanPath = HistoryCollector.extractCleanPath(baseReq);
            for (TargetParameter param : ep.getParameters()) {
                keys.add(DashboardPayloadBuilder.buildTargetKey(
                        hostWithPort,
                        method,
                        cleanPath,
                        param.getName(),
                        param.getType().name()
                ));
            }
        }
        return keys;
    }

    private void logBoth(String message) {
        api.logging().logToOutput(message);
        mainTabPanel.appendLog(message);
    }
}

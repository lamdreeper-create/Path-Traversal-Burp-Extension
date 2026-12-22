package ptassistant.integration;

import ptassistant.model.ResultCluster;
import ptassistant.model.ScanResultItem;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.function.Consumer;

/**
 * Cầu nối phát trực tuyến bất đồng bộ (non-blocking) từ Burp Extension sang PT Assistant Web Dashboard:
 * - Không bao giờ chặn luồng quét (PT-Worker / Coordinator) hoặc luồng giao diện Swing EDT.
 * - Tự động hot-reload cấu hình khi người dùng bấm "Mở / Kết nối Burp" từ Dashboard (kể cả khi đang quét dở).
 * - Tự động thử lại khi mạng hoặc Dashboard chập chờn thay vì tự tắt phiên Live Sync vĩnh viễn.
 */
public class LiveDashboardBridge {

    private static final long BATCH_FLUSH_INTERVAL_MS = 1000L;
    private static final long CONFIG_POLL_INTERVAL_MS = 1500L;
    private static final long ERROR_RETRY_BACKOFF_MS = 3000L;

    private sealed interface LifecycleCmd permits StartCmd, FinishCmd {
    }

    private record StartCmd(
            String sourceLabel,
            List<String> hosts,
            List<String> plannedTargets,
            int totalPlannedRequests
    ) implements LifecycleCmd {
    }

    private record FinishCmd(
            List<String> hosts,
            List<String> scannedTargets,
            List<ResultCluster> finalClusters,
            int totalRawRequests,
            int hiddenParamsFound,
            long durationMs,
            boolean stoppedByUser
    ) implements LifecycleCmd {
    }

    private record ProgressSnapshot(
            int completed,
            int total,
            int activeWorkers,
            String state,
            String statusMessage
    ) {
    }

    private final DashboardConfig config;
    private final DashboardClient client;
    private final Consumer<String> logConsumer;
    private final Consumer<String> statusConsumer;
    private final Consumer<DashboardConfig> configReloadedConsumer;

    private final Object lock = new Object();
    private final Deque<LifecycleCmd> lifecycleQueue = new ArrayDeque<>();
    private final Map<String, ResultCluster> pendingClusters = new LinkedHashMap<>();
    private final List<DashboardPayloadBuilder.OperationalAlert> pendingAlerts = new ArrayList<>();
    private final List<DashboardPayloadBuilder.OperationalAlert> pendingStandaloneAlerts = new ArrayList<>();

    private ProgressSnapshot pendingProgress;
    private String lastProgressState = "";
    private StartCmd activeScanStartCmd = null;
    private String activeRunSignature = "";
    private String lastLoggedError = "";
    private long nextRetryAllowedAtMs = 0L;
    private boolean urgentFlush = false;
    private boolean inFlightHttp = false;
    private boolean sessionStarting = false;
    private volatile boolean shutdownRequested = false;

    // Trạng thái chỉ sửa trên luồng worker hoặc dưới lock
    private volatile int activeRunId = -1;
    private final Thread workerThread;

    public LiveDashboardBridge(DashboardConfig config,
                               DashboardClient client,
                               Consumer<String> logConsumer,
                               Consumer<String> statusConsumer) {
        this(config, client, logConsumer, statusConsumer, null);
    }

    public LiveDashboardBridge(DashboardConfig config,
                               DashboardClient client,
                               Consumer<String> logConsumer,
                               Consumer<String> statusConsumer,
                               Consumer<DashboardConfig> configReloadedConsumer) {
        this.config = Objects.requireNonNull(config, "config không được null");
        this.client = Objects.requireNonNull(client, "client không được null");
        this.logConsumer = logConsumer;
        this.statusConsumer = statusConsumer;
        this.configReloadedConsumer = configReloadedConsumer;

        this.workerThread = new Thread(this::runWorkerLoop, "PT-Dashboard-LiveStream");
        this.workerThread.setDaemon(true);
        this.workerThread.start();
    }

    public int getActiveRunId() {
        return activeRunId;
    }

    public boolean isLiveSessionActive() {
        return activeRunId > 0;
    }

    public void notifyConfigUpdated() {
        if (shutdownRequested) {
            return;
        }
        synchronized (lock) {
            handleConfigChangedLocked(false);
            lock.notifyAll();
        }
    }

    public void startLiveRun(String sourceLabel,
                             Collection<String> hosts,
                             Collection<String> plannedTargets,
                             int totalPlannedRequests) {
        if (shutdownRequested) {
            return;
        }
        checkConfigReloadSafe();
        StartCmd cmd = new StartCmd(
                sourceLabel != null ? sourceLabel : "",
                hosts != null ? new ArrayList<>(hosts) : List.of(),
                plannedTargets != null ? new ArrayList<>(plannedTargets) : List.of(),
                Math.max(0, totalPlannedRequests)
        );
        synchronized (lock) {
            pendingClusters.clear();
            pendingAlerts.clear();
            pendingProgress = null;
            lastProgressState = "RUNNING";
            activeScanStartCmd = cmd;
            activeRunId = -1;
            activeRunSignature = "";
            lastLoggedError = "";
            nextRetryAllowedAtMs = 0L;
            if (config.isLiveSyncReady()) {
                sessionStarting = true;
                lifecycleQueue.addLast(cmd);
                urgentFlush = true;
            } else {
                sessionStarting = false;
            }
            lock.notifyAll();
        }
    }

    public void onClusterUpserted(ResultCluster cluster) {
        if (cluster == null || cluster.getRepresentativeItem() == null || shutdownRequested) {
            return;
        }
        String tier = ScanResultItem.normalizeTier(cluster.getTier());
        if (ScanResultItem.TIER_NORMAL.equals(tier)) {
            return;
        }
        if (ScanResultItem.TIER_LOW.equals(tier) && !config.isIncludeLowTier()) {
            return;
        }
        String key = cluster.getClusterKey();
        if (key == null || key.isBlank()) {
            return;
        }
        synchronized (lock) {
            if (!isScanTrackedLocked()) {
                return;
            }
            pendingClusters.put(key, cluster);
            if (ScanResultItem.TIER_CONFIRMED.equals(tier)) {
                urgentFlush = true;
            }
            lock.notifyAll();
        }
    }

    public void onProgress(int completed, int total, int activeWorkers, String state, String statusMessage) {
        if (shutdownRequested) {
            return;
        }
        String safeState = (state != null && !state.isBlank()) ? state.trim().toUpperCase(Locale.ROOT) : "RUNNING";
        synchronized (lock) {
            if (!isScanTrackedLocked()) {
                return;
            }
            pendingProgress = new ProgressSnapshot(
                    Math.max(0, completed),
                    Math.max(0, total),
                    Math.max(0, activeWorkers),
                    safeState,
                    statusMessage != null ? statusMessage : ""
            );
            if (!safeState.equals(lastProgressState)) {
                lastProgressState = safeState;
                urgentFlush = true;
            }
            lock.notifyAll();
        }
    }

    public void onOperationalAlert(String alertType,
                                   String severity,
                                   String host,
                                   String endpoint,
                                   String message,
                                   Integer statusCode,
                                   String source) {
        if (shutdownRequested) {
            return;
        }
        checkConfigReloadSafe();
        if (!config.isLiveSyncReady()) {
            return;
        }
        DashboardPayloadBuilder.OperationalAlert alert = new DashboardPayloadBuilder.OperationalAlert(
                alertType,
                severity,
                host,
                endpoint,
                message,
                statusCode,
                source
        );
        synchronized (lock) {
            if (isSessionActiveOrStartingLocked()) {
                pendingAlerts.add(alert);
            } else {
                pendingStandaloneAlerts.add(alert);
            }
            urgentFlush = true;
            lock.notifyAll();
        }
    }

    public void finishLiveRun(Collection<String> hosts,
                              Collection<String> scannedTargets,
                              Collection<ResultCluster> finalClusters,
                              int totalRawRequests,
                              int hiddenParamsFound,
                              long durationMs,
                              boolean stoppedByUser) {
        if (shutdownRequested) {
            return;
        }
        checkConfigReloadSafe();
        synchronized (lock) {
            boolean hadTrackedScan = isScanTrackedLocked();
            activeScanStartCmd = null;
            if (!hadTrackedScan) {
                return;
            }
            if (!isSessionActiveOrStartingLocked()) {
                if (!config.isLiveSyncReady()) {
                    pendingClusters.clear();
                    pendingAlerts.clear();
                    pendingProgress = null;
                    lock.notifyAll();
                    return;
                }
                // Trường hợp config vừa bật lại cuối phiên nhưng chưa kịp mở Run
                pendingClusters.clear();
                pendingAlerts.clear();
                pendingProgress = null;
                lock.notifyAll();
                return;
            }
            lifecycleQueue.addLast(new FinishCmd(
                    hosts != null ? new ArrayList<>(hosts) : List.of(),
                    scannedTargets != null ? new ArrayList<>(scannedTargets) : List.of(),
                    finalClusters != null ? new ArrayList<>(finalClusters) : List.of(),
                    Math.max(0, totalRawRequests),
                    Math.max(0, hiddenParamsFound),
                    Math.max(0L, durationMs),
                    stoppedByUser
            ));
            urgentFlush = true;
            lock.notifyAll();
        }
    }

    public boolean flushAndAwaitForTest(long timeoutMs) {
        long deadline = System.currentTimeMillis() + Math.max(100L, timeoutMs);
        synchronized (lock) {
            urgentFlush = true;
            lock.notifyAll();
            while (hasPendingDispatchLocked() || inFlightHttp) {
                long remaining = deadline - System.currentTimeMillis();
                if (remaining <= 0L) {
                    return false;
                }
                try {
                    lock.wait(Math.min(50L, remaining));
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                    return false;
                }
            }
            return true;
        }
    }

    public void shutdown() {
        shutdownRequested = true;
        synchronized (lock) {
            lock.notifyAll();
        }
        workerThread.interrupt();
        try {
            workerThread.join(1500L);
        } catch (InterruptedException ie) {
            Thread.currentThread().interrupt();
        }
    }

    private boolean isScanTrackedLocked() {
        return activeScanStartCmd != null || isSessionActiveOrStartingLocked();
    }

    private boolean isSessionActiveOrStartingLocked() {
        return activeRunId > 0 || sessionStarting || hasPendingStartLocked();
    }

    private boolean hasPendingStartLocked() {
        for (LifecycleCmd cmd : lifecycleQueue) {
            if (cmd instanceof StartCmd) {
                return true;
            }
        }
        return false;
    }

    private boolean hasPendingFinishLocked() {
        for (LifecycleCmd cmd : lifecycleQueue) {
            if (cmd instanceof FinishCmd) {
                return true;
            }
        }
        return false;
    }

    private boolean hasPendingDispatchLocked() {
        return !lifecycleQueue.isEmpty()
                || !pendingStandaloneAlerts.isEmpty()
                || (activeRunId > 0 && (!pendingClusters.isEmpty() || !pendingAlerts.isEmpty() || pendingProgress != null));
    }

    private void checkConfigReloadSafe() {
        boolean changed = config.reloadIfFileChanged();
        if (!changed) {
            return;
        }
        synchronized (lock) {
            handleConfigChangedLocked(true);
            lock.notifyAll();
        }
    }

    private void handleConfigChangedLocked(boolean logToUi) {
        if (logToUi) {
            forwardLog(String.format(
                    "[+] Tự động đồng bộ cấu hình từ Dashboard: Project=%s | Env=%s | Build=%s | LiveSync=%s",
                    config.getProjectSlug(),
                    config.getEnvironment(),
                    config.getBuildVersion(),
                    config.isLiveSyncReady() ? "ON" : "OFF"
            ));
        }
        if (configReloadedConsumer != null) {
            try {
                configReloadedConsumer.accept(config);
            } catch (Exception ignored) {
                // Không để lỗi UI callback làm gián đoạn luồng Live Sync
            }
        }
        if (!config.isLiveSyncReady()) {
            return;
        }
        String currentSig = config.getConnectionSignature();
        if (activeScanStartCmd != null
                && !hasPendingFinishLocked()
                && !hasPendingStartLocked()
                && (activeRunId <= 0 || !currentSig.equals(activeRunSignature))) {
            activeRunId = -1;
            activeRunSignature = "";
            lastLoggedError = "";
            nextRetryAllowedAtMs = 0L;
            sessionStarting = true;
            lifecycleQueue.addFirst(activeScanStartCmd);
            urgentFlush = true;
        }
    }

    private void runWorkerLoop() {
        while (!shutdownRequested && !Thread.currentThread().isInterrupted()) {
            try {
                checkConfigReloadSafe();

                LifecycleCmd nextCmd = null;
                List<ResultCluster> batchClusters = List.of();
                List<DashboardPayloadBuilder.OperationalAlert> batchAlerts = List.of();
                List<DashboardPayloadBuilder.OperationalAlert> standaloneBatch = List.of();
                ProgressSnapshot progressSnap = null;
                int runIdToUse = -1;
                boolean flushEventsBeforeFinish = false;

                synchronized (lock) {
                    while (!shutdownRequested && !Thread.currentThread().isInterrupted()) {
                        long now = System.currentTimeMillis();

                        // Tự động nối lại nếu đang quét mà chưa mở được Live Run và đã qua backoff
                        if (activeScanStartCmd != null
                                && activeRunId <= 0
                                && !sessionStarting
                                && !hasPendingStartLocked()
                                && !hasPendingFinishLocked()
                                && config.isLiveSyncReady()
                                && now >= nextRetryAllowedAtMs) {
                            sessionStarting = true;
                            lifecycleQueue.addFirst(activeScanStartCmd);
                            urgentFlush = true;
                        }

                        boolean hasWork = hasPendingDispatchLocked();
                        if (!hasWork) {
                            inFlightHttp = false;
                            lock.notifyAll();
                            long waitMs = CONFIG_POLL_INTERVAL_MS;
                            if (activeScanStartCmd != null && activeRunId <= 0 && config.isLiveSyncReady() && nextRetryAllowedAtMs > now) {
                                waitMs = Math.max(50L, Math.min(CONFIG_POLL_INTERVAL_MS, nextRetryAllowedAtMs - now));
                            }
                            lock.wait(waitMs);
                            break;
                        }

                        boolean hasUrgentWork = urgentFlush
                                || !lifecycleQueue.isEmpty()
                                || !pendingAlerts.isEmpty()
                                || !pendingStandaloneAlerts.isEmpty();
                        if (!hasUrgentWork) {
                            lock.wait(BATCH_FLUSH_INTERVAL_MS);
                            if (shutdownRequested) {
                                break;
                            }
                        }

                        urgentFlush = false;
                        LifecycleCmd head = lifecycleQueue.peekFirst();
                        if (head instanceof StartCmd) {
                            nextCmd = lifecycleQueue.pollFirst();
                        } else if (head instanceof FinishCmd) {
                            if (activeRunId > 0 && (!pendingAlerts.isEmpty() || !pendingClusters.isEmpty() || pendingProgress != null)) {
                                flushEventsBeforeFinish = true;
                                runIdToUse = activeRunId;
                                batchClusters = drainClustersLocked();
                                batchAlerts = drainAlertsLocked();
                                progressSnap = pendingProgress;
                                pendingProgress = null;
                            } else {
                                nextCmd = lifecycleQueue.pollFirst();
                                if (nextCmd instanceof FinishCmd) {
                                    batchAlerts = drainAlertsLocked();
                                    pendingClusters.clear();
                                    pendingProgress = null;
                                }
                                runIdToUse = activeRunId;
                            }
                        } else if (activeRunId > 0 && (!pendingClusters.isEmpty() || !pendingAlerts.isEmpty() || pendingProgress != null)) {
                            if (now < nextRetryAllowedAtMs && !hasUrgentWork) {
                                lock.wait(Math.min(CONFIG_POLL_INTERVAL_MS, Math.max(50L, nextRetryAllowedAtMs - now)));
                                break;
                            }
                            runIdToUse = activeRunId;
                            batchClusters = drainClustersLocked();
                            batchAlerts = drainAlertsLocked();
                            progressSnap = pendingProgress;
                            pendingProgress = null;
                        } else if (!pendingStandaloneAlerts.isEmpty()) {
                            standaloneBatch = new ArrayList<>(pendingStandaloneAlerts);
                            pendingStandaloneAlerts.clear();
                        } else {
                            break;
                        }

                        inFlightHttp = true;
                        break;
                    }
                }

                if (shutdownRequested || Thread.currentThread().isInterrupted()) {
                    break;
                }
                if (nextCmd == null && !flushEventsBeforeFinish && runIdToUse <= 0 && standaloneBatch.isEmpty()) {
                    continue;
                }

                try {
                    if (nextCmd instanceof StartCmd start) {
                        handleStartCmd(start);
                    } else if (flushEventsBeforeFinish && runIdToUse > 0) {
                        handleEventsBatch(runIdToUse, batchClusters, progressSnap, batchAlerts);
                    } else if (nextCmd instanceof FinishCmd finish) {
                        handleFinishCmd(runIdToUse, finish);
                    } else if (runIdToUse > 0 && (!batchClusters.isEmpty() || !batchAlerts.isEmpty() || progressSnap != null)) {
                        handleEventsBatch(runIdToUse, batchClusters, progressSnap, batchAlerts);
                    } else if (!standaloneBatch.isEmpty()) {
                        handleStandaloneAlerts(standaloneBatch);
                    }
                } finally {
                    synchronized (lock) {
                        inFlightHttp = false;
                        lock.notifyAll();
                    }
                }
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
                break;
            } catch (Exception ex) {
                forwardLog("[-] Dashboard Live Sync lỗi ngoài dự kiến: " + ex.getMessage());
            }
        }
    }

    private List<ResultCluster> drainClustersLocked() {
        List<ResultCluster> out = new ArrayList<>(pendingClusters.values());
        pendingClusters.clear();
        return out;
    }

    private List<DashboardPayloadBuilder.OperationalAlert> drainAlertsLocked() {
        List<DashboardPayloadBuilder.OperationalAlert> out = new ArrayList<>(pendingAlerts);
        pendingAlerts.clear();
        return out;
    }

    private void handleStartCmd(StartCmd cmd) {
        try {
            String url = config.getDashboardUrl();
            String apiKey = config.getApiKey();
            String slug = config.getProjectSlug();
            String sig = config.getConnectionSignature();
            if (!config.isLiveSyncReady()) {
                return;
            }
            String json = DashboardPayloadBuilder.buildStartRunJson(
                    slug,
                    config.getEnvironment(),
                    config.getBuildVersion(),
                    cmd.sourceLabel(),
                    cmd.hosts(),
                    cmd.plannedTargets(),
                    cmd.totalPlannedRequests()
            );
            DashboardClient.PushResult res = client.startRun(url, apiKey, json);
            if (res.success()) {
                int runId = DashboardClient.extractJsonIntField(res.responseBody(), "run_id", -1);
                if (runId <= 0) {
                    runId = DashboardClient.extractJsonIntField(res.responseBody(), "id", -1);
                }
                if (runId > 0) {
                    activeRunId = runId;
                    activeRunSignature = sig;
                    lastLoggedError = "";
                    nextRetryAllowedAtMs = 0L;
                    updateStatus("Live: Run #" + runId);
                    forwardLog("[+] Dashboard Live Sync đã mở Run #" + runId + " (" + slug + " / " + config.getBuildVersion() + ").");
                    return;
                }
            }
            activeRunId = -1;
            activeRunSignature = "";
            nextRetryAllowedAtMs = System.currentTimeMillis() + ERROR_RETRY_BACKOFF_MS;
            updateStatus("Live: Retry (" + slug + ")");
            String errKey = "START:" + res.errorMessage();
            if (!errKey.equals(lastLoggedError)) {
                lastLoggedError = errKey;
                forwardLog("[!] Dashboard Live Sync chưa mở được Run (" + slug + ", sẽ tự thử lại): " + res.errorMessage());
            }
        } finally {
            synchronized (lock) {
                sessionStarting = false;
                lock.notifyAll();
            }
        }
    }

    private void handleEventsBatch(int runId,
                                   List<ResultCluster> clusters,
                                   ProgressSnapshot progress,
                                   List<DashboardPayloadBuilder.OperationalAlert> alerts) {
        if (runId <= 0 || !config.isLiveSyncReady()) {
            return;
        }
        String json = DashboardPayloadBuilder.buildEventsBatchJson(
                clusters,
                config.isIncludeLowTier(),
                progress != null ? progress.completed() : null,
                progress != null ? progress.total() : null,
                progress != null ? progress.activeWorkers() : null,
                progress != null ? progress.state() : null,
                progress != null ? progress.statusMessage() : null,
                alerts
        );
        DashboardClient.PushResult res = client.pushEvents(config.getDashboardUrl(), config.getApiKey(), runId, json);
        if (res.success()) {
            lastLoggedError = "";
            nextRetryAllowedAtMs = 0L;
            return;
        }
        nextRetryAllowedAtMs = System.currentTimeMillis() + ERROR_RETRY_BACKOFF_MS;
        if (res.statusCode() == 404) {
            activeRunId = -1;
            activeRunSignature = "";
        }
        updateStatus("Live: Retry #" + runId);
        String errKey = "EVT:" + runId + ":" + res.errorMessage();
        if (!errKey.equals(lastLoggedError)) {
            lastLoggedError = errKey;
            forwardLog("[!] Dashboard Live Sync gián đoạn khi gửi events (Run #" + runId + ", sẽ tự thử lại): " + res.errorMessage());
        }
    }

    private void handleFinishCmd(int runId, FinishCmd cmd) {
        try {
            if (runId <= 0 || !config.isLiveSyncReady()) {
                return;
            }
            String json = DashboardPayloadBuilder.buildFinishRunJson(
                    cmd.hosts(),
                    cmd.scannedTargets(),
                    cmd.finalClusters(),
                    config.isIncludeLowTier(),
                    cmd.totalRawRequests(),
                    cmd.hiddenParamsFound(),
                    cmd.durationMs(),
                    cmd.stoppedByUser()
            );
            DashboardClient.PushResult res = client.finishRun(config.getDashboardUrl(), config.getApiKey(), runId, json);
            if (res.success()) {
                String body = res.responseBody();
                String runStatus = DashboardClient.extractJsonStringField(body, "status");
                int blockingCnt = DashboardClient.extractJsonIntField(body, "blocking_count", -1);
                String gateLabel = (blockingCnt > 0) ? "BLOCKED (" + blockingCnt + ")" : (blockingCnt == 0 ? "READY" : "-");
                int newCnt = DashboardClient.extractJsonIntField(body, "new", 0);
                int resCnt = DashboardClient.extractJsonIntField(body, "resolved", 0);
                updateStatus("Live: " + config.getProjectSlug() + " (#" + runId + ")");
                forwardLog(String.format(
                        "[+] Dashboard Live Sync %s Run #%d (NEW=%d, RESOLVED=%d, Gate=%s).",
                        runStatus.isEmpty() ? "COMPLETED" : runStatus, runId, newCnt, resCnt, gateLabel
                ));
            } else {
                updateStatus("Live: Error");
                forwardLog("[-] Dashboard Live Sync không hoàn tất được Run #" + runId + ": " + res.errorMessage());
            }
        } finally {
            activeRunId = -1;
            activeRunSignature = "";
            lastLoggedError = "";
            nextRetryAllowedAtMs = 0L;
        }
    }

    private void handleStandaloneAlerts(List<DashboardPayloadBuilder.OperationalAlert> alerts) {
        if (!config.isLiveSyncReady()) {
            return;
        }
        for (DashboardPayloadBuilder.OperationalAlert alert : alerts) {
            String json = DashboardPayloadBuilder.buildStandaloneAlertJson(config.getProjectSlug(), alert);
            DashboardClient.PushResult res = client.pushStandaloneAlert(config.getDashboardUrl(), config.getApiKey(), json);
            if (!res.success()) {
                forwardLog("[!] Không đẩy được Operational Alert [" + alert.alertType() + "] sang Dashboard: " + res.errorMessage());
                break;
            }
        }
    }

    private void forwardLog(String msg) {
        if (logConsumer != null && msg != null) {
            logConsumer.accept(msg);
        }
    }

    private void updateStatus(String status) {
        if (statusConsumer != null && status != null) {
            statusConsumer.accept(status);
        }
    }
}

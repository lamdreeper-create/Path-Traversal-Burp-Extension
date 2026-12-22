package ptassistant;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;
import ptassistant.collector.HistoryCollector;
import ptassistant.collector.ParamExtractor;
import ptassistant.engine.BaselineEngine;
import ptassistant.engine.HiddenParamMiner;
import ptassistant.engine.ParamWordlistManager;
import ptassistant.engine.ScanManager;
import ptassistant.engine.TestInputManager;
import ptassistant.model.EndpointTarget;
import ptassistant.model.TargetParameter;
import ptassistant.ui.HiddenParamPanel;
import ptassistant.ui.MainTabPanel;

import javax.swing.*;
import java.awt.*;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Điểm khởi đầu chính của Burp Suite Extension: Path Traversal Assistant.
 * Kết nối giao diện 2 tab con ("1. Path Traversal Scanner" và "2. Hidden Param Discovery"),
 * Cửa sổ Mini Log và các bộ điều phối ScanManager / HiddenParamMiner.
 */
public class Extension implements BurpExtension {

    private BaselineEngine baselineEngine;
    private TestInputManager testInputManager;
    private MainTabPanel mainTabPanel;
    private ScanManager scanManager;
    private ParamWordlistManager paramWordlistManager;
    private HiddenParamMiner hiddenParamMiner;
    private HiddenParamPanel hiddenParamPanel;
    private JTabbedPane rootTabbedPane;

    @Override
    public void initialize(MontoyaApi montoyaApi) {
        // 1. Đặt tên Extension hiển thị trên Burp Suite
        montoyaApi.extension().setName("Path Traversal Assistant");

        // 2. Khởi tạo các thành phần cốt lõi
        baselineEngine = new BaselineEngine();
        testInputManager = new TestInputManager();
        mainTabPanel = new MainTabPanel(montoyaApi, testInputManager);
        scanManager = new ScanManager(montoyaApi, baselineEngine, testInputManager, mainTabPanel);
        scanManager.setLiveDashboardBridge(mainTabPanel.getLiveDashboardBridge());

        paramWordlistManager = new ParamWordlistManager();
        hiddenParamMiner = new HiddenParamMiner(montoyaApi);
        hiddenParamPanel = new HiddenParamPanel(montoyaApi, paramWordlistManager, hiddenParamMiner);

        rootTabbedPane = new JTabbedPane();
        rootTabbedPane.addTab("1. Path Traversal Scanner", mainTabPanel);
        rootTabbedPane.addTab("2. Hidden Param Discovery", hiddenParamPanel);

        // Đồng bộ theme của Burp Suite cho cả JTabbedPane gốc lẫn Cửa sổ Mini Log, giữ font Monospaced 12 cho Log
        montoyaApi.userInterface().applyThemeToComponent(rootTabbedPane);
        montoyaApi.userInterface().applyThemeToComponent(mainTabPanel.getLogDialog());
        mainTabPanel.ensureMonospacedLogFont();

        // Kết nối log & handoff từ Tab 2 sang bảng 1B của Tab 1
        mainTabPanel.setHiddenParamsCountSupplier(hiddenParamMiner::getLikelyCount);
        hiddenParamPanel.setLogConsumer(msg -> logBoth(montoyaApi, msg));
        hiddenParamPanel.setOperationalAlertConsumer(alert ->
                mainTabPanel.getLiveDashboardBridge().onOperationalAlert(
                        alert.alertType(),
                        alert.severity(),
                        alert.host(),
                        alert.endpoint(),
                        alert.message(),
                        alert.statusCode(),
                        alert.source()
                )
        );
        hiddenParamPanel.setHandoffHandler(selectedResults -> {
            if (scanManager.isRunning()) {
                JOptionPane.showMessageDialog(
                        SwingUtilities.getWindowAncestor(rootTabbedPane),
                        "Tab 1 đang chạy phiên quét! Vui lòng đợi xong hoặc bấm Stop trước khi thêm tham số mới.",
                        "Scanner Currently Running",
                        JOptionPane.WARNING_MESSAGE
                );
                return;
            }

            int added = mainTabPanel.appendDiscoveredParameters(selectedResults);
            int skippedDuplicates = Math.max(0, selectedResults.size() - added);
            if (added > 0) {
                int switchChoice = JOptionPane.showConfirmDialog(
                        SwingUtilities.getWindowAncestor(rootTabbedPane),
                        String.format(
                                "Đã thêm %d tham số ẩn vào bảng '1B. Injectable Inputs'%s.\nChuyển ngay sang Tab '1. Path Traversal Scanner' để xem và bắt đầu quét?",
                                added,
                                (skippedDuplicates > 0 ? " (bỏ qua " + skippedDuplicates + " mục trùng lặp)" : "")
                        ),
                        "Added to Injectable Inputs",
                        JOptionPane.YES_NO_OPTION,
                        JOptionPane.INFORMATION_MESSAGE
                );
                if (switchChoice == JOptionPane.YES_OPTION) {
                    rootTabbedPane.setSelectedIndex(0);
                }
            } else {
                JOptionPane.showMessageDialog(
                        SwingUtilities.getWindowAncestor(rootTabbedPane),
                        "Tất cả các tham số bạn chọn đã tồn tại sẵn trong bảng '1B. Injectable Inputs' (0 mục mới được thêm).",
                        "Already Present",
                        JOptionPane.INFORMATION_MESSAGE
                );
            }
        });

        // 3. Đăng ký Tab giao diện chính lên Burp Suite
        montoyaApi.userInterface().registerSuiteTab("PT Assistant", rootTabbedPane);

        // 4. Nạp danh sách Host ban đầu từ Proxy History trên luồng nền
        refreshHostEntriesAsync(montoyaApi, null, false, "PT-Init-Hosts");

        // 5. Kết nối các sự kiện điều khiển trên MainTabPanel
        // 5a. Nút "Refresh" ở bảng 1A và thay đổi Filter Rules / In-Scope Only
        mainTabPanel.setRefreshHostsListener(e ->
                refreshHostEntriesAsync(montoyaApi, null, true, "PT-Refresh-Hosts"));
        mainTabPanel.setFilterChangedListener(e ->
                refreshHostEntriesAsync(montoyaApi, null, true, "PT-Filter-Refresh-Hosts"));

        // 5b. Nút "1. Collect Selected Hosts ->": thu thập Input cho toàn bộ Host đang được tick chọn
        mainTabPanel.setCollectHostInputsListener(e -> {
            if (scanManager.isRunning()) {
                logBoth(montoyaApi, "[!] Đang có một phiên quét khác thực thi! Vui lòng đợi hoàn tất hoặc nhấn Stop.");
                return;
            }

            Thread collectWorker = new Thread(() -> {
                HistoryCollector.FilterConfig activeFilter = mainTabPanel.getFilterConfig();
                Set<String> selectedHosts = mainTabPanel.getSelectedHosts();

                // Nếu chưa chọn Host nào và bảng Host đang rỗng, thử tự động làm mới từ Proxy History trước
                if (selectedHosts.isEmpty() && mainTabPanel.isHostTableEmpty()) {
                    List<HistoryCollector.HostEntry> refreshed =
                            HistoryCollector.discoverHostEntries(montoyaApi, activeFilter);
                    if (refreshed.isEmpty()) {
                        SwingUtilities.invokeLater(() -> JOptionPane.showMessageDialog(
                                SwingUtilities.getWindowAncestor(mainTabPanel),
                                "Proxy History hiện đang trống!\nHãy duyệt trang web mục tiêu qua trình duyệt của Burp Proxy trước rồi bấm lại '1. Collect Selected Hosts ->'.",
                                "No Host Found in Proxy History",
                                JOptionPane.INFORMATION_MESSAGE
                        ));
                        return;
                    }

                    mainTabPanel.updateHostEntries(refreshed, null);
                    Set<String> validHosts = new LinkedHashSet<>();
                    for (HistoryCollector.HostEntry entry : refreshed) {
                        if (!entry.isFilteredOut()) {
                            validHosts.add(entry.host());
                        }
                    }
                    selectedHosts = validHosts;
                }

                if (selectedHosts.isEmpty()) {
                    SwingUtilities.invokeLater(() -> JOptionPane.showMessageDialog(
                            SwingUtilities.getWindowAncestor(mainTabPanel),
                            "Bạn chưa tick chọn Host hợp lệ nào!\nVui lòng tick ít nhất 1 Host ở bảng '1A. Target Sources' (hoặc kiểm tra lại In-Scope / Filter Rules).",
                            "No Target Host Selected",
                            JOptionPane.WARNING_MESSAGE
                    ));
                    return;
                }

                int totalHistory = montoyaApi.proxy().history().size();
                List<EndpointTarget> targets =
                        HistoryCollector.collectByHosts(montoyaApi, selectedHosts, activeFilter);

                Map<String, Integer> endpointCountByHost = new LinkedHashMap<>();
                Map<String, Integer> paramCountByHost = new LinkedHashMap<>();
                for (String host : selectedHosts) {
                    endpointCountByHost.put(host, 0);
                    paramCountByHost.put(host, 0);
                }

                int injectableParamCount = 0;
                long zeroParamEndpoints = 0;
                for (EndpointTarget target : targets) {
                    String host = target.getHost();
                    endpointCountByHost.merge(host, 1, Integer::sum);
                    int pCount = target.getParameters().size();
                    paramCountByHost.merge(host, pCount, Integer::sum);
                    injectableParamCount += pCount;
                    if (!target.hasVisibleParams()) {
                        zeroParamEndpoints++;
                    }
                }

                mainTabPanel.loadDiscoveredTargets(
                        "Hosts (" + selectedHosts.size() + " selected)",
                        targets
                );
                hiddenParamPanel.loadCandidateEndpoints(targets);

                logBoth(montoyaApi, String.format(
                        "[+] Đã thu thập Input cho %d Host (từ %d bản ghi Proxy History): %d endpoints duy nhất -> %d tham số có thể inject, %d endpoints 0 tham số.",
                        selectedHosts.size(), totalHistory, targets.size(), injectableParamCount, zeroParamEndpoints
                ));
                for (Map.Entry<String, Integer> entry : endpointCountByHost.entrySet()) {
                    String host = entry.getKey();
                    logBoth(montoyaApi, String.format(
                            "    - [%s]: %d endpoints | %d tham số có thể inject",
                            host, entry.getValue(), paramCountByHost.getOrDefault(host, 0)
                    ));
                }
            }, "PT-Collect-Hosts-Inputs");
            collectWorker.setDaemon(true);
            collectWorker.start();
        });

        // 5c. Nút "Capture Baselines": thu thập trước Baseline + Error Baseline (timeout + 1 retry) cho các Endpoint được tick
        mainTabPanel.setCaptureBaselinesListener(e -> {
            if (scanManager.isRunning()) {
                logBoth(montoyaApi, "[!] Đang có một phiên quét hoặc Capture Baselines khác thực thi! Vui lòng đợi hoàn tất hoặc nhấn Stop.");
                return;
            }

            List<EndpointTarget> endpoints = mainTabPanel.getSelectedUniqueEndpointsForBaseline();
            if (endpoints.isEmpty()) {
                JOptionPane.showMessageDialog(
                        SwingUtilities.getWindowAncestor(mainTabPanel),
                        "Bạn chưa tick chọn Endpoint nào để Capture Baselines!\nVui lòng tick chọn ít nhất 1 dòng tại cột 'Inject?' trên bảng '1B. Injectable Inputs'.",
                        "No Endpoints Selected",
                        JOptionPane.WARNING_MESSAGE
                );
                return;
            }

            long timeoutMs = Math.max(1000L, mainTabPanel.getBaselineTimeoutSeconds() * 1000L);
            scanManager.captureBaselinesStandalone(endpoints, timeoutMs);
        });

        // 5d. Nút "2. Start Scan": lấy các tham số được tick trên bảng và bắt đầu quét xen kẽ đa Host
        mainTabPanel.setStartScanListener(e -> {
            if (scanManager.isRunning()) {
                logBoth(montoyaApi, "[!] Đang có một phiên quét khác thực thi! Vui lòng đợi hoàn tất hoặc nhấn Stop.");
                return;
            }

            List<EndpointTarget> selectedTargets = mainTabPanel.getSelectedTargetsForScan();
            if (selectedTargets.isEmpty()) {
                JOptionPane.showMessageDialog(
                        SwingUtilities.getWindowAncestor(mainTabPanel),
                        "Bạn chưa tick chọn tham số nào để kiểm thử!\nVui lòng tick chọn ít nhất 1 dòng tại cột 'Inject?' trên bảng '1B. Injectable Inputs'.",
                        "No Injectable Inputs Selected",
                        JOptionPane.WARNING_MESSAGE
                );
                return;
            }

            scanManager.startBatchScan(selectedTargets, "Selected Inputs Scan");
        });

        // 5e. Nút "Pause / Continue": tạm dừng hoặc tiếp tục với Threads/Delay mới
        mainTabPanel.setPauseContinueListener(e -> {
            if (scanManager.isPaused()) {
                scanManager.resumeScan(mainTabPanel.getThreads(), mainTabPanel.getDelayMs());
            } else {
                scanManager.pauseScan();
            }
        });

        // 5f. Nút "Refresh Auth & Continue": trích xuất Cookie/Authorization mới từ Proxy History và tiếp tục
        mainTabPanel.setRefreshAuthListener(
                e -> scanManager.refreshAuthAndContinue(mainTabPanel.getThreads(), mainTabPanel.getDelayMs())
        );

        // 5g. Nút "Stop": dừng phiên quét đang chạy
        mainTabPanel.setStopListener(e -> scanManager.stopScan());

        // 6. Đăng ký Context Menu (Chuột phải): gửi 1 Request sang bảng 1B. Injectable Inputs
        montoyaApi.userInterface().registerContextMenuItemsProvider(new ContextMenuItemsProvider() {
            @Override
            public List<Component> provideMenuItems(ContextMenuEvent event) {
                HttpRequest selected = extractRequest(event);
                if (selected == null) {
                    return List.of();
                }

                JMenuItem sendItem = new JMenuItem("Send to PT Assistant");
                sendItem.addActionListener(e -> {
                    if (scanManager.isRunning()) {
                        logBoth(montoyaApi, "[!] Đang trong phiên quét, không thể thay đổi danh sách Input. Hãy đợi xong hoặc nhấn Stop trước.");
                        return;
                    }

                    HistoryCollector.FilterConfig activeFilter = mainTabPanel.getFilterConfig();
                    String host = HistoryCollector.extractHost(selected);
                    String method = selected.method();
                    String cleanPath = HistoryCollector.extractCleanPath(selected);
                    List<TargetParameter> params = ParamExtractor.extractSupportedParams(selected, activeFilter);

                    EndpointTarget singleTarget = new EndpointTarget(selected, params);
                    mainTabPanel.loadDiscoveredTargets(
                            "Pinned Request: " + method + " " + cleanPath,
                            List.of(singleTarget)
                    );
                    hiddenParamPanel.loadCandidateEndpoints(List.of(singleTarget));

                    // Đồng bộ bảng Host 1A trên luồng nền và ưu tiên tick chọn Host của Request vừa gửi
                    Set<String> preferred = "unknown-host".equals(host) ? null : Set.of(host);
                    refreshHostEntriesAsync(montoyaApi, preferred, false, "PT-Sync-Pinned-Host");

                    logBoth(montoyaApi, String.format(
                            "[+] Đã nạp Request vào bảng Injectable Inputs & Hidden Param Discovery: [%s] %s (Host: %s, Params: %d)",
                            method, cleanPath, host, params.size()
                    ));
                });

                return List.of(sendItem);
            }
        });

        // 7. Giải phóng sạch ThreadPool VÀ đóng Cửa sổ Mini Log khi gỡ hoặc reload Extension
        montoyaApi.extension().registerUnloadingHandler(() -> {
            if (scanManager != null) {
                scanManager.shutdown();
            }
            if (hiddenParamMiner != null) {
                hiddenParamMiner.shutdown();
            }
            if (mainTabPanel != null) {
                mainTabPanel.getLiveDashboardBridge().shutdown();
                mainTabPanel.disposeAuxWindows();
            }
            montoyaApi.logging().logToOutput("[*] Path Traversal Assistant đã giải phóng ThreadPool và đóng các cửa sổ phụ.");
        });

        logBoth(montoyaApi, "[+] Path Traversal Assistant (Scanner, Hidden Param Discovery & Live Dashboard Sync) đã sẵn sàng!");
        logBoth(montoyaApi, "[*] Nguồn dữ liệu mặc định: " + testInputManager.getSourceDescription());
    }

    /**
     * Nạp/làm mới danh sách HostEntry từ Proxy History trên luồng nền theo FilterConfig hiện tại.
     */
    private void refreshHostEntriesAsync(MontoyaApi montoyaApi,
                                         Set<String> preferredSelectedHosts,
                                         boolean writeLog,
                                         String threadName) {
        Thread worker = new Thread(() -> {
            HistoryCollector.FilterConfig activeFilter = mainTabPanel.getFilterConfig();
            List<HistoryCollector.HostEntry> entries =
                    HistoryCollector.discoverHostEntries(montoyaApi, activeFilter);
            mainTabPanel.updateHostEntries(entries, preferredSelectedHosts);

            if (writeLog) {
                int validCount = 0;
                int filteredCount = 0;
                for (HistoryCollector.HostEntry entry : entries) {
                    if (entry.isFilteredOut()) {
                        filteredCount++;
                    } else {
                        validCount++;
                    }
                }
                logBoth(montoyaApi, String.format(
                        "[*] Đã làm mới bảng Target Sources: %d Host hợp lệ | %d Host bị lọc nguồn nhiễu/ngoài Scope (Tổng: %d).",
                        validCount, filteredCount, entries.size()
                ));
            }
        }, threadName);
        worker.setDaemon(true);
        worker.start();
    }

    /**
     * Lấy HttpRequest từ ContextMenuEvent (hỗ trợ cả Message Editor lẫn bảng Proxy History / Logger).
     */
    private HttpRequest extractRequest(ContextMenuEvent event) {
        if (event.messageEditorRequestResponse().isPresent()) {
            return event.messageEditorRequestResponse().get().requestResponse().request();
        }

        if (!event.selectedRequestResponses().isEmpty()) {
            return event.selectedRequestResponses().get(0).request();
        }

        return null;
    }

    /**
     * Ghi log đồng thời ra cả Burp Extension Output lẫn Cửa sổ Mini Log.
     */
    private void logBoth(MontoyaApi api, String message) {
        api.logging().logToOutput(message);
        if (mainTabPanel != null) {
            mainTabPanel.appendLog(message);
        }
    }
}

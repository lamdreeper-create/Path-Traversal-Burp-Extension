package ptassistant.ui;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.ui.editor.EditorOptions;
import burp.api.montoya.ui.editor.HttpRequestEditor;
import burp.api.montoya.ui.editor.HttpResponseEditor;
import ptassistant.collector.HistoryCollector;
import ptassistant.engine.HiddenParamMiner;
import ptassistant.engine.ParamWordlistManager;
import ptassistant.integration.DashboardPayloadBuilder;
import ptassistant.model.EndpointTarget;
import ptassistant.model.HiddenParamResult;

import javax.swing.*;
import javax.swing.border.CompoundBorder;
import javax.swing.border.EmptyBorder;
import javax.swing.border.MatteBorder;
import javax.swing.border.TitledBorder;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import javax.swing.filechooser.FileNameExtensionFilter;
import javax.swing.table.AbstractTableModel;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.TableColumnModel;
import javax.swing.table.TableRowSorter;
import java.awt.*;
import java.io.File;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.function.Consumer;

/**
 * Giao diện Tab 2: "2. Hidden Param Discovery" (PBI-004 & PBI-005).
 * - Thanh điều khiển NORTH: Nạp Wordlist .txt, Probe Value, URL Query / POST Body, Threads / Delay, Start / Pause / Stop.
 * - Tầng 1: Target Endpoints (mặc định chỉ tự tick các endpoint 0-param, hỗ trợ lọc 0-Param Only / All Endpoints).
 * - Tầng 2: Discovered Hidden Parameters (phân tầng LIKELY / LOW, lọc nhanh, checkbox chọn chuyển sang bảng 1B).
 * - Tầng 3: Evidence Comparison (nhúng HttpRequestEditor và 2 HttpResponseEditor gốc của Montoya API).
 */
public class HiddenParamPanel extends JPanel {

    private static final String FILTER_ENDPOINTS_ALL = "All Endpoints";
    private static final String FILTER_ENDPOINTS_ZERO_PARAM = "0-Param Only";

    private static final String FILTER_TIER_ALL = "All (LIKELY + LOW)";
    private static final String FILTER_TIER_LIKELY_ONLY = "LIKELY only";

    private static final long LARGE_SCAN_WARNING_THRESHOLD = 20_000L;

    private static final Color LIKELY_BG_LIGHT = new Color(216, 243, 220);
    private static final Color LIKELY_FG_LIGHT = new Color(20, 90, 50);
    private static final Color LIKELY_BG_DARK = new Color(34, 72, 46);
    private static final Color LIKELY_FG_DARK = new Color(150, 235, 175);

    private static final Color ALERT_BG_LIGHT = new Color(255, 243, 205);
    private static final Color ALERT_FG_LIGHT = new Color(102, 60, 0);
    private static final Color ALERT_BG_DARK = new Color(95, 72, 22);
    private static final Color ALERT_FG_DARK = new Color(255, 230, 150);

    private final MontoyaApi api;
    private final ParamWordlistManager wordlistManager;
    private final HiddenParamMiner miner;

    private volatile HiddenParamMiner.MinerState currentState = HiddenParamMiner.MinerState.IDLE;
    private File lastDirectory;
    private Consumer<List<HiddenParamResult>> handoffHandler;
    private Consumer<String> logConsumer;
    private Consumer<DashboardPayloadBuilder.OperationalAlert> operationalAlertConsumer;

    // NORTH controls
    private final JButton btnLoadWordlist;
    private final JButton btnResetWordlist;
    private final JLabel lblWordlistStatus;
    private final JTextField txtProbeValue;
    private final JCheckBox chkUrlQuery;
    private final JCheckBox chkPostBody;
    private final JSpinner spinnerThreads;
    private final JSpinner spinnerDelayMs;
    private final JSpinner spinnerBatchSize;
    private final JCheckBox chkStopOnFirstLikely;
    private final JButton btnStartDiscovery;
    private final JButton btnPauseContinue;
    private final JButton btnStop;

    private final JPanel alertBannerPanel;
    private final JLabel lblAlertBannerText;

    // Tier 1: Target Endpoints
    private final JComboBox<String> cmbEndpointFilter;
    private final JButton btnSelectAllEndpoints;
    private final JButton btnClearEndpoints;
    private final JLabel lblEndpointStats;
    private final EndpointCandidateTableModel endpointTableModel;
    private final JTable endpointTable;
    private final TableRowSorter<EndpointCandidateTableModel> endpointSorter;

    // Tier 2: Discovered Hidden Parameters
    private final JComboBox<String> cmbConfidenceFilter;
    private final JTextField txtResultSearch;
    private final JLabel lblDiscoveryStats;
    private final JButton btnAddToInjectable;
    private final JButton btnClearResults;
    private final DiscoveredParamTableModel resultTableModel;
    private final JTable resultTable;
    private final TableRowSorter<DiscoveredParamTableModel> resultSorter;

    // Tier 3: Evidence Comparison (Montoya native editors)
    private final HttpRequestEditor probeRequestEditor;
    private final HttpResponseEditor candidateResponseEditor;
    private final HttpResponseEditor dummyBaselineEditor;

    // SOUTH
    private final JProgressBar progressBar;

    private int lastFilteredCount = 0;
    private int lastRequestsSent = 0;

    public HiddenParamPanel(MontoyaApi api,
                            ParamWordlistManager wordlistManager,
                            HiddenParamMiner miner) {
        this.api = Objects.requireNonNull(api, "api không được null");
        this.wordlistManager = Objects.requireNonNull(wordlistManager, "wordlistManager không được null");
        this.miner = Objects.requireNonNull(miner, "miner không được null");

        setLayout(new BorderLayout(0, 4));
        setBorder(new EmptyBorder(6, 8, 6, 8));

        // =====================================================================
        // NORTH: Thanh điều khiển 2 dòng + Thanh cảnh báo Rate-Limit
        // =====================================================================
        JPanel northContainer = new JPanel();
        northContainer.setLayout(new BoxLayout(northContainer, BoxLayout.Y_AXIS));
        northContainer.setBorder(new CompoundBorder(
                new MatteBorder(0, 0, 1, 0, Color.GRAY),
                new EmptyBorder(0, 0, 4, 0)
        ));

        JPanel row1 = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 4));
        row1.setAlignmentX(Component.LEFT_ALIGNMENT);

        btnLoadWordlist = new JButton("Load Wordlist (.txt)...");
        btnLoadWordlist.setToolTipText("Nạp tệp danh sách tên tham số .txt (UTF-8), ví dụ burp-parameter-names.txt");

        btnResetWordlist = new JButton("Built-in");
        btnResetWordlist.setToolTipText("Khôi phục danh sách mặc định burp-parameter-names.txt (SecLists)");

        lblWordlistStatus = new JLabel(wordlistManager.getSourceSummary());
        lblWordlistStatus.setFont(lblWordlistStatus.getFont().deriveFont(Font.BOLD));

        JSeparator vSep1 = new JSeparator(SwingConstants.VERTICAL);
        vSep1.setPreferredSize(new Dimension(2, 22));

        txtProbeValue = new JTextField(HiddenParamMiner.DEFAULT_PROBE_VALUE, 14);
        txtProbeValue.setToolTipText("Giá trị thăm dò an toàn gửi kèm khi kiểm tra tên tham số ẩn");

        chkUrlQuery = new JCheckBox("URL Query", true);
        chkPostBody = new JCheckBox("POST Body", false);
        chkPostBody.setToolTipText("Chỉ áp dụng cho POST/PUT/PATCH không phải application/json hay multipart/form-data");

        row1.add(btnLoadWordlist);
        row1.add(btnResetWordlist);
        row1.add(lblWordlistStatus);
        row1.add(vSep1);
        row1.add(new JLabel("Probe Value:"));
        row1.add(txtProbeValue);
        row1.add(chkUrlQuery);
        row1.add(chkPostBody);

        JPanel row2 = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 4));
        row2.setAlignmentX(Component.LEFT_ALIGNMENT);

        spinnerThreads = new JSpinner(new SpinnerNumberModel(10, 1, 20, 1));
        spinnerDelayMs = new JSpinner(new SpinnerNumberModel(0, 0, 5000, 50));
        spinnerBatchSize = new JSpinner(new SpinnerNumberModel(
                HiddenParamMiner.DEFAULT_BATCH_SIZE, 1, HiddenParamMiner.MAX_BATCH_SIZE, 1));
        spinnerBatchSize.setToolTipText(
                "Số tham số gộp trong 1 request (32 = chia đôi nhị phân, tiết kiệm ~95% request; đặt 1 = bắn lẻ từng tham số)");

        chkStopOnFirstLikely = new JCheckBox("Stop on first LIKELY", false);
        chkStopOnFirstLikely.setToolTipText(
                "Dừng rà riêng endpoint đó ngay khi xác nhận được tham số LIKELY đầu tiên — chỉ bật khi muốn quét nhanh");

        JSeparator vSep2 = new JSeparator(SwingConstants.VERTICAL);
        vSep2.setPreferredSize(new Dimension(2, 22));

        btnStartDiscovery = new JButton("Start Discovery");
        btnPauseContinue = new JButton("Pause");
        btnPauseContinue.setEnabled(false);
        btnStop = new JButton("Stop");
        btnStop.setEnabled(false);

        row2.add(new JLabel("Threads:"));
        row2.add(spinnerThreads);
        row2.add(new JLabel("Delay (ms):"));
        row2.add(spinnerDelayMs);
        row2.add(new JLabel("Batch:"));
        row2.add(spinnerBatchSize);
        row2.add(chkStopOnFirstLikely);
        row2.add(vSep2);
        row2.add(btnStartDiscovery);
        row2.add(btnPauseContinue);
        row2.add(btnStop);

        alertBannerPanel = new JPanel(new BorderLayout(8, 0));
        alertBannerPanel.setAlignmentX(Component.LEFT_ALIGNMENT);
        alertBannerPanel.setOpaque(true);
        alertBannerPanel.setBorder(new CompoundBorder(
                new MatteBorder(1, 0, 0, 0, Color.GRAY),
                new EmptyBorder(4, 10, 4, 8)
        ));
        lblAlertBannerText = new JLabel("");
        lblAlertBannerText.setFont(lblAlertBannerText.getFont().deriveFont(Font.BOLD));
        JButton btnDismissAlert = new JButton("×");
        btnDismissAlert.setMargin(new Insets(1, 6, 1, 6));
        btnDismissAlert.setFocusable(false);
        btnDismissAlert.addActionListener(e -> clearAlertBanner());
        alertBannerPanel.add(lblAlertBannerText, BorderLayout.CENTER);
        alertBannerPanel.add(btnDismissAlert, BorderLayout.EAST);
        alertBannerPanel.setVisible(false);

        northContainer.add(row1);
        northContainer.add(row2);
        northContainer.add(alertBannerPanel);
        add(northContainer, BorderLayout.NORTH);

        // =====================================================================
        // CENTER: 3 tầng co giãn dọc (Target Endpoints / Discovered Params / Evidence)
        // =====================================================================

        // --- Tầng 1: Target Endpoints ---
        JPanel tier1Panel = new JPanel(new BorderLayout(0, 4));
        tier1Panel.setBorder(new TitledBorder("1. Target Endpoints (0-Param endpoints auto-checked by default)"));
        tier1Panel.setPreferredSize(new Dimension(960, 175));

        JPanel epToolbar = new JPanel(new BorderLayout(8, 0));
        epToolbar.setBorder(new EmptyBorder(2, 6, 2, 6));

        JPanel epLeftBar = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        cmbEndpointFilter = new JComboBox<>(new String[]{FILTER_ENDPOINTS_ALL, FILTER_ENDPOINTS_ZERO_PARAM});
        cmbEndpointFilter.setPreferredSize(new Dimension(135, 25));
        lblEndpointStats = new JLabel("No endpoints loaded. Collect hosts on Tab 1 or right-click 'Send to PT Assistant'.");
        epLeftBar.add(new JLabel("Show:"));
        epLeftBar.add(cmbEndpointFilter);
        epLeftBar.add(lblEndpointStats);

        JPanel epRightBar = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 0));
        btnSelectAllEndpoints = new JButton("Select All");
        btnClearEndpoints = new JButton("Clear");
        btnSelectAllEndpoints.setEnabled(false);
        btnClearEndpoints.setEnabled(false);
        epRightBar.add(btnSelectAllEndpoints);
        epRightBar.add(btnClearEndpoints);

        epToolbar.add(epLeftBar, BorderLayout.CENTER);
        epToolbar.add(epRightBar, BorderLayout.EAST);

        endpointTableModel = new EndpointCandidateTableModel();
        endpointTable = new JTable(endpointTableModel);
        endpointTable.setRowHeight(23);
        endpointTable.setFillsViewportHeight(true);
        endpointTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        endpointTable.getTableHeader().setReorderingAllowed(false);
        endpointSorter = new TableRowSorter<>(endpointTableModel);
        endpointTable.setRowSorter(endpointSorter);
        configureEndpointTableColumns();

        tier1Panel.add(epToolbar, BorderLayout.NORTH);
        tier1Panel.add(new JScrollPane(endpointTable), BorderLayout.CENTER);

        // --- Tầng 2: Discovered Hidden Parameters ---
        JPanel tier2Panel = new JPanel(new BorderLayout(0, 4));
        tier2Panel.setBorder(new TitledBorder("2. Discovered Hidden Parameters (PBI-004 & PBI-005 Two-Layer Verified)"));
        tier2Panel.setPreferredSize(new Dimension(960, 255));

        JPanel resToolbar = new JPanel(new BorderLayout(8, 0));
        resToolbar.setBorder(new EmptyBorder(2, 6, 2, 6));

        JPanel resLeftBar = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        cmbConfidenceFilter = new JComboBox<>(new String[]{FILTER_TIER_ALL, FILTER_TIER_LIKELY_ONLY});
        cmbConfidenceFilter.setPreferredSize(new Dimension(145, 25));
        txtResultSearch = new JTextField(14);
        txtResultSearch.setToolTipText("Tìm kiếm nhanh theo Host, Endpoint, Param Name, Location, Tier hoặc Reason...");
        lblDiscoveryStats = new JLabel("LIKELY: 0 | LOW: 0 | Filtered: 0 | Reqs: 0");
        lblDiscoveryStats.setFont(lblDiscoveryStats.getFont().deriveFont(Font.BOLD));

        resLeftBar.add(cmbConfidenceFilter);
        resLeftBar.add(new JLabel("Filter:"));
        resLeftBar.add(txtResultSearch);
        resLeftBar.add(lblDiscoveryStats);

        JPanel resRightBar = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 0));
        btnAddToInjectable = new JButton("Add Selected to Injectable Inputs ->");
        btnAddToInjectable.setFont(btnAddToInjectable.getFont().deriveFont(Font.BOLD));
        btnAddToInjectable.setEnabled(false);
        btnClearResults = new JButton("Clear");
        resRightBar.add(btnAddToInjectable);
        resRightBar.add(btnClearResults);

        resToolbar.add(resLeftBar, BorderLayout.CENTER);
        resToolbar.add(resRightBar, BorderLayout.EAST);

        resultTableModel = new DiscoveredParamTableModel();
        resultTable = new JTable(resultTableModel);
        resultTable.setRowHeight(23);
        resultTable.setFillsViewportHeight(true);
        resultTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        resultTable.getTableHeader().setReorderingAllowed(false);
        resultSorter = new TableRowSorter<>(resultTableModel);
        resultTable.setRowSorter(resultSorter);
        configureResultTableColumnsAndRenderers();

        tier2Panel.add(resToolbar, BorderLayout.NORTH);
        tier2Panel.add(new JScrollPane(resultTable), BorderLayout.CENTER);

        // --- Tầng 3: Evidence Comparison (Montoya native HttpRequestEditor / HttpResponseEditor) ---
        JPanel tier3Panel = new JPanel(new BorderLayout(0, 4));
        tier3Panel.setBorder(new TitledBorder("3. Evidence Comparison"));
        tier3Panel.setPreferredSize(new Dimension(960, 290));

        probeRequestEditor = api.userInterface().createHttpRequestEditor(EditorOptions.READ_ONLY);
        candidateResponseEditor = api.userInterface().createHttpResponseEditor(EditorOptions.READ_ONLY);
        dummyBaselineEditor = api.userInterface().createHttpResponseEditor(EditorOptions.READ_ONLY);

        JPanel reqHolder = new JPanel(new BorderLayout());
        reqHolder.setBorder(new TitledBorder("Probe HTTP Request"));
        reqHolder.add(probeRequestEditor.uiComponent(), BorderLayout.CENTER);

        JTabbedPane respTabs = new JTabbedPane();
        respTabs.addTab("Candidate Response", candidateResponseEditor.uiComponent());
        respTabs.addTab("Dummy Baseline Response", dummyBaselineEditor.uiComponent());

        JSplitPane evidenceSplit = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, reqHolder, respTabs);
        evidenceSplit.setResizeWeight(0.5);
        evidenceSplit.setOneTouchExpandable(true);
        tier3Panel.add(evidenceSplit, BorderLayout.CENTER);

        // Lồng 2 JSplitPane VERTICAL_SPLIT (~24% / ~36% / ~40%)
        JSplitPane bottomSplit = new JSplitPane(JSplitPane.VERTICAL_SPLIT, tier2Panel, tier3Panel);
        bottomSplit.setResizeWeight(0.47);
        bottomSplit.setOneTouchExpandable(true);

        JSplitPane mainVerticalSplit = new JSplitPane(JSplitPane.VERTICAL_SPLIT, tier1Panel, bottomSplit);
        mainVerticalSplit.setResizeWeight(0.24);
        mainVerticalSplit.setOneTouchExpandable(true);

        add(mainVerticalSplit, BorderLayout.CENTER);

        // =====================================================================
        // SOUTH: Thanh tiến độ
        // =====================================================================
        progressBar = new JProgressBar(0, 100);
        progressBar.setValue(0);
        progressBar.setStringPainted(true);
        progressBar.setString("Idle");
        progressBar.setPreferredSize(new Dimension(0, 24));
        add(progressBar, BorderLayout.SOUTH);

        resetEvidenceEditorsOnEdt();
        wireInternalEvents();
    }

    public void setHandoffHandler(Consumer<List<HiddenParamResult>> handoffHandler) {
        this.handoffHandler = handoffHandler;
    }

    public void setLogConsumer(Consumer<String> logConsumer) {
        this.logConsumer = logConsumer;
    }

    public void setOperationalAlertConsumer(Consumer<DashboardPayloadBuilder.OperationalAlert> operationalAlertConsumer) {
        this.operationalAlertConsumer = operationalAlertConsumer;
    }

    /**
     * Nạp danh sách EndpointTarget từ Tab 1 (bao gồm cả 0-param) vào bảng 1 của Tab 2.
     * Mặc định chỉ tự tick các Endpoint có 0 tham số hiển thị để tránh quét dư quá nhiều.
     */
    public void loadCandidateEndpoints(List<EndpointTarget> endpoints) {
        runOnEdtAsync(() -> {
            if (endpointTable.isEditing() && endpointTable.getCellEditor() != null) {
                endpointTable.getCellEditor().stopCellEditing();
            }
            endpointTableModel.setEndpoints(endpoints);
            applyEndpointFilterOnEdt();
            updateEndpointStatsOnEdt();
            boolean hasAny = endpointTableModel.getRowCount() > 0;
            boolean idle = (currentState == HiddenParamMiner.MinerState.IDLE);
            btnSelectAllEndpoints.setEnabled(idle && hasAny);
            btnClearEndpoints.setEnabled(idle && hasAny);
        });
    }

    public List<HiddenParamResult> getSelectedDiscoveredResults() {
        return resultTableModel.getSelectedResults();
    }

    private void wireInternalEvents() {
        btnLoadWordlist.addActionListener(e -> handleLoadWordlist());
        btnResetWordlist.addActionListener(e -> {
            int count = wordlistManager.resetToDefault();
            lblWordlistStatus.setText(wordlistManager.getSourceSummary());
            lblWordlistStatus.setToolTipText(null);
            forwardLog("[*] Đã khôi phục wordlist mặc định: " + wordlistManager.getSourceSummary() + " (" + count + " params).");
        });

        cmbEndpointFilter.addActionListener(e -> applyEndpointFilterOnEdt());
        btnSelectAllEndpoints.addActionListener(e -> setVisibleEndpointsSelectedOnEdt(true));
        btnClearEndpoints.addActionListener(e -> setVisibleEndpointsSelectedOnEdt(false));
        endpointTableModel.setSelectionChangeListener(this::updateEndpointStatsOnEdt);

        cmbConfidenceFilter.addActionListener(e -> applyResultFilterOnEdt());
        txtResultSearch.getDocument().addDocumentListener(new DocumentListener() {
            @Override
            public void insertUpdate(DocumentEvent e) {
                applyResultFilterOnEdt();
            }

            @Override
            public void removeUpdate(DocumentEvent e) {
                applyResultFilterOnEdt();
            }

            @Override
            public void changedUpdate(DocumentEvent e) {
                applyResultFilterOnEdt();
            }
        });

        resultTableModel.setSelectionChangeListener(this::updateResultButtonsAndStatsOnEdt);
        resultTable.getSelectionModel().addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting()) {
                handleResultSelectionChangedOnEdt();
            }
        });

        btnClearResults.addActionListener(e -> {
            resultTableModel.clear();
            lastFilteredCount = 0;
            lastRequestsSent = 0;
            resetEvidenceEditorsOnEdt();
            updateResultButtonsAndStatsOnEdt();
        });

        btnAddToInjectable.addActionListener(e -> {
            if (resultTable.isEditing() && resultTable.getCellEditor() != null) {
                resultTable.getCellEditor().stopCellEditing();
            }
            List<HiddenParamResult> selected = resultTableModel.getSelectedResults();
            if (selected.isEmpty()) {
                JOptionPane.showMessageDialog(
                        SwingUtilities.getWindowAncestor(this),
                        "Bạn chưa tick chọn tham số ẩn nào trong bảng '2. Discovered Hidden Parameters'.",
                        "No Parameters Selected",
                        JOptionPane.WARNING_MESSAGE
                );
                return;
            }
            if (handoffHandler != null) {
                handoffHandler.accept(selected);
            }
        });

        btnStartDiscovery.addActionListener(e -> handleStartDiscovery());
        btnPauseContinue.addActionListener(e -> {
            if (miner.isPaused()) {
                clearAlertBanner();
                int threads = ((Number) spinnerThreads.getValue()).intValue();
                int delayMs = ((Number) spinnerDelayMs.getValue()).intValue();
                miner.resume(threads, delayMs);
            } else {
                miner.pause();
            }
        });
        btnStop.addActionListener(e -> miner.stop());
    }

    private void handleLoadWordlist() {
        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle("Select Parameter Names Wordlist (.txt UTF-8)");
        chooser.setFileFilter(new FileNameExtensionFilter("Text Wordlists (*.txt)", "txt"));
        if (lastDirectory != null && lastDirectory.isDirectory()) {
            chooser.setCurrentDirectory(lastDirectory);
        } else if (wordlistManager.getLastFile() != null && wordlistManager.getLastFile().getParentFile() != null) {
            chooser.setCurrentDirectory(wordlistManager.getLastFile().getParentFile());
        }

        Window owner = SwingUtilities.getWindowAncestor(this);
        if (chooser.showOpenDialog(owner) != JFileChooser.APPROVE_OPTION) {
            return;
        }

        File chosenFile = chooser.getSelectedFile();
        if (chosenFile == null) {
            return;
        }
        lastDirectory = chosenFile.getParentFile();

        btnLoadWordlist.setEnabled(false);
        btnResetWordlist.setEnabled(false);
        lblWordlistStatus.setText("Loading " + chosenFile.getName() + "...");

        Thread loader = new Thread(() -> {
            try {
                int count = wordlistManager.loadFromFile(chosenFile);
                runOnEdtAsync(() -> {
                    lblWordlistStatus.setText(wordlistManager.getSourceSummary());
                    lblWordlistStatus.setToolTipText(wordlistManager.getLastFilePath());
                    btnLoadWordlist.setEnabled(currentState == HiddenParamMiner.MinerState.IDLE);
                    btnResetWordlist.setEnabled(currentState == HiddenParamMiner.MinerState.IDLE);
                });
                forwardLog("[+] Đã nạp Parameter Wordlist: " + chosenFile.getName()
                        + " (" + count + " tên tham số duy nhất).");
            } catch (Exception ex) {
                runOnEdtAsync(() -> {
                    lblWordlistStatus.setText(wordlistManager.getSourceSummary());
                    btnLoadWordlist.setEnabled(currentState == HiddenParamMiner.MinerState.IDLE);
                    btnResetWordlist.setEnabled(currentState == HiddenParamMiner.MinerState.IDLE);
                    JOptionPane.showMessageDialog(
                            SwingUtilities.getWindowAncestor(this),
                            "Không thể đọc file wordlist:\n" + ex.getMessage(),
                            "Wordlist Load Error",
                            JOptionPane.ERROR_MESSAGE
                    );
                });
            }
        }, "PT-Load-Param-Wordlist");
        loader.setDaemon(true);
        loader.start();
    }

    private void handleStartDiscovery() {
        if (miner.isRunning()) {
            forwardLog("[!] Phiên Hidden Param Discovery đang chạy.");
            return;
        }

        if (endpointTable.isEditing() && endpointTable.getCellEditor() != null) {
            endpointTable.getCellEditor().stopCellEditing();
        }

        List<String> words = wordlistManager.getParamNames();
        if (words.isEmpty()) {
            JOptionPane.showMessageDialog(
                    SwingUtilities.getWindowAncestor(this),
                    "Chưa nạp danh sách tên tham số (.txt)!\nHãy bấm 'Load Wordlist (.txt)...' (ví dụ burp-parameter-names.txt) trước khi bắt đầu.",
                    "Wordlist Required",
                    JOptionPane.WARNING_MESSAGE
            );
            return;
        }

        boolean testUrl = chkUrlQuery.isSelected();
        boolean testBody = chkPostBody.isSelected();
        if (!testUrl && !testBody) {
            JOptionPane.showMessageDialog(
                    SwingUtilities.getWindowAncestor(this),
                    "Vui lòng chọn ít nhất 1 vị trí kiểm tra: 'URL Query' và/hoặc 'POST Body'.",
                    "Location Required",
                    JOptionPane.WARNING_MESSAGE
            );
            return;
        }

        List<EndpointTarget> selectedEndpoints = endpointTableModel.getSelectedEndpoints();
        if (selectedEndpoints.isEmpty()) {
            JOptionPane.showMessageDialog(
                    SwingUtilities.getWindowAncestor(this),
                    "Bạn chưa tick chọn Endpoint mục tiêu nào ở bảng '1. Target Endpoints'!",
                    "No Target Endpoints Selected",
                    JOptionPane.WARNING_MESSAGE
            );
            return;
        }

        int batchSize = ((Number) spinnerBatchSize.getValue()).intValue();
        boolean stopOnFirstLikely = chkStopOnFirstLikely.isSelected();

        long estimatedPairs = (long) selectedEndpoints.size() * words.size();
        long batchesPerEndpoint = (words.size() + batchSize - 1L) / Math.max(1, batchSize);
        long estimatedBatchReqs = (long) selectedEndpoints.size() * batchesPerEndpoint;
        if (estimatedBatchReqs > LARGE_SCAN_WARNING_THRESHOLD) {
            int confirm = JOptionPane.showConfirmDialog(
                    SwingUtilities.getWindowAncestor(this),
                    String.format(
                            "Khối lượng kiểm tra dự kiến khá lớn:\n"
                                    + "- Tổng cặp kiểm tra: %d endpoints × %,d params = %,d cặp (mỗi vị trí)\n"
                                    + "- Số request lô dự kiến (Batch=%d): %,d requests (mỗi vị trí)\n\n"
                                    + "Bạn có chắc chắn muốn bắt đầu phiên rà soát không?",
                            selectedEndpoints.size(), words.size(), estimatedPairs, batchSize, estimatedBatchReqs
                    ),
                    "Confirm Large Hidden Param Discovery",
                    JOptionPane.YES_NO_OPTION,
                    JOptionPane.WARNING_MESSAGE
            );
            if (confirm != JOptionPane.YES_OPTION) {
                return;
            }
        }

        String probeValue = txtProbeValue.getText();
        if (probeValue == null || probeValue.isBlank()) {
            probeValue = HiddenParamMiner.DEFAULT_PROBE_VALUE;
            txtProbeValue.setText(probeValue);
        }

        int threads = ((Number) spinnerThreads.getValue()).intValue();
        int delayMs = ((Number) spinnerDelayMs.getValue()).intValue();

        clearAlertBanner();
        resultTableModel.clear();
        lastFilteredCount = 0;
        lastRequestsSent = 0;
        resetEvidenceEditorsOnEdt();
        updateResultButtonsAndStatsOnEdt();
        endpointTableModel.resetStatusesFor(selectedEndpoints);

        HiddenParamMiner.DiscoveryConfig config = new HiddenParamMiner.DiscoveryConfig(
                selectedEndpoints,
                words,
                probeValue,
                testUrl,
                testBody,
                threads,
                delayMs,
                HiddenParamMiner.DEFAULT_TIMEOUT_MS,
                HiddenParamMiner.DEFAULT_RATE_LIMIT_THRESHOLD,
                batchSize,
                stopOnFirstLikely
        );

        miner.startDiscovery(config, new HiddenParamMiner.DiscoveryListener() {
            @Override
            public void onStateChanged(HiddenParamMiner.MinerState state) {
                setMinerState(state);
            }

            @Override
            public void onEndpointStatusUpdated(EndpointTarget endpoint, String statusText) {
                runOnEdtAsync(() -> endpointTableModel.updateEndpointStatus(endpoint, statusText));
                if (endpoint != null && statusText != null) {
                    String upper = statusText.toUpperCase(Locale.ROOT);
                    String hostWithPort = DashboardPayloadBuilder.formatHostWithPort(endpoint.getBaseRequest(), endpoint.getHost());
                    String epLabel = endpoint.getBaseRequest() != null
                            ? endpoint.getBaseRequest().method() + " " + HistoryCollector.extractCleanPath(endpoint.getBaseRequest())
                            : "";
                    if (upper.contains("DEAD")) {
                        emitOperationalAlert(
                                "ENDPOINT_DEAD", "CRITICAL", hostWithPort, epLabel,
                                "Hidden Param Discovery: Endpoint [" + hostWithPort + " | " + epLabel + "] chuyển trạng thái " + statusText,
                                null
                        );
                    } else if (upper.contains("UNREACHABLE")) {
                        emitOperationalAlert(
                                "BASELINE_UNREACHABLE", "WARNING", hostWithPort, epLabel,
                                "Hidden Param Discovery: Endpoint [" + hostWithPort + " | " + epLabel + "] unreachable (" + statusText + ")",
                                null
                        );
                    }
                }
            }

            @Override
            public void onCandidateFound(HiddenParamResult result) {
                runOnEdtAsync(() -> {
                    lastRequestsSent = miner.getActualRequestsSent();
                    resultTableModel.addResult(result);
                    updateResultButtonsAndStatsOnEdt();
                });
            }

            @Override
            public void onProgressUpdated(int completed,
                                          int total,
                                          int likelyCount,
                                          int lowCount,
                                          int filteredCount,
                                          String statusMessage) {
                runOnEdtAsync(() -> {
                    lastFilteredCount = filteredCount;
                    lastRequestsSent = miner.getActualRequestsSent();
                    int safeTotal = Math.max(1, total);
                    progressBar.setMinimum(0);
                    progressBar.setMaximum(safeTotal);
                    progressBar.setValue(Math.min(Math.max(0, completed), safeTotal));
                    progressBar.setString(statusMessage != null ? statusMessage : "");
                    updateResultButtonsAndStatsOnEdt();
                });
            }

            @Override
            public void onRateLimitPaused(String host, String message) {
                showAlertBanner("RATE_LIMIT", message);
                emitOperationalAlert("RATE_LIMIT", "HIGH", host != null ? host : "", "", message, 429);
            }

            @Override
            public void onLog(String message) {
                forwardLog(message);
            }

            @Override
            public void onFinished(boolean stoppedByUser, int likelyCount, int lowCount, int filteredCount) {
                runOnEdtAsync(() -> {
                    lastFilteredCount = filteredCount;
                    lastRequestsSent = miner.getActualRequestsSent();
                    updateResultButtonsAndStatsOnEdt();
                });
            }
        });
    }

    private void setMinerState(HiddenParamMiner.MinerState state) {
        final HiddenParamMiner.MinerState target = (state != null) ? state : HiddenParamMiner.MinerState.IDLE;
        runOnEdtAsync(() -> {
            this.currentState = target;
            boolean active = (target != HiddenParamMiner.MinerState.IDLE);
            boolean paused = (target == HiddenParamMiner.MinerState.PAUSED);

            if (active && endpointTable.isEditing() && endpointTable.getCellEditor() != null) {
                endpointTable.getCellEditor().stopCellEditing();
            }

            endpointTableModel.setEditable(!active);
            btnLoadWordlist.setEnabled(!active);
            btnResetWordlist.setEnabled(!active);
            txtProbeValue.setEnabled(!active);
            chkUrlQuery.setEnabled(!active);
            chkPostBody.setEnabled(!active);
            spinnerBatchSize.setEnabled(!active);
            chkStopOnFirstLikely.setEnabled(!active);

            boolean allowTune = !active || paused;
            spinnerThreads.setEnabled(allowTune);
            spinnerDelayMs.setEnabled(allowTune);

            boolean hasEndpoints = endpointTableModel.getRowCount() > 0;
            btnSelectAllEndpoints.setEnabled(!active && hasEndpoints);
            btnClearEndpoints.setEnabled(!active && hasEndpoints);
            btnStartDiscovery.setEnabled(!active);

            btnPauseContinue.setEnabled(active);
            btnPauseContinue.setText(paused ? "Continue" : "Pause");
            btnStop.setEnabled(active);

            if (!active && progressBar.getString().isEmpty()) {
                progressBar.setString("Idle");
            }
        });
    }

    private void showAlertBanner(String type, String message) {
        runOnEdtAsync(() -> {
            boolean dark = isDarkColor(getBackground());
            alertBannerPanel.setBackground(dark ? ALERT_BG_DARK : ALERT_BG_LIGHT);
            lblAlertBannerText.setForeground(dark ? ALERT_FG_DARK : ALERT_FG_LIGHT);
            String full = "[" + type + "] " + (message != null ? message : "");
            lblAlertBannerText.setText(full);
            lblAlertBannerText.setToolTipText(full);
            alertBannerPanel.setVisible(true);
            alertBannerPanel.revalidate();
            alertBannerPanel.repaint();
        });
    }

    private void clearAlertBanner() {
        runOnEdtAsync(() -> {
            lblAlertBannerText.setText("");
            lblAlertBannerText.setToolTipText(null);
            alertBannerPanel.setVisible(false);
            alertBannerPanel.revalidate();
            alertBannerPanel.repaint();
        });
    }

    private void applyEndpointFilterOnEdt() {
        Object sel = cmbEndpointFilter.getSelectedItem();
        boolean zeroOnly = FILTER_ENDPOINTS_ZERO_PARAM.equals(sel != null ? sel.toString() : "");
        if (!zeroOnly) {
            endpointSorter.setRowFilter(null);
        } else {
            endpointSorter.setRowFilter(new RowFilter<>() {
                @Override
                public boolean include(Entry<? extends EndpointCandidateTableModel, ? extends Integer> entry) {
                    int visibleParams = (Integer) entry.getValue(5);
                    return visibleParams == 0;
                }
            });
        }
    }

    private void setVisibleEndpointsSelectedOnEdt(boolean selected) {
        if (currentState != HiddenParamMiner.MinerState.IDLE) {
            return;
        }
        int viewCount = endpointTable.getRowCount();
        for (int viewRow = 0; viewRow < viewCount; viewRow++) {
            int modelRow = endpointTable.convertRowIndexToModel(viewRow);
            endpointTableModel.setSelectedAt(modelRow, selected);
        }
        endpointTableModel.fireTableDataChanged();
        updateEndpointStatsOnEdt();
    }

    private void updateEndpointStatsOnEdt() {
        int total = endpointTableModel.getRowCount();
        int selected = endpointTableModel.getSelectedCount();
        int zeroParam = endpointTableModel.getZeroParamCount();
        if (total == 0) {
            lblEndpointStats.setText("No endpoints loaded. Collect hosts on Tab 1 or right-click 'Send to PT Assistant'.");
        } else {
            lblEndpointStats.setText(String.format(
                    "Selected: %d / %d endpoints (%d zero-param)",
                    selected, total, zeroParam
            ));
        }
    }

    private void applyResultFilterOnEdt() {
        Object tierSel = cmbConfidenceFilter.getSelectedItem();
        final boolean likelyOnly = FILTER_TIER_LIKELY_ONLY.equals(tierSel != null ? tierSel.toString() : "");
        String rawQuery = txtResultSearch.getText();
        final String keyword = (rawQuery != null) ? rawQuery.trim().toLowerCase(Locale.ROOT) : "";

        if (!likelyOnly && keyword.isEmpty()) {
            resultSorter.setRowFilter(null);
            return;
        }

        resultSorter.setRowFilter(new RowFilter<>() {
            @Override
            public boolean include(Entry<? extends DiscoveredParamTableModel, ? extends Integer> entry) {
                HiddenParamResult res = entry.getModel().getResultAt(entry.getIdentifier());
                if (res == null) {
                    return false;
                }
                if (likelyOnly && res.getConfidence() != HiddenParamResult.Confidence.LIKELY) {
                    return false;
                }
                if (keyword.isEmpty()) {
                    return true;
                }
                return containsIgnoreCase(res.getHost(), keyword)
                        || containsIgnoreCase(res.getEndpointLabel(), keyword)
                        || containsIgnoreCase(res.getParamName(), keyword)
                        || containsIgnoreCase(res.getParamType().name(), keyword)
                        || containsIgnoreCase(res.getConfidence().name(), keyword)
                        || containsIgnoreCase(String.valueOf(res.getStatusCode()), keyword)
                        || containsIgnoreCase(res.getReason(), keyword);
            }
        });
    }

    private void updateResultButtonsAndStatsOnEdt() {
        int likely = resultTableModel.getCountByConfidence(HiddenParamResult.Confidence.LIKELY);
        int low = resultTableModel.getCountByConfidence(HiddenParamResult.Confidence.LOW);
        int selectedCount = resultTableModel.getSelectedCount();

        lblDiscoveryStats.setText(String.format(
                "LIKELY: %d | LOW: %d | Filtered: %d | Reqs: %d",
                likely, low, lastFilteredCount, lastRequestsSent
        ));
        btnAddToInjectable.setEnabled(selectedCount > 0);
        btnAddToInjectable.setText(selectedCount > 0
                ? String.format("Add Selected (%d) to Injectable Inputs ->", selectedCount)
                : "Add Selected to Injectable Inputs ->");
    }

    private void handleResultSelectionChangedOnEdt() {
        int viewRow = resultTable.getSelectedRow();
        if (viewRow < 0) {
            resetEvidenceEditorsOnEdt();
            return;
        }
        int modelRow = resultTable.convertRowIndexToModel(viewRow);
        HiddenParamResult item = resultTableModel.getResultAt(modelRow);
        if (item == null) {
            resetEvidenceEditorsOnEdt();
            return;
        }
        probeRequestEditor.setRequest(item.getProbeRequest() != null ? item.getProbeRequest() : HttpRequest.httpRequest());
        candidateResponseEditor.setResponse(item.getProbeResponse() != null ? item.getProbeResponse() : HttpResponse.httpResponse());
        dummyBaselineEditor.setResponse(item.getDummyBaselineResponse() != null ? item.getDummyBaselineResponse() : HttpResponse.httpResponse());
    }

    private void resetEvidenceEditorsOnEdt() {
        probeRequestEditor.setRequest(HttpRequest.httpRequest());
        candidateResponseEditor.setResponse(HttpResponse.httpResponse());
        dummyBaselineEditor.setResponse(HttpResponse.httpResponse());
    }

    private void configureEndpointTableColumns() {
        TableColumnModel cm = endpointTable.getColumnModel();
        cm.getColumn(0).setPreferredWidth(60);
        cm.getColumn(0).setMaxWidth(75);
        cm.getColumn(1).setPreferredWidth(40);
        cm.getColumn(1).setMaxWidth(55);
        cm.getColumn(2).setPreferredWidth(160);
        cm.getColumn(3).setPreferredWidth(65);
        cm.getColumn(3).setMaxWidth(85);
        cm.getColumn(4).setPreferredWidth(300);
        cm.getColumn(5).setPreferredWidth(95);
        cm.getColumn(5).setMaxWidth(115);
        cm.getColumn(6).setPreferredWidth(100);
        cm.getColumn(6).setMaxWidth(130);

        cm.getColumn(6).setCellRenderer(new DefaultTableCellRenderer() {
            @Override
            public Component getTableCellRendererComponent(JTable table, Object value,
                                                           boolean isSelected, boolean hasFocus,
                                                           int row, int column) {
                Component comp = super.getTableCellRendererComponent(table, value, isSelected, hasFocus, row, column);
                String text = (value != null) ? value.toString() : "";
                setHorizontalAlignment(SwingConstants.CENTER);
                if (!isSelected) {
                    boolean dark = isDarkColor(table.getBackground());
                    if ("READY".equals(text)) {
                        comp.setForeground(dark ? new Color(110, 220, 140) : new Color(20, 128, 55));
                        comp.setFont(comp.getFont().deriveFont(Font.BOLD));
                    } else if ("UNREACHABLE".equals(text) || "DEAD".equals(text)) {
                        comp.setForeground(dark ? new Color(255, 130, 95) : new Color(200, 65, 20));
                        comp.setFont(comp.getFont().deriveFont(Font.BOLD));
                    } else if ("SKIPPED".equals(text)) {
                        comp.setForeground(blendColor(table.getForeground(), table.getBackground(), 0.45f));
                        comp.setFont(comp.getFont().deriveFont(Font.ITALIC));
                    } else {
                        comp.setForeground(table.getForeground());
                        comp.setFont(comp.getFont().deriveFont(Font.PLAIN));
                    }
                }
                return comp;
            }
        });
    }

    private void configureResultTableColumnsAndRenderers() {
        TableColumnModel cm = resultTable.getColumnModel();
        // 0: Select?, 1: #, 2: Host, 3: Endpoint, 4: Param Name, 5: Location, 6: Tier, 7: Status, 8: Len Δ, 9: Reason
        cm.getColumn(0).setPreferredWidth(55);
        cm.getColumn(0).setMaxWidth(70);
        cm.getColumn(1).setPreferredWidth(38);
        cm.getColumn(1).setMaxWidth(55);
        cm.getColumn(2).setPreferredWidth(140);
        cm.getColumn(3).setPreferredWidth(190);
        cm.getColumn(4).setPreferredWidth(120);
        cm.getColumn(5).setPreferredWidth(70);
        cm.getColumn(5).setMaxWidth(90);
        cm.getColumn(6).setPreferredWidth(70);
        cm.getColumn(6).setMaxWidth(90);
        cm.getColumn(7).setPreferredWidth(55);
        cm.getColumn(7).setMaxWidth(75);
        cm.getColumn(8).setPreferredWidth(80);
        cm.getColumn(8).setMaxWidth(105);
        cm.getColumn(9).setPreferredWidth(240);

        DefaultTableCellRenderer rowRenderer = new DefaultTableCellRenderer() {
            @Override
            public Component getTableCellRendererComponent(JTable table, Object value,
                                                           boolean isSelected, boolean hasFocus,
                                                           int row, int column) {
                Object displayValue = value;
                if (column == 8 && value instanceof Number num) {
                    displayValue = String.format(Locale.US, "%+dB", num.intValue());
                }

                Component comp = super.getTableCellRendererComponent(table, displayValue, isSelected, hasFocus, row, column);

                if (column == 1 || column == 5 || column == 6 || column == 7 || column == 8) {
                    setHorizontalAlignment(SwingConstants.CENTER);
                } else {
                    setHorizontalAlignment(SwingConstants.LEFT);
                }

                if (!isSelected) {
                    int modelRow = table.convertRowIndexToModel(row);
                    HiddenParamResult item = resultTableModel.getResultAt(modelRow);
                    boolean dark = isDarkColor(table.getBackground());
                    if (item != null && item.getConfidence() == HiddenParamResult.Confidence.LIKELY) {
                        comp.setBackground(dark ? LIKELY_BG_DARK : LIKELY_BG_LIGHT);
                        comp.setForeground(dark ? LIKELY_FG_DARK : LIKELY_FG_LIGHT);
                        comp.setFont(comp.getFont().deriveFont(Font.BOLD));
                    } else {
                        comp.setBackground(table.getBackground());
                        comp.setForeground(blendColor(table.getForeground(), table.getBackground(), 0.45f));
                        comp.setFont(comp.getFont().deriveFont(Font.ITALIC));
                    }
                }
                return comp;
            }
        };

        for (int col = 1; col < resultTableModel.getColumnCount(); col++) {
            cm.getColumn(col).setCellRenderer(rowRenderer);
        }
    }

    private void forwardLog(String message) {
        if (logConsumer != null && message != null) {
            logConsumer.accept(message);
        }
    }

    private void emitOperationalAlert(String alertType,
                                      String severity,
                                      String host,
                                      String endpoint,
                                      String message,
                                      Integer statusCode) {
        Consumer<DashboardPayloadBuilder.OperationalAlert> consumer = this.operationalAlertConsumer;
        if (consumer != null) {
            consumer.accept(new DashboardPayloadBuilder.OperationalAlert(
                    alertType, severity, host, endpoint, message, statusCode, "hidden-param"
            ));
        }
    }

    private static void runOnEdtAsync(Runnable task) {
        if (SwingUtilities.isEventDispatchThread()) {
            task.run();
        } else {
            SwingUtilities.invokeLater(task);
        }
    }

    private static boolean containsIgnoreCase(String text, String lowerKeyword) {
        return text != null && text.toLowerCase(Locale.ROOT).contains(lowerKeyword);
    }

    private static boolean isDarkColor(Color color) {
        if (color == null) {
            return false;
        }
        double luminance = (0.299 * color.getRed()) + (0.587 * color.getGreen()) + (0.114 * color.getBlue());
        return luminance < 128.0;
    }

    private static Color blendColor(Color fg, Color bg, float weightBg) {
        if (fg == null || bg == null) {
            return Color.GRAY;
        }
        float wFg = 1.0f - weightBg;
        int r = Math.round(fg.getRed() * wFg + bg.getRed() * weightBg);
        int g = Math.round(fg.getGreen() * wFg + bg.getGreen() * weightBg);
        int b = Math.round(fg.getBlue() * wFg + bg.getBlue() * weightBg);
        return new Color(
                Math.min(255, Math.max(0, r)),
                Math.min(255, Math.max(0, g)),
                Math.min(255, Math.max(0, b))
        );
    }

    // =========================================================================
    // INNER TABLE MODELS (Truy cập trên luồng Swing EDT)
    // =========================================================================

    private static final class EndpointCandidateTableModel extends AbstractTableModel {

        private static final String[] COLUMNS = {
                "Select?", "#", "Host", "Method", "Endpoint Path", "Visible Params", "Status"
        };
        private static final Class<?>[] TYPES = {
                Boolean.class, Integer.class, String.class, String.class, String.class, Integer.class, String.class
        };

        private static final class Row {
            boolean selected;
            final EndpointTarget endpoint;
            String status;

            Row(boolean selected, EndpointTarget endpoint) {
                this.selected = selected;
                this.endpoint = endpoint;
                this.status = "PENDING";
            }
        }

        private final List<Row> rows = new ArrayList<>();
        private boolean editable = true;
        private Runnable selectionChangeListener;

        void setSelectionChangeListener(Runnable listener) {
            this.selectionChangeListener = listener;
        }

        void setEditable(boolean editable) {
            this.editable = editable;
        }

        void setEndpoints(List<EndpointTarget> endpoints) {
            rows.clear();
            if (endpoints != null) {
                for (EndpointTarget ep : endpoints) {
                    if (ep == null) {
                        continue;
                    }
                    // Mặc định chỉ tự tick các Endpoint 0-param
                    boolean defaultSelected = !ep.hasVisibleParams();
                    rows.add(new Row(defaultSelected, ep));
                }
            }
            fireTableDataChanged();
            notifySelectionChanged();
        }

        void setSelectedAt(int modelRow, boolean selected) {
            if (modelRow >= 0 && modelRow < rows.size()) {
                rows.get(modelRow).selected = selected;
            }
        }

        void resetStatusesFor(List<EndpointTarget> selected) {
            for (Row row : rows) {
                if (selected.contains(row.endpoint)) {
                    row.status = "PENDING";
                }
            }
            fireTableDataChanged();
        }

        void updateEndpointStatus(EndpointTarget endpoint, String statusText) {
            if (endpoint == null) {
                return;
            }
            for (int i = 0; i < rows.size(); i++) {
                Row row = rows.get(i);
                if (row.endpoint == endpoint) {
                    row.status = (statusText != null && !statusText.isBlank()) ? statusText : "-";
                    fireTableCellUpdated(i, 6);
                }
            }
        }

        List<EndpointTarget> getSelectedEndpoints() {
            List<EndpointTarget> list = new ArrayList<>();
            for (Row row : rows) {
                if (row.selected) {
                    list.add(row.endpoint);
                }
            }
            return list;
        }

        int getSelectedCount() {
            int c = 0;
            for (Row r : rows) {
                if (r.selected) c++;
            }
            return c;
        }

        int getZeroParamCount() {
            int c = 0;
            for (Row r : rows) {
                if (!r.endpoint.hasVisibleParams()) c++;
            }
            return c;
        }

        @Override
        public int getRowCount() {
            return rows.size();
        }

        @Override
        public int getColumnCount() {
            return COLUMNS.length;
        }

        @Override
        public String getColumnName(int column) {
            return COLUMNS[column];
        }

        @Override
        public Class<?> getColumnClass(int columnIndex) {
            return TYPES[columnIndex];
        }

        @Override
        public boolean isCellEditable(int rowIndex, int columnIndex) {
            return editable && columnIndex == 0;
        }

        @Override
        public Object getValueAt(int rowIndex, int columnIndex) {
            Row row = rows.get(rowIndex);
            HttpRequest req = row.endpoint.getBaseRequest();
            return switch (columnIndex) {
                case 0 -> row.selected;
                case 1 -> rowIndex + 1;
                case 2 -> row.endpoint.getHost();
                case 3 -> req.method();
                case 4 -> HistoryCollector.extractCleanPath(req);
                case 5 -> row.endpoint.getParameters().size();
                case 6 -> row.status;
                default -> "";
            };
        }

        @Override
        public void setValueAt(Object aValue, int rowIndex, int columnIndex) {
            if (!editable || columnIndex != 0 || rowIndex < 0 || rowIndex >= rows.size()) {
                return;
            }
            if (aValue instanceof Boolean b) {
                rows.get(rowIndex).selected = b;
                fireTableCellUpdated(rowIndex, columnIndex);
                notifySelectionChanged();
            }
        }

        private void notifySelectionChanged() {
            if (selectionChangeListener != null) {
                selectionChangeListener.run();
            }
        }
    }

    private static final class DiscoveredParamTableModel extends AbstractTableModel {

        private static final String[] COLUMNS = {
                "Select?", "#", "Host", "Endpoint", "Param Name", "Location", "Tier", "Status", "Len Δ", "Reason"
        };
        private static final Class<?>[] TYPES = {
                Boolean.class, Integer.class, String.class, String.class, String.class,
                String.class, String.class, Integer.class, Integer.class, String.class
        };

        private final List<HiddenParamResult> items = new ArrayList<>();
        private Runnable selectionChangeListener;

        void setSelectionChangeListener(Runnable listener) {
            this.selectionChangeListener = listener;
        }

        void addResult(HiddenParamResult item) {
            if (item == null) {
                return;
            }
            int idx = items.size();
            items.add(item);
            fireTableRowsInserted(idx, idx);
            notifySelectionChanged();
        }

        void clear() {
            items.clear();
            fireTableDataChanged();
            notifySelectionChanged();
        }

        HiddenParamResult getResultAt(int modelRow) {
            if (modelRow < 0 || modelRow >= items.size()) {
                return null;
            }
            return items.get(modelRow);
        }

        List<HiddenParamResult> getSelectedResults() {
            List<HiddenParamResult> out = new ArrayList<>();
            for (HiddenParamResult item : items) {
                if (item.isSelected()) {
                    out.add(item);
                }
            }
            return out;
        }

        int getSelectedCount() {
            int c = 0;
            for (HiddenParamResult item : items) {
                if (item.isSelected()) c++;
            }
            return c;
        }

        int getCountByConfidence(HiddenParamResult.Confidence confidence) {
            int c = 0;
            for (HiddenParamResult item : items) {
                if (item.getConfidence() == confidence) c++;
            }
            return c;
        }

        @Override
        public int getRowCount() {
            return items.size();
        }

        @Override
        public int getColumnCount() {
            return COLUMNS.length;
        }

        @Override
        public String getColumnName(int column) {
            return COLUMNS[column];
        }

        @Override
        public Class<?> getColumnClass(int columnIndex) {
            return TYPES[columnIndex];
        }

        @Override
        public boolean isCellEditable(int rowIndex, int columnIndex) {
            return columnIndex == 0;
        }

        @Override
        public Object getValueAt(int rowIndex, int columnIndex) {
            HiddenParamResult item = items.get(rowIndex);
            return switch (columnIndex) {
                case 0 -> item.isSelected();
                case 1 -> rowIndex + 1;
                case 2 -> item.getHost();
                case 3 -> item.getEndpointLabel();
                case 4 -> item.getParamName();
                case 5 -> item.getParamType().name();
                case 6 -> item.getConfidence().name();
                case 7 -> item.getStatusCode();
                case 8 -> item.getLengthDelta();
                case 9 -> item.getReason();
                default -> "";
            };
        }

        @Override
        public void setValueAt(Object aValue, int rowIndex, int columnIndex) {
            if (columnIndex != 0 || rowIndex < 0 || rowIndex >= items.size()) {
                return;
            }
            if (aValue instanceof Boolean b) {
                items.get(rowIndex).setSelected(b);
                fireTableCellUpdated(rowIndex, columnIndex);
                notifySelectionChanged();
            }
        }

        private void notifySelectionChanged() {
            if (selectionChangeListener != null) {
                selectionChangeListener.run();
            }
        }
    }
}

package ptassistant.ui;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.ui.editor.EditorOptions;
import burp.api.montoya.ui.editor.HttpRequestEditor;
import burp.api.montoya.ui.editor.HttpResponseEditor;
import ptassistant.collector.HistoryCollector;
import ptassistant.engine.TestInputManager;
import ptassistant.integration.DashboardClient;
import ptassistant.integration.DashboardConfig;
import ptassistant.integration.DashboardPayloadBuilder;
import ptassistant.integration.LiveDashboardBridge;
import ptassistant.model.BaselineProfile;
import ptassistant.model.EndpointTarget;
import ptassistant.model.HiddenParamResult;
import ptassistant.model.ResultCluster;
import ptassistant.model.ScanResultItem;
import ptassistant.model.TargetParameter;

import javax.swing.*;
import javax.swing.border.CompoundBorder;
import javax.swing.border.EmptyBorder;
import javax.swing.border.MatteBorder;
import javax.swing.border.TitledBorder;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import javax.swing.filechooser.FileNameExtensionFilter;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.DefaultTableModel;
import javax.swing.table.TableCellRenderer;
import javax.swing.table.TableColumnModel;
import javax.swing.table.TableRowSorter;
import javax.swing.text.DefaultCaret;
import java.awt.*;
import java.awt.event.ActionEvent;
import java.awt.event.ActionListener;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.io.File;
import java.io.IOException;
import java.lang.reflect.InvocationTargetException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.IntSupplier;
import java.util.function.Supplier;

/**
 * Giao diện Tab chính "PT Assistant" (Task 8.1):
 * - Thanh điều khiển 2 dòng phía trên (NORTH): Bộ lọc Scope/Rules, nguồn chuỗi kiểm thử và tham số chạy đa luồng.
 * - Khu vực chính (CENTER) chia 3 tầng co giãn dọc bằng 2 JSplitPane:
 *   + Tầng 1 (~24%): Chia đôi ngang 1A "Target Sources (Multi-Host)" (~34%) và 1B "Injectable Inputs" (~66%).
 *   + Tầng 2 (~36%): "2. Scan Results" (gom cụm theo ClusterKey, phân tầng 4 Tier CONFIRMED/NOTABLE/LOW/NORMAL, xem Members, Send to Repeater).
 *   + Tầng 3 (~40%): "3. Evidence Inspector" (nhúng HttpRequestEditor & HttpResponseEditor gốc của Montoya API).
 * - Cửa sổ Mini Log độc lập (non-modal JDialog).
 */
public class MainTabPanel extends JPanel {

    public enum ScanUiState {
        IDLE,
        RUNNING,
        PAUSED
    }

    private static final String DEFAULT_SUMMARY_TEXT =
            "No inputs loaded yet. Tick target host(s) in 1A -> Click '1. Collect Selected Hosts ->' (or right-click 'Send to PT Assistant').";

    private static final String ALL_HOSTS_OPTION = "All Hosts";

    private static final String TIER_FILTER_ALL = "All Tiers";
    private static final String TIER_FILTER_CONFIRMED_NOTABLE = "CONFIRMED + NOTABLE";
    private static final String TIER_FILTER_CONFIRMED_ONLY = "CONFIRMED only";
    private static final String TIER_FILTER_LOW_ONLY = "LOW / Rejected only";

    private static final Color CONFIRMED_BG_COLOR = new Color(248, 215, 218);
    private static final Color CONFIRMED_FG_COLOR = new Color(132, 32, 41);
    private static final Color NOTABLE_BG_COLOR = new Color(255, 243, 205);
    private static final Color NOTABLE_FG_COLOR = new Color(102, 60, 0);

    private static final Color[] HOST_COLORS_LIGHT = {
            new Color(0, 90, 180),
            new Color(15, 118, 70),
            new Color(120, 40, 160),
            new Color(175, 80, 10),
            new Color(165, 30, 80),
            new Color(55, 70, 155)
    };

    private static final Color[] HOST_COLORS_DARK = {
            new Color(100, 181, 246),
            new Color(110, 220, 155),
            new Color(195, 145, 245),
            new Color(255, 185, 95),
            new Color(245, 125, 150),
            new Color(110, 215, 225)
    };

    private final MontoyaApi api;
    private final TestInputManager testInputManager;
    private final HistoryCollector.FilterConfig filterConfig = new HistoryCollector.FilterConfig();

    // Trạng thái nội bộ (chỉ truy cập trên luồng Swing EDT)
    private boolean currentlyRunning = false;
    private String currentSourceLabel = "";
    private boolean logDialogPositionedOnce = false;
    private List<HistoryCollector.HostEntry> cachedHostEntries = new ArrayList<>();
    private final List<HistoryCollector.HostEntry> visibleHostEntries = new ArrayList<>();
    private final Map<String, Boolean> hostSelectionState = new LinkedHashMap<>();
    private boolean updatingHostTable = false;
    private boolean updatingResultHostFilter = false;
    private ActionListener filterChangedListener;

    // Ngưỡng Health Guard & Auth Refresh (cấu hình trong Rules & Guard)
    private volatile int healthCheckThreshold = 15;
    private volatile int rateLimitThreshold = 10;
    private volatile int authExpireThreshold = 5;

    // Dòng 1 (NORTH): Bộ lọc & Nguồn dữ liệu kiểm thử
    private final JCheckBox chkInScopeOnly;
    private final JButton btnFilterRules;
    private final JLabel lblPayloadSource;
    private final JButton btnLoadFile;
    private final JButton btnResetDefault;
    private final JCheckBox chkPreservePrefix;
    private final JCheckBox chkAppendExtension;

    // Dòng 2 (NORTH): Thực thi đa luồng, Baseline Timeout & Cửa sổ Log
    private final JSpinner spinnerThreads;
    private final JSpinner spinnerDelayMs;
    private final JSpinner spinnerBaselineTimeoutSec;
    private final JCheckBox chkStopOnConfirmed;
    private final JButton btnCaptureBaselines;
    private final JButton btnStartScan;
    private final JButton btnPauseContinue;
    private final JButton btnRefreshAuthContinue;
    private final Font defaultRefreshAuthFont;
    private final Color defaultRefreshAuthBg;
    private final Color defaultRefreshAuthFg;
    private final JButton btnStop;
    private final JButton btnOpenLog;

    // Thanh cảnh báo vận hành 1 dòng dưới NORTH
    private final JPanel alertBannerPanel;
    private final JLabel lblAlertBannerText;

    // Tầng 1A (Trái): Multi-Host Target Sources
    private final JButton btnRefreshHosts;
    private final JButton btnSelectAllHosts;
    private final JButton btnClearAllHosts;
    private final JCheckBox chkShowNoiseHosts;
    private final DefaultTableModel hostTableModel;
    private final JTable hostTable;
    private final JLabel lblHostSelectionStats;
    private final JButton btnCollectHostInputs;

    // Tầng 1B (Phải): Bảng chọn tham số Injectable Inputs
    private final JLabel lblInputSummary;
    private final JButton btnSelectAllInputs;
    private final JButton btnClearAllInputs;
    private final SelectableInputTableModel inputTableModel;
    private final JTable inputTable;

    // Tầng 2: Bảng kết quả thời gian thực Scan Results (Cluster-based)
    private final JComboBox<String> cmbTierFilter;
    private final JComboBox<String> cmbResultHostFilter;
    private final JTextField txtResultFilter;
    private final JLabel lblResultStats;
    private final JButton btnViewMembers;
    private final JButton btnSendRepeater;
    private final JLabel lblLiveSyncStatus;
    private final JButton btnPushDashboard;
    private final JButton btnClearResults;
    private final ResultsTableModel resultsTableModel;
    private final JTable resultsTable;
    private final TableRowSorter<ResultsTableModel> resultsSorter;

    // Tích hợp Web Dashboard
    private final DashboardConfig dashboardConfig = new DashboardConfig();
    private final DashboardClient dashboardClient = new DashboardClient();
    private final LiveDashboardBridge liveDashboardBridge;
    private volatile long lastScanStartMs = 0L;
    private volatile long lastScanDurationMs = 0L;
    private volatile IntSupplier hiddenParamsCountSupplier;

    // Tầng 3: Trình xem bằng chứng gốc Montoya API (Evidence Inspector)
    private final HttpRequestEditor requestEditor;
    private final HttpResponseEditor responseEditor;
    private final HttpResponseEditor baselineEditor;

    // Thanh tiến độ dưới cùng (SOUTH)
    private final JProgressBar progressBar;

    // Cửa sổ Mini Log riêng (non-modal JDialog)
    private final JDialog logDialog;
    private final JTextArea txtLog;

    // Lưu thư mục mở gần nhất của JFileChooser
    private File lastDirectory;

    public MainTabPanel(MontoyaApi api, TestInputManager testInputManager) {
        super(new BorderLayout(8, 8));
        this.api = Objects.requireNonNull(api, "api không được null");
        this.testInputManager = Objects.requireNonNull(testInputManager, "testInputManager không được null");
        setBorder(new EmptyBorder(8, 8, 8, 8));

        // =====================================================================
        // KHỞI TẠO CỬA SỔ MINI LOG (NON-MODAL JDIALOG)
        // =====================================================================
        logDialog = new JDialog((Frame) null, "PT Assistant — Live Execution & Baseline Log", false);
        logDialog.setSize(760, 440);
        logDialog.setLocationByPlatform(true);
        logDialog.setDefaultCloseOperation(WindowConstants.HIDE_ON_CLOSE);

        JPanel logRootPanel = new JPanel(new BorderLayout(6, 6));
        logRootPanel.setBorder(new EmptyBorder(8, 8, 8, 8));

        txtLog = new JTextArea();
        txtLog.setEditable(false);
        txtLog.setLineWrap(false);
        ensureMonospacedLogFont();

        DefaultCaret caret = (DefaultCaret) txtLog.getCaret();
        caret.setUpdatePolicy(DefaultCaret.ALWAYS_UPDATE);

        JScrollPane logScrollPane = new JScrollPane(txtLog);
        logRootPanel.add(logScrollPane, BorderLayout.CENTER);

        JPanel logBottomBar = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 0));
        JButton btnClearLog = new JButton("Clear Log");
        JButton btnCloseLog = new JButton("Close");
        btnClearLog.addActionListener(e -> txtLog.setText(""));
        btnCloseLog.addActionListener(e -> logDialog.setVisible(false));
        logBottomBar.add(btnClearLog);
        logBottomBar.add(btnCloseLog);
        logRootPanel.add(logBottomBar, BorderLayout.SOUTH);

        logDialog.setContentPane(logRootPanel);

        // =====================================================================
        // PHẦN BẮC (NORTH): Thanh điều khiển gọn 2 dòng
        // =====================================================================
        JPanel northContainer = new JPanel();
        northContainer.setLayout(new BoxLayout(northContainer, BoxLayout.Y_AXIS));
        northContainer.setBorder(new CompoundBorder(
                new MatteBorder(0, 0, 1, 0, Color.GRAY),
                new EmptyBorder(0, 0, 4, 0)
        ));

        // --- Dòng 1: Scope & Filter Rules | Input Source ---
        JPanel row1 = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 4));
        row1.setAlignmentX(Component.LEFT_ALIGNMENT);

        chkInScopeOnly = new JCheckBox("In-Scope Only");
        chkInScopeOnly.setToolTipText("Chỉ hiển thị và thu thập các Request thuộc Burp Target Scope");

        btnFilterRules = new JButton("Rules & Guard...");
        btnFilterRules.setToolTipText("Cấu hình Blacklist Domain, HTTP Method, Tracking Params và Ngưỡng Health Guard / Auth");

        JSeparator vSep = new JSeparator(SwingConstants.VERTICAL);
        vSep.setPreferredSize(new Dimension(2, 22));

        lblPayloadSource = new JLabel(testInputManager.getSourceDescription());
        lblPayloadSource.setFont(lblPayloadSource.getFont().deriveFont(Font.BOLD));

        btnLoadFile = new JButton("Choose .txt...");
        btnResetDefault = new JButton("Built-in");
        chkPreservePrefix = new JCheckBox("Preserve Prefix");
        chkAppendExtension = new JCheckBox("Append Ext");

        row1.add(chkInScopeOnly);
        row1.add(btnFilterRules);
        row1.add(vSep);
        row1.add(new JLabel("Inputs:"));
        row1.add(lblPayloadSource);
        row1.add(btnLoadFile);
        row1.add(btnResetDefault);
        row1.add(chkPreservePrefix);
        row1.add(chkAppendExtension);

        // --- Dòng 2: Execution & Log Window ---
        JPanel row2 = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 4));
        row2.setAlignmentX(Component.LEFT_ALIGNMENT);

        spinnerThreads = new JSpinner(new SpinnerNumberModel(10, 1, 20, 1));
        spinnerDelayMs = new JSpinner(new SpinnerNumberModel(0, 0, 5000, 50));
        spinnerBaselineTimeoutSec = new JSpinner(new SpinnerNumberModel(15, 5, 60, 5));
        spinnerBaselineTimeoutSec.setToolTipText("Timeout cho mỗi lần gửi Capture Baseline (giây, mặc định 15s + tự động thử lại 1 lần)");

        chkStopOnConfirmed = new JCheckBox("Stop param on Confirmed");
        chkStopOnConfirmed.setToolTipText("Bỏ qua các payload còn lại của cặp Endpoint+Param ngay khi đạt mức CONFIRMED (không dừng ở NOTABLE)");

        btnCaptureBaselines = new JButton("Capture Baselines");
        btnCaptureBaselines.setEnabled(false);
        btnCaptureBaselines.setToolTipText("Thu thập trước Baseline + Error Baseline cho các Endpoint đang chọn (bỏ tick nếu timeout)");

        btnStartScan = new JButton("2. Start Scan");
        btnStartScan.setEnabled(false);

        btnPauseContinue = new JButton("Pause");
        btnPauseContinue.setEnabled(false);
        btnPauseContinue.setToolTipText("Tạm dừng phiên quét để chỉnh Threads / Delay (ms), sau đó bấm Continue");

        btnRefreshAuthContinue = new JButton("Refresh Auth & Continue");
        btnRefreshAuthContinue.setEnabled(false);
        btnRefreshAuthContinue.setToolTipText("Tìm Cookie / Authorization mới nhất từ Proxy History và tự động tiếp tục phiên quét");
        defaultRefreshAuthFont = btnRefreshAuthContinue.getFont();
        defaultRefreshAuthBg = btnRefreshAuthContinue.getBackground();
        defaultRefreshAuthFg = btnRefreshAuthContinue.getForeground();

        btnStop = new JButton("Stop");
        btnStop.setEnabled(false);

        btnOpenLog = new JButton("Log Window");

        row2.add(new JLabel("Threads:"));
        row2.add(spinnerThreads);
        row2.add(new JLabel("Delay(ms):"));
        row2.add(spinnerDelayMs);
        row2.add(new JLabel("Base Timeout(s):"));
        row2.add(spinnerBaselineTimeoutSec);
        row2.add(chkStopOnConfirmed);

        JSeparator vSep2 = new JSeparator(SwingConstants.VERTICAL);
        vSep2.setPreferredSize(new Dimension(2, 22));
        row2.add(vSep2);

        row2.add(btnCaptureBaselines);
        row2.add(btnStartScan);
        row2.add(btnPauseContinue);
        row2.add(btnRefreshAuthContinue);
        row2.add(btnStop);
        row2.add(btnOpenLog);

        // --- Thanh cảnh báo vận hành 1 dòng (ẩn mặc định) ---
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
        btnDismissAlert.setToolTipText("Đóng thanh cảnh báo");
        btnDismissAlert.addActionListener(e -> clearOperationalAlert());
        alertBannerPanel.add(lblAlertBannerText, BorderLayout.CENTER);
        alertBannerPanel.add(btnDismissAlert, BorderLayout.EAST);
        alertBannerPanel.setVisible(false);

        northContainer.add(row1);
        northContainer.add(row2);
        northContainer.add(alertBannerPanel);
        add(northContainer, BorderLayout.NORTH);

        // =====================================================================
        // PHẦN GIỮA (CENTER): 3 Tầng co giãn dọc (2 JSplitPane VERTICAL_SPLIT)
        // =====================================================================

        // --- Tầng 1A (Trái ~34%): "1A. Target Sources (Multi-Host)" ---
        JPanel tier1LeftHostPanel = new JPanel(new BorderLayout(0, 4));
        tier1LeftHostPanel.setBorder(new TitledBorder("1A. Target Sources (Multi-Host)"));
        tier1LeftHostPanel.setMinimumSize(new Dimension(260, 140));

        JPanel hostToolbar = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 2));
        btnRefreshHosts = new JButton("Refresh");
        btnSelectAllHosts = new JButton("All");
        btnClearAllHosts = new JButton("None");
        chkShowNoiseHosts = new JCheckBox("Show Noise");
        chkShowNoiseHosts.setToolTipText("Hiển thị cả các Host bị lọc (Blacklisted / Out of Scope) ở dạng xám dịu để quan sát");
        btnSelectAllHosts.setEnabled(false);
        btnClearAllHosts.setEnabled(false);

        hostToolbar.add(btnRefreshHosts);
        hostToolbar.add(btnSelectAllHosts);
        hostToolbar.add(btnClearAllHosts);
        hostToolbar.add(chkShowNoiseHosts);

        hostTableModel = new DefaultTableModel(new Object[]{"", "Host / Source", "Reqs", "Status"}, 0) {
            @Override
            public Class<?> getColumnClass(int columnIndex) {
                return switch (columnIndex) {
                    case 0 -> Boolean.class;
                    case 2 -> Integer.class;
                    default -> String.class;
                };
            }

            @Override
            public boolean isCellEditable(int row, int column) {
                if (currentlyRunning || column != 0 || row < 0 || row >= visibleHostEntries.size()) {
                    return false;
                }
                return !visibleHostEntries.get(row).isFilteredOut();
            }
        };

        hostTable = new JTable(hostTableModel);
        hostTable.setRowHeight(22);
        hostTable.setFillsViewportHeight(true);
        hostTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        hostTable.getTableHeader().setReorderingAllowed(false);
        configureHostTableColumnsAndRenderers();

        JPanel hostBottomBar = new JPanel(new BorderLayout(4, 4));
        hostBottomBar.setBorder(new EmptyBorder(2, 4, 2, 4));
        lblHostSelectionStats = new JLabel("Selected: 0/0 hosts");
        btnCollectHostInputs = new JButton("1. Collect Selected Hosts ->");
        btnCollectHostInputs.setFont(btnCollectHostInputs.getFont().deriveFont(Font.BOLD));
        hostBottomBar.add(lblHostSelectionStats, BorderLayout.NORTH);
        hostBottomBar.add(btnCollectHostInputs, BorderLayout.SOUTH);

        tier1LeftHostPanel.add(hostToolbar, BorderLayout.NORTH);
        tier1LeftHostPanel.add(new JScrollPane(hostTable), BorderLayout.CENTER);
        tier1LeftHostPanel.add(hostBottomBar, BorderLayout.SOUTH);

        // --- Tầng 1B (Phải ~66%): "1B. Injectable Inputs (Select 1, multiple, or all)" ---
        JPanel tier1RightInputsPanel = new JPanel(new BorderLayout(0, 4));
        tier1RightInputsPanel.setBorder(new TitledBorder("1B. Injectable Inputs (Select 1, multiple, or all)"));
        tier1RightInputsPanel.setMinimumSize(new Dimension(420, 140));

        JPanel inputHeaderBar = new JPanel(new BorderLayout(8, 0));
        inputHeaderBar.setBorder(new EmptyBorder(2, 6, 2, 6));

        lblInputSummary = new JLabel(DEFAULT_SUMMARY_TEXT);

        JPanel selectionBtnGroup = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 0));
        btnSelectAllInputs = new JButton("Select All");
        btnClearAllInputs = new JButton("Clear All");
        btnSelectAllInputs.setEnabled(false);
        btnClearAllInputs.setEnabled(false);
        selectionBtnGroup.add(btnSelectAllInputs);
        selectionBtnGroup.add(btnClearAllInputs);

        inputHeaderBar.add(lblInputSummary, BorderLayout.CENTER);
        inputHeaderBar.add(selectionBtnGroup, BorderLayout.EAST);

        inputTableModel = new SelectableInputTableModel();
        inputTable = new JTable(inputTableModel);
        inputTable.setRowHeight(23);
        inputTable.setFillsViewportHeight(true);
        inputTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        inputTable.getTableHeader().setReorderingAllowed(false);
        configureInputColumnWidths(inputTable.getColumnModel());

        tier1RightInputsPanel.add(inputHeaderBar, BorderLayout.NORTH);
        tier1RightInputsPanel.add(new JScrollPane(inputTable), BorderLayout.CENTER);

        JSplitPane tier1HorizontalSplit = new JSplitPane(
                JSplitPane.HORIZONTAL_SPLIT,
                tier1LeftHostPanel,
                tier1RightInputsPanel
        );
        tier1HorizontalSplit.setResizeWeight(0.34);
        tier1HorizontalSplit.setOneTouchExpandable(true);
        tier1HorizontalSplit.setPreferredSize(new Dimension(960, 195));

        // --- Tầng 2 (~36% chiều cao): "2. Scan Results" ---
        JPanel tier2ResultsPanel = new JPanel(new BorderLayout(0, 4));
        tier2ResultsPanel.setBorder(new TitledBorder("2. Scan Results"));
        tier2ResultsPanel.setPreferredSize(new Dimension(960, 260));

        JPanel resultsFilterBar = new JPanel(new BorderLayout(8, 0));
        resultsFilterBar.setBorder(new EmptyBorder(2, 6, 2, 6));

        JPanel filterLeftGroup = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        cmbTierFilter = new JComboBox<>(new String[]{
                TIER_FILTER_ALL,
                TIER_FILTER_CONFIRMED_NOTABLE,
                TIER_FILTER_CONFIRMED_ONLY,
                TIER_FILTER_LOW_ONLY
        });
        cmbTierFilter.setPreferredSize(new Dimension(165, 25));
        cmbTierFilter.setToolTipText("Lọc kết quả theo cấp độ ưu tiên 4 Tier");

        cmbResultHostFilter = new JComboBox<>(new String[]{ALL_HOSTS_OPTION});
        cmbResultHostFilter.setPreferredSize(new Dimension(140, 25));
        cmbResultHostFilter.setToolTipText("Lọc kết quả theo từng Host nguồn");

        txtResultFilter = new JTextField(10);
        txtResultFilter.setToolTipText("Lọc nhanh theo Tier, Host, Endpoint, Param, Test Input, Status hoặc Observation...");
        lblResultStats = new JLabel("Clusters: 0 (0 reqs) | C:0 N:0 L:0");
        lblResultStats.setFont(lblResultStats.getFont().deriveFont(Font.BOLD));

        filterLeftGroup.add(cmbTierFilter);
        filterLeftGroup.add(new JLabel("Host:"));
        filterLeftGroup.add(cmbResultHostFilter);
        filterLeftGroup.add(new JLabel("Filter:"));
        filterLeftGroup.add(txtResultFilter);
        filterLeftGroup.add(lblResultStats);

        JPanel filterRightGroup = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 0));
        btnViewMembers = new JButton("Members (×1)");
        btnViewMembers.setEnabled(false);
        btnViewMembers.setToolTipText("Xem toàn bộ các gói tin thành viên đã gộp trong cụm đang chọn");
        btnSendRepeater = new JButton("Send to Repeater");
        btnSendRepeater.setEnabled(false);
        lblLiveSyncStatus = new JLabel(formatDefaultLiveSyncStatus());
        lblLiveSyncStatus.setFont(lblLiveSyncStatus.getFont().deriveFont(Font.PLAIN, 11f));
        lblLiveSyncStatus.setToolTipText(buildLiveSyncTooltip());
        btnPushDashboard = new JButton("Dashboard...");
        btnPushDashboard.setToolTipText("Cấu hình Dashboard Live Sync (URL, X-API-Key, Build) hoặc đẩy Snapshot thủ công");
        btnClearResults = new JButton("Clear Results");
        filterRightGroup.add(btnViewMembers);
        filterRightGroup.add(btnSendRepeater);
        filterRightGroup.add(lblLiveSyncStatus);
        filterRightGroup.add(btnPushDashboard);
        filterRightGroup.add(btnClearResults);

        liveDashboardBridge = new LiveDashboardBridge(
                dashboardConfig,
                dashboardClient,
                this::appendLog,
                this::updateLiveSyncStatusLabel,
                this::onDashboardConfigAutoReloaded
        );

        resultsFilterBar.add(filterLeftGroup, BorderLayout.WEST);
        resultsFilterBar.add(filterRightGroup, BorderLayout.EAST);

        resultsTableModel = new ResultsTableModel();
        resultsTable = new JTable(resultsTableModel);
        resultsSorter = new TableRowSorter<>(resultsTableModel);
        resultsTable.setRowSorter(resultsSorter);
        resultsTable.setRowHeight(23);
        resultsTable.setFillsViewportHeight(true);
        resultsTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        resultsTable.getTableHeader().setReorderingAllowed(false);
        configureResultsTableColumnsAndRenderers();

        tier2ResultsPanel.add(resultsFilterBar, BorderLayout.NORTH);
        tier2ResultsPanel.add(new JScrollPane(resultsTable), BorderLayout.CENTER);

        // --- Tầng 3 (~40% chiều cao): "3. Evidence Inspector" ---
        JPanel tier3EvidencePanel = new JPanel(new BorderLayout());
        tier3EvidencePanel.setBorder(new TitledBorder("3. Evidence Inspector"));
        tier3EvidencePanel.setPreferredSize(new Dimension(960, 285));

        requestEditor = api.userInterface().createHttpRequestEditor(EditorOptions.READ_ONLY);
        responseEditor = api.userInterface().createHttpResponseEditor(EditorOptions.READ_ONLY);
        baselineEditor = api.userInterface().createHttpResponseEditor(EditorOptions.READ_ONLY);
        resetEvidenceEditorsOnEdt();

        JPanel leftRequestPanel = new JPanel(new BorderLayout());
        leftRequestPanel.setBorder(new TitledBorder("Sent HTTP Request"));
        leftRequestPanel.add(requestEditor.uiComponent(), BorderLayout.CENTER);

        JTabbedPane rightResponseTabs = new JTabbedPane();
        rightResponseTabs.addTab("Received Response", responseEditor.uiComponent());
        rightResponseTabs.addTab("Baseline Response (Reference)", baselineEditor.uiComponent());

        JSplitPane evidenceHorizontalSplit = new JSplitPane(
                JSplitPane.HORIZONTAL_SPLIT,
                leftRequestPanel,
                rightResponseTabs
        );
        evidenceHorizontalSplit.setResizeWeight(0.5);
        tier3EvidencePanel.add(evidenceHorizontalSplit, BorderLayout.CENTER);

        // Ghép Tầng 2 (~36%) và Tầng 3 (~40%) trong JSplitPane dưới (tỉ lệ 36 / (36 + 40) ≈ 0.47)
        JSplitPane bottomVerticalSplit = new JSplitPane(
                JSplitPane.VERTICAL_SPLIT,
                tier2ResultsPanel,
                tier3EvidencePanel
        );
        bottomVerticalSplit.setResizeWeight(0.47);
        bottomVerticalSplit.setOneTouchExpandable(true);

        // Ghép Tầng 1 (~24%) và cụm Tầng 2+3 (~76%) trong JSplitPane tổng (tỉ lệ 0.24)
        JSplitPane mainVerticalSplit = new JSplitPane(
                JSplitPane.VERTICAL_SPLIT,
                tier1HorizontalSplit,
                bottomVerticalSplit
        );
        mainVerticalSplit.setResizeWeight(0.24);
        mainVerticalSplit.setOneTouchExpandable(true);

        add(mainVerticalSplit, BorderLayout.CENTER);

        // =====================================================================
        // PHẦN NAM (SOUTH): Thanh tiến độ JProgressBar
        // =====================================================================
        progressBar = new JProgressBar(0, 100);
        progressBar.setValue(0);
        progressBar.setStringPainted(true);
        progressBar.setString("Ready");
        add(progressBar, BorderLayout.SOUTH);

        wireInternalActions();
    }

    private void configureHostTableColumnsAndRenderers() {
        TableColumnModel cm = hostTable.getColumnModel();
        // 0: Checkbox, 1: "Host / Source", 2: "Reqs", 3: "Status"
        cm.getColumn(0).setPreferredWidth(28);
        cm.getColumn(0).setMaxWidth(36);

        cm.getColumn(1).setPreferredWidth(155);

        cm.getColumn(2).setPreferredWidth(45);
        cm.getColumn(2).setMaxWidth(65);

        cm.getColumn(3).setPreferredWidth(115);

        DefaultTableCellRenderer hostTextRenderer = new DefaultTableCellRenderer() {
            @Override
            public Component getTableCellRendererComponent(JTable table,
                                                           Object value,
                                                           boolean isSelected,
                                                           boolean hasFocus,
                                                           int row,
                                                           int column) {
                Component comp = super.getTableCellRendererComponent(
                        table, value, isSelected, hasFocus, row, column
                );

                boolean filteredOut = (row >= 0 && row < visibleHostEntries.size())
                        && visibleHostEntries.get(row).isFilteredOut();

                if (!isSelected) {
                    comp.setBackground(table.getBackground());
                    if (filteredOut) {
                        comp.setForeground(blendColor(table.getForeground(), table.getBackground(), 0.48f));
                        comp.setFont(comp.getFont().deriveFont(Font.ITALIC));
                    } else {
                        comp.setForeground(table.getForeground());
                        comp.setFont(comp.getFont().deriveFont(Font.PLAIN));
                    }
                } else {
                    comp.setFont(comp.getFont().deriveFont(filteredOut ? Font.ITALIC : Font.PLAIN));
                }

                return comp;
            }
        };

        hostTable.setDefaultRenderer(Object.class, hostTextRenderer);
        hostTable.setDefaultRenderer(String.class, hostTextRenderer);
        hostTable.setDefaultRenderer(Integer.class, hostTextRenderer);

        TableCellRenderer defaultBoolRenderer = hostTable.getDefaultRenderer(Boolean.class);
        hostTable.setDefaultRenderer(Boolean.class, (table, value, isSelected, hasFocus, row, column) -> {
            Component comp = defaultBoolRenderer.getTableCellRendererComponent(
                    table, value, isSelected, hasFocus, row, column
            );
            boolean filteredOut = (row >= 0 && row < visibleHostEntries.size())
                    && visibleHostEntries.get(row).isFilteredOut();
            comp.setEnabled(!currentlyRunning && !filteredOut);
            return comp;
        });
    }

    private void configureInputColumnWidths(TableColumnModel columnModel) {
        // 0: "Inject?" ~60, 1: "#" ~40, 2: "Host / Source" ~140, 3: "Method" ~60,
        // 4: "Endpoint Path" ~200, 5: "Parameter" ~120, 6: "Location" ~75,
        // 7: "Current Value" ~160, 8: "Base Status" ~95, 9: "Health" ~85
        columnModel.getColumn(0).setPreferredWidth(60);
        columnModel.getColumn(0).setMaxWidth(75);

        columnModel.getColumn(1).setPreferredWidth(40);
        columnModel.getColumn(1).setMaxWidth(55);

        columnModel.getColumn(2).setPreferredWidth(140);

        columnModel.getColumn(3).setPreferredWidth(60);
        columnModel.getColumn(3).setMaxWidth(80);

        columnModel.getColumn(4).setPreferredWidth(200);
        columnModel.getColumn(5).setPreferredWidth(120);

        columnModel.getColumn(6).setPreferredWidth(75);
        columnModel.getColumn(6).setMaxWidth(95);

        columnModel.getColumn(7).setPreferredWidth(160);

        columnModel.getColumn(8).setPreferredWidth(95);
        columnModel.getColumn(8).setMaxWidth(130);

        columnModel.getColumn(9).setPreferredWidth(85);
        columnModel.getColumn(9).setMaxWidth(115);

        columnModel.getColumn(9).setCellRenderer(new DefaultTableCellRenderer() {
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
                    } else {
                        comp.setForeground(table.getForeground());
                        comp.setFont(comp.getFont().deriveFont(Font.PLAIN));
                    }
                }
                return comp;
            }
        });
    }

    private void configureResultsTableColumnsAndRenderers() {
        TableColumnModel cm = resultsTable.getColumnModel();
        // 0: "#", 1: "Count", 2: "Tier", 3: "Worker", 4: "Host / Source", 5: "Endpoint", 6: "Param", 7: "Location",
        // 8: "Test Input", 9: "Status", 10: "Length (B)", 11: "Diff %", 12: "Lines", 13: "Words", 14: "Time (ms)", 15: "Observation"
        cm.getColumn(0).setPreferredWidth(40);
        cm.getColumn(0).setMaxWidth(60);

        cm.getColumn(1).setPreferredWidth(55);
        cm.getColumn(1).setMaxWidth(75);

        cm.getColumn(2).setPreferredWidth(85);
        cm.getColumn(2).setMaxWidth(110);

        cm.getColumn(3).setPreferredWidth(85);
        cm.getColumn(4).setPreferredWidth(140);
        cm.getColumn(5).setPreferredWidth(165);
        cm.getColumn(6).setPreferredWidth(100);
        cm.getColumn(7).setPreferredWidth(65);
        cm.getColumn(8).setPreferredWidth(155);
        cm.getColumn(9).setPreferredWidth(55);
        cm.getColumn(10).setPreferredWidth(75);
        cm.getColumn(11).setPreferredWidth(68);
        cm.getColumn(12).setPreferredWidth(52);
        cm.getColumn(13).setPreferredWidth(56);
        cm.getColumn(14).setPreferredWidth(70);
        cm.getColumn(15).setPreferredWidth(220);

        DefaultTableCellRenderer resultsRowRenderer = new DefaultTableCellRenderer() {
            @Override
            public Component getTableCellRendererComponent(JTable table,
                                                           Object value,
                                                           boolean isSelected,
                                                           boolean hasFocus,
                                                           int row,
                                                           int column) {
                Object formattedValue = value;
                if (column == 1 && value instanceof Number num) {
                    formattedValue = "×" + num.intValue();
                } else if (column == 11 && value instanceof Number num) {
                    formattedValue = String.format(Locale.US, "%+.1f%%", num.doubleValue());
                }

                Component comp = super.getTableCellRendererComponent(
                        table, formattedValue, isSelected, hasFocus, row, column
                );

                int modelRow = table.convertRowIndexToModel(row);
                ResultCluster cluster = resultsTableModel.getClusterAt(modelRow);
                ScanResultItem item = (cluster != null) ? cluster.getRepresentativeItem() : null;
                String tier = (cluster != null) ? cluster.getTier() : ScanResultItem.TIER_NORMAL;
                boolean countMulti = (cluster != null && cluster.getCount() > 1);

                boolean isConfirmed = ScanResultItem.TIER_CONFIRMED.equalsIgnoreCase(tier);
                boolean isNotable = ScanResultItem.TIER_NOTABLE.equalsIgnoreCase(tier);
                boolean isLow = ScanResultItem.TIER_LOW.equalsIgnoreCase(tier);

                if (!isSelected) {
                    if (isConfirmed) {
                        comp.setBackground(CONFIRMED_BG_COLOR);
                        comp.setForeground(CONFIRMED_FG_COLOR);
                        comp.setFont(comp.getFont().deriveFont(Font.BOLD));
                    } else if (isNotable) {
                        comp.setBackground(NOTABLE_BG_COLOR);
                        comp.setForeground(NOTABLE_FG_COLOR);
                        comp.setFont(comp.getFont().deriveFont(Font.BOLD));
                    } else if (isLow) {
                        comp.setBackground(table.getBackground());
                        comp.setForeground(blendColor(table.getForeground(), table.getBackground(), 0.45f));
                        int style = (column == 1 && countMulti) ? (Font.BOLD | Font.ITALIC) : Font.ITALIC;
                        comp.setFont(comp.getFont().deriveFont(style));
                    } else {
                        comp.setBackground(table.getBackground());
                        if (column == 4 && item != null) {
                            comp.setForeground(pickHostColor(item.getHost(), table.getBackground()));
                            comp.setFont(comp.getFont().deriveFont(Font.BOLD));
                        } else {
                            comp.setForeground(table.getForeground());
                            comp.setFont(comp.getFont().deriveFont(
                                    (column == 1 && countMulti) ? Font.BOLD : Font.PLAIN
                            ));
                        }
                    }
                } else {
                    if (isConfirmed || isNotable || (column == 1 && countMulti)) {
                        comp.setFont(comp.getFont().deriveFont(Font.BOLD));
                    } else if (isLow) {
                        comp.setFont(comp.getFont().deriveFont(Font.ITALIC));
                    } else {
                        comp.setFont(comp.getFont().deriveFont(Font.PLAIN));
                    }
                }

                return comp;
            }
        };

        resultsTable.setDefaultRenderer(Object.class, resultsRowRenderer);
        resultsTable.setDefaultRenderer(String.class, resultsRowRenderer);
        resultsTable.setDefaultRenderer(Integer.class, resultsRowRenderer);
        resultsTable.setDefaultRenderer(Double.class, resultsRowRenderer);
        resultsTable.setDefaultRenderer(Long.class, resultsRowRenderer);
    }

    private static Color pickHostColor(String host, Color tableBg) {
        int rawHash = (host != null) ? host.hashCode() : 0;
        int idx = Math.abs(rawHash == Integer.MIN_VALUE ? 0 : rawHash) % 6;
        return isDarkColor(tableBg) ? HOST_COLORS_DARK[idx] : HOST_COLORS_LIGHT[idx];
    }

    private static boolean isDarkColor(Color color) {
        if (color == null) {
            return false;
        }
        double luminance = 0.299 * color.getRed() + 0.587 * color.getGreen() + 0.114 * color.getBlue();
        return luminance < 128.0;
    }

    private static Color blendColor(Color fg, Color bg, float towardBgRatio) {
        if (fg == null) {
            return Color.GRAY;
        }
        if (bg == null) {
            return fg;
        }
        float keepFg = Math.max(0.0f, Math.min(1.0f, 1.0f - towardBgRatio));
        int r = Math.round(fg.getRed() * keepFg + bg.getRed() * towardBgRatio);
        int g = Math.round(fg.getGreen() * keepFg + bg.getGreen() * towardBgRatio);
        int b = Math.round(fg.getBlue() * keepFg + bg.getBlue() * towardBgRatio);
        return new Color(r, g, b);
    }

    /**
     * Trả về bản sao cấu hình bộ lọc hiện tại (an toàn gọi từ mọi luồng).
     */
    public HistoryCollector.FilterConfig getFilterConfig() {
        return filterConfig.copy();
    }

    /**
     * Trả về cửa sổ Mini Log để Burp có thể đồng bộ Dark/Light Theme.
     */
    public JDialog getLogDialog() {
        return logDialog;
    }

    /**
     * Đảm bảo khung Log luôn giữ đúng font chữ Monospaced cỡ 12 (kể cả sau khi Burp áp dụng Theme).
     */
    public void ensureMonospacedLogFont() {
        txtLog.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
    }

    /**
     * Đóng và giải phóng sạch cửa sổ Mini Log phụ trợ khi gỡ hoặc reload Extension khỏi Burp Suite.
     */
    public void disposeAuxWindows() {
        runOnEdtAsync(() -> {
            logDialog.setVisible(false);
            logDialog.dispose();
        });
    }

    private void wireInternalActions() {
        chkInScopeOnly.addActionListener(e -> {
            filterConfig.setInScopeOnly(chkInScopeOnly.isSelected());
            appendLog("[*] Chế độ In-Scope Only: " + (chkInScopeOnly.isSelected() ? "BẬT" : "TẮT"));
            notifyFilterChanged(e);
        });

        btnFilterRules.addActionListener(e -> showFilterRulesDialog(e));

        btnSelectAllHosts.addActionListener(e -> setAllValidHostsSelectedOnEdt(true));
        btnClearAllHosts.addActionListener(e -> setAllValidHostsSelectedOnEdt(false));
        chkShowNoiseHosts.addActionListener(e -> rebuildHostTableOnEdt());

        hostTableModel.addTableModelListener(e -> {
            if (updatingHostTable) {
                return;
            }
            for (int i = 0; i < visibleHostEntries.size() && i < hostTableModel.getRowCount(); i++) {
                HistoryCollector.HostEntry entry = visibleHostEntries.get(i);
                if (!entry.isFilteredOut()) {
                    Object val = hostTableModel.getValueAt(i, 0);
                    hostSelectionState.put(entry.host(), Boolean.TRUE.equals(val));
                }
            }
            updateHostSelectionStatsAndButtonsOnEdt();
        });

        btnLoadFile.addActionListener(e -> handleChooseFile());

        btnResetDefault.addActionListener(e -> {
            testInputManager.resetToDefault();
            lblPayloadSource.setText(testInputManager.getSourceDescription());
            appendLog("[+] Đã khôi phục nguồn dữ liệu về mặc định: " + testInputManager.getSourceDescription());
        });

        btnOpenLog.addActionListener(e -> {
            if (!logDialog.isVisible()) {
                Window owner = SwingUtilities.getWindowAncestor(this);
                if (owner != null && !logDialogPositionedOnce) {
                    logDialog.setLocationRelativeTo(owner);
                    logDialogPositionedOnce = true;
                }
                logDialog.setVisible(true);
            }
            logDialog.toFront();
            logDialog.requestFocus();
        });

        btnSelectAllInputs.addActionListener(e -> inputTableModel.selectAll(true));
        btnClearAllInputs.addActionListener(e -> inputTableModel.selectAll(false));
        inputTableModel.setSelectionChangeListener(this::refreshSummaryLabelOnEdt);

        // Sự kiện lọc bảng Scan Results (Tier + Host + ô tìm kiếm từ khóa)
        cmbTierFilter.addActionListener(e -> applyResultsFilterOnEdt());
        cmbResultHostFilter.addActionListener(e -> {
            if (!updatingResultHostFilter) {
                applyResultsFilterOnEdt();
            }
        });
        txtResultFilter.getDocument().addDocumentListener(new DocumentListener() {
            @Override
            public void insertUpdate(DocumentEvent e) {
                applyResultsFilterOnEdt();
            }

            @Override
            public void removeUpdate(DocumentEvent e) {
                applyResultsFilterOnEdt();
            }

            @Override
            public void changedUpdate(DocumentEvent e) {
                applyResultsFilterOnEdt();
            }
        });

        // Sự kiện click chọn 1 dòng trên bảng Scan Results -> hiển thị lên Evidence Inspector
        resultsTable.getSelectionModel().addListSelectionListener(e -> {
            if (e.getValueIsAdjusting()) {
                return;
            }
            handleResultSelectionChangedOnEdt();
        });

        // Nút Members (xN): xem toàn bộ thành viên trong cụm đang chọn
        btnViewMembers.addActionListener(e -> showSelectedClusterMembersDialogOnEdt());

        // Nút Send to Repeater cho dòng cụm kết quả đang chọn
        btnSendRepeater.addActionListener(e -> {
            int viewRow = resultsTable.getSelectedRow();
            if (viewRow < 0) {
                return;
            }
            int modelRow = resultsTable.convertRowIndexToModel(viewRow);
            ResultCluster cluster = resultsTableModel.getClusterAt(modelRow);
            ScanResultItem item = (cluster != null) ? cluster.getRepresentativeItem() : null;
            if (item != null && item.getSentRequest() != null) {
                String tabTitle = "PT #" + cluster.getRowIndex() + " (" + item.getParameter().getName() + ")";
                api.repeater().sendToRepeater(item.getSentRequest(), tabTitle);
                appendLog("[+] Đã gửi Request cụm #" + cluster.getRowIndex() + " sang Burp Repeater (" + tabTitle + ").");
            }
        });

        // Nút Clear Results
        btnClearResults.addActionListener(e -> clearResultsForNewScan());

        // Nút Dashboard... (Cấu hình Live Sync & Push thủ công)
        btnPushDashboard.addActionListener(e -> showPushDashboardDialogOnEdt());
    }

    /**
     * Hiển thị hộp thoại cấu hình bộ luật lọc Host & Tham số (sử dụng JOptionPane, không tạo file Dialog mới).
     */
    private void showFilterRulesDialog(ActionEvent triggerEvent) {
        HistoryCollector.FilterConfig snapshot = filterConfig.copy();

        JCheckBox chkModalInScope = new JCheckBox(
                "In-Scope Only (Burp Target Scope)",
                snapshot.isInScopeOnly()
        );
        JCheckBox chkModalNoiseDomains = new JCheckBox(
                "Filter Third-Party / Browser Noise Domains (Blacklist)",
                snapshot.isFilterNoiseDomains()
        );
        JCheckBox chkModalNoiseMethods = new JCheckBox(
                "Ignore Non-Content HTTP Methods (OPTIONS, HEAD, TRACE, CONNECT)",
                snapshot.isFilterNoiseMethods()
        );
        JCheckBox chkModalTrackingParams = new JCheckBox(
                "Ignore Known Tracking Parameters (utm_*, fbclid, gclid, _ga, _gid...)",
                snapshot.isFilterTrackingParams()
        );

        JTextArea txtModalBlacklist = new JTextArea(
                String.join("\n", snapshot.getBlacklistedDomains()),
                8,
                36
        );
        txtModalBlacklist.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        txtModalBlacklist.setEnabled(chkModalNoiseDomains.isSelected());

        JButton btnResetBlacklist = new JButton("Reset Default Blacklist");
        btnResetBlacklist.setEnabled(chkModalNoiseDomains.isSelected());
        btnResetBlacklist.addActionListener(ev -> {
            txtModalBlacklist.setText(String.join("\n", HistoryCollector.FilterConfig.defaultBlacklist()));
            txtModalBlacklist.setCaretPosition(0);
        });

        chkModalNoiseDomains.addActionListener(ev -> {
            boolean enabled = chkModalNoiseDomains.isSelected();
            txtModalBlacklist.setEnabled(enabled);
            btnResetBlacklist.setEnabled(enabled);
        });

        JPanel topChecks = new JPanel(new GridLayout(0, 1, 0, 4));
        topChecks.add(chkModalInScope);
        topChecks.add(chkModalNoiseDomains);

        JPanel blacklistPanel = new JPanel(new BorderLayout(0, 4));
        blacklistPanel.setBorder(new TitledBorder("Blacklisted Domains (1 domain / suffix per line)"));
        blacklistPanel.add(new JScrollPane(txtModalBlacklist), BorderLayout.CENTER);
        JPanel resetRow = new JPanel(new FlowLayout(FlowLayout.RIGHT, 0, 0));
        resetRow.add(btnResetBlacklist);
        blacklistPanel.add(resetRow, BorderLayout.SOUTH);

        JPanel bottomChecks = new JPanel(new GridLayout(0, 1, 0, 4));
        bottomChecks.add(chkModalNoiseMethods);
        bottomChecks.add(chkModalTrackingParams);

        JSpinner spnModalHealth = new JSpinner(new SpinnerNumberModel(healthCheckThreshold, 1, 500, 1));
        JSpinner spnModalRateLimit = new JSpinner(new SpinnerNumberModel(rateLimitThreshold, 1, 500, 1));
        JSpinner spnModalAuthExpire = new JSpinner(new SpinnerNumberModel(authExpireThreshold, 1, 500, 1));

        JPanel healthGuardPanel = new JPanel(new GridLayout(3, 2, 10, 4));
        healthGuardPanel.setBorder(new TitledBorder("Health Guard & Auth Thresholds"));
        healthGuardPanel.add(new JLabel("5xx Health Re-probe Threshold:"));
        healthGuardPanel.add(spnModalHealth);
        healthGuardPanel.add(new JLabel("429/503 Rate-Limit Auto-Pause:"));
        healthGuardPanel.add(spnModalRateLimit);
        healthGuardPanel.add(new JLabel("401 Auth-Expired Auto-Pause:"));
        healthGuardPanel.add(spnModalAuthExpire);

        JPanel southPanel = new JPanel(new BorderLayout(0, 8));
        southPanel.add(bottomChecks, BorderLayout.NORTH);
        southPanel.add(healthGuardPanel, BorderLayout.SOUTH);

        JPanel dialogPanel = new JPanel(new BorderLayout(0, 8));
        dialogPanel.add(topChecks, BorderLayout.NORTH);
        dialogPanel.add(blacklistPanel, BorderLayout.CENTER);
        dialogPanel.add(southPanel, BorderLayout.SOUTH);

        api.userInterface().applyThemeToComponent(dialogPanel);
        txtModalBlacklist.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));

        int choice = JOptionPane.showConfirmDialog(
                SwingUtilities.getWindowAncestor(this),
                dialogPanel,
                "Target, Filter Rules & Health Guard",
                JOptionPane.OK_CANCEL_OPTION,
                JOptionPane.PLAIN_MESSAGE
        );

        if (choice == JOptionPane.OK_OPTION) {
            List<String> parsedDomains = new ArrayList<>();
            String rawText = txtModalBlacklist.getText();
            if (rawText != null) {
                for (String token : rawText.split("[\\r\\n,]+")) {
                    String trimmed = token.trim();
                    if (!trimmed.isEmpty()) {
                        parsedDomains.add(trimmed);
                    }
                }
            }

            filterConfig.setInScopeOnly(chkModalInScope.isSelected());
            filterConfig.setFilterNoiseDomains(chkModalNoiseDomains.isSelected());
            filterConfig.setBlacklistedDomains(parsedDomains);
            filterConfig.setFilterNoiseMethods(chkModalNoiseMethods.isSelected());
            filterConfig.setFilterTrackingParams(chkModalTrackingParams.isSelected());

            this.healthCheckThreshold = Math.max(1, ((Number) spnModalHealth.getValue()).intValue());
            this.rateLimitThreshold = Math.max(1, ((Number) spnModalRateLimit.getValue()).intValue());
            this.authExpireThreshold = Math.max(1, ((Number) spnModalAuthExpire.getValue()).intValue());

            chkInScopeOnly.setSelected(filterConfig.isInScopeOnly());

            appendLog(String.format(
                    "[*] Đã cập nhật Rules & Guard: InScopeOnly=%s | NoiseDomains=%s (%d rules) | IgnoreMethods=%s | IgnoreTracking=%s | 5xxProbe=%d | RateLimit=%d | AuthExpire=%d",
                    filterConfig.isInScopeOnly(),
                    filterConfig.isFilterNoiseDomains(),
                    filterConfig.getBlacklistedDomains().size(),
                    filterConfig.isFilterNoiseMethods(),
                    filterConfig.isFilterTrackingParams(),
                    this.healthCheckThreshold,
                    this.rateLimitThreshold,
                    this.authExpireThreshold
            ));
            notifyFilterChanged(triggerEvent);
        }
    }

    private void notifyFilterChanged(ActionEvent event) {
        if (filterChangedListener != null) {
            filterChangedListener.actionPerformed(event);
        }
    }

    private void setAllValidHostsSelectedOnEdt(boolean selected) {
        if (currentlyRunning) {
            return;
        }
        if (hostTable.isEditing() && hostTable.getCellEditor() != null) {
            hostTable.getCellEditor().stopCellEditing();
        }

        updatingHostTable = true;
        try {
            for (HistoryCollector.HostEntry entry : cachedHostEntries) {
                if (!entry.isFilteredOut()) {
                    hostSelectionState.put(entry.host(), selected);
                }
            }
            for (int i = 0; i < visibleHostEntries.size() && i < hostTableModel.getRowCount(); i++) {
                if (!visibleHostEntries.get(i).isFilteredOut()) {
                    hostTableModel.setValueAt(selected, i, 0);
                }
            }
        } finally {
            updatingHostTable = false;
        }
        updateHostSelectionStatsAndButtonsOnEdt();
    }

    private void rebuildHostTableOnEdt() {
        if (hostTable.isEditing() && hostTable.getCellEditor() != null) {
            hostTable.getCellEditor().stopCellEditing();
        }

        boolean showNoise = chkShowNoiseHosts.isSelected();
        updatingHostTable = true;
        try {
            hostTableModel.setRowCount(0);
            visibleHostEntries.clear();

            for (HistoryCollector.HostEntry entry : cachedHostEntries) {
                boolean filteredOut = entry.isFilteredOut();
                if (filteredOut && !showNoise) {
                    continue;
                }

                boolean checked;
                if (filteredOut) {
                    checked = false;
                } else {
                    // Mặc định lần đầu xuất hiện của Host hợp lệ -> tick sẵn = true, sau đó tôn trọng lựa chọn người dùng
                    Boolean remembered = hostSelectionState.get(entry.host());
                    if (remembered == null) {
                        checked = true;
                        hostSelectionState.put(entry.host(), true);
                    } else {
                        checked = remembered;
                    }
                }

                String statusText = filteredOut
                        ? entry.filterReason()
                        : (entry.inScope() ? "In-Scope" : "Ready");

                visibleHostEntries.add(entry);
                hostTableModel.addRow(new Object[]{
                        checked,
                        entry.host(),
                        entry.requestCount(),
                        statusText
                });
            }
        } finally {
            updatingHostTable = false;
        }

        updateHostSelectionStatsAndButtonsOnEdt();
    }

    private void updateHostSelectionStatsAndButtonsOnEdt() {
        int totalValid = 0;
        int selectedValid = 0;
        int filteredCount = 0;

        for (HistoryCollector.HostEntry entry : cachedHostEntries) {
            if (entry.isFilteredOut()) {
                filteredCount++;
            } else {
                totalValid++;
                Boolean remembered = hostSelectionState.get(entry.host());
                if (Boolean.TRUE.equals(remembered)) {
                    selectedValid++;
                }
            }
        }

        String statsText;
        if (cachedHostEntries.isEmpty()) {
            statsText = "Selected: 0/0 hosts";
        } else if (filteredCount == 0) {
            statsText = String.format("Selected: %d/%d valid hosts", selectedValid, totalValid);
        } else if (chkShowNoiseHosts.isSelected()) {
            statsText = String.format("Selected: %d/%d valid hosts (%d noise shown)",
                    selectedValid, totalValid, filteredCount);
        } else {
            statsText = String.format("Selected: %d/%d valid hosts (%d noise hidden)",
                    selectedValid, totalValid, filteredCount);
        }
        lblHostSelectionStats.setText(statsText);
        lblHostSelectionStats.setToolTipText(statsText);

        if (!currentlyRunning) {
            btnSelectAllHosts.setEnabled(totalValid > 0);
            btnClearAllHosts.setEnabled(totalValid > 0);
            // Nếu bảng Host đang trống hoàn toàn vẫn cho phép bấm để Extension tự Refresh Proxy History trước
            btnCollectHostInputs.setEnabled(cachedHostEntries.isEmpty() || selectedValid > 0);
        }
    }

    private void applyResultsFilterOnEdt() {
        Object tierObj = cmbTierFilter.getSelectedItem();
        final String tierMode = (tierObj != null) ? tierObj.toString() : TIER_FILTER_ALL;
        final boolean filterByTier = !TIER_FILTER_ALL.equals(tierMode);

        Object selectedHostObj = cmbResultHostFilter.getSelectedItem();
        final String selectedHost = (selectedHostObj != null) ? selectedHostObj.toString() : ALL_HOSTS_OPTION;
        final boolean filterByHost = !ALL_HOSTS_OPTION.equals(selectedHost);

        final String keyword = (txtResultFilter.getText() != null)
                ? txtResultFilter.getText().trim().toLowerCase(Locale.ROOT)
                : "";

        if (!filterByTier && !filterByHost && keyword.isEmpty()) {
            resultsSorter.setRowFilter(null);
            return;
        }

        resultsSorter.setRowFilter(new RowFilter<>() {
            @Override
            public boolean include(Entry<? extends ResultsTableModel, ? extends Integer> entry) {
                ResultCluster cluster = entry.getModel().getClusterAt(entry.getIdentifier());
                ScanResultItem item = (cluster != null) ? cluster.getRepresentativeItem() : null;
                if (cluster == null || item == null) {
                    return false;
                }

                if (filterByTier) {
                    String tier = cluster.getTier();
                    boolean matchesTier = switch (tierMode) {
                        case TIER_FILTER_CONFIRMED_NOTABLE ->
                                ScanResultItem.TIER_CONFIRMED.equalsIgnoreCase(tier)
                                        || ScanResultItem.TIER_NOTABLE.equalsIgnoreCase(tier);
                        case TIER_FILTER_CONFIRMED_ONLY ->
                                ScanResultItem.TIER_CONFIRMED.equalsIgnoreCase(tier);
                        case TIER_FILTER_LOW_ONLY ->
                                ScanResultItem.TIER_LOW.equalsIgnoreCase(tier);
                        default -> true;
                    };
                    if (!matchesTier) {
                        return false;
                    }
                }

                if (filterByHost && !selectedHost.equalsIgnoreCase(item.getHost())) {
                    return false;
                }

                if (!keyword.isEmpty()) {
                    for (int i = 0; i < entry.getValueCount(); i++) {
                        String val = entry.getStringValue(i);
                        if (val != null && val.toLowerCase(Locale.ROOT).contains(keyword)) {
                            return true;
                        }
                    }
                    return false;
                }

                return true;
            }
        });
    }

    private void handleResultSelectionChangedOnEdt() {
        int viewRow = resultsTable.getSelectedRow();
        if (viewRow < 0) {
            btnSendRepeater.setEnabled(false);
            btnViewMembers.setEnabled(false);
            btnViewMembers.setText("Members (×1)");
            resetEvidenceEditorsOnEdt();
            return;
        }

        int modelRow = resultsTable.convertRowIndexToModel(viewRow);
        ResultCluster cluster = resultsTableModel.getClusterAt(modelRow);
        ScanResultItem item = (cluster != null) ? cluster.getRepresentativeItem() : null;
        if (cluster == null || item == null) {
            btnSendRepeater.setEnabled(false);
            btnViewMembers.setEnabled(false);
            btnViewMembers.setText("Members (×1)");
            resetEvidenceEditorsOnEdt();
            return;
        }

        btnSendRepeater.setEnabled(true);
        btnViewMembers.setEnabled(true);
        btnViewMembers.setText("Members (×" + cluster.getCount() + ")");
        inspectResultItemOnEdt(item);
    }

    private void updateSelectedClusterMembersButtonOnEdt() {
        int viewRow = resultsTable.getSelectedRow();
        if (viewRow < 0) {
            return;
        }
        int modelRow = resultsTable.convertRowIndexToModel(viewRow);
        ResultCluster cluster = resultsTableModel.getClusterAt(modelRow);
        if (cluster != null) {
            btnViewMembers.setText("Members (×" + cluster.getCount() + ")");
        }
    }

    private void inspectResultItemOnEdt(ScanResultItem item) {
        if (item == null) {
            resetEvidenceEditorsOnEdt();
            return;
        }

        requestEditor.setRequest(item.getSentRequest() != null
                ? item.getSentRequest()
                : HttpRequest.httpRequest());
        responseEditor.setResponse(item.getReceivedResponse() != null
                ? item.getReceivedResponse()
                : HttpResponse.httpResponse());

        BaselineProfile baseline = (item.getEndpoint() != null) ? item.getEndpoint().getBaseline() : null;
        HttpResponse baseRawResponse = (baseline != null && baseline.getRawResponse() != null)
                ? baseline.getRawResponse()
                : HttpResponse.httpResponse();
        baselineEditor.setResponse(baseRawResponse);
    }

    private void showSelectedClusterMembersDialogOnEdt() {
        int viewRow = resultsTable.getSelectedRow();
        if (viewRow < 0) {
            return;
        }
        int modelRow = resultsTable.convertRowIndexToModel(viewRow);
        ResultCluster cluster = resultsTableModel.getClusterAt(modelRow);
        if (cluster == null) {
            return;
        }

        List<ScanResultItem> members = cluster.getMemberItems();
        if (members.isEmpty()) {
            return;
        }

        DefaultTableModel memberModel = new DefaultTableModel(
                new Object[]{"#", "Test Input", "Status", "Length (B)", "Time (ms)"}, 0
        ) {
            @Override
            public Class<?> getColumnClass(int columnIndex) {
                return switch (columnIndex) {
                    case 0, 2, 3 -> Integer.class;
                    case 4 -> Long.class;
                    default -> String.class;
                };
            }

            @Override
            public boolean isCellEditable(int row, int column) {
                return false;
            }
        };

        int repRowIndex = 0;
        ScanResultItem rep = cluster.getRepresentativeItem();
        for (int i = 0; i < members.size(); i++) {
            ScanResultItem m = members.get(i);
            if (m == rep) {
                repRowIndex = i;
            }
            memberModel.addRow(new Object[]{
                    i + 1,
                    m.getTestInput(),
                    m.getStatusCode(),
                    m.getContentLength(),
                    m.getResponseTimeMs()
            });
        }

        JTable memberTable = new JTable(memberModel);
        memberTable.setRowHeight(22);
        memberTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        memberTable.getTableHeader().setReorderingAllowed(false);
        memberTable.setAutoCreateRowSorter(true);

        TableColumnModel cm = memberTable.getColumnModel();
        cm.getColumn(0).setPreferredWidth(40);
        cm.getColumn(0).setMaxWidth(55);
        cm.getColumn(1).setPreferredWidth(280);
        cm.getColumn(2).setPreferredWidth(65);
        cm.getColumn(3).setPreferredWidth(85);
        cm.getColumn(4).setPreferredWidth(75);

        int viewRepIdx = memberTable.convertRowIndexToView(repRowIndex);
        if (viewRepIdx >= 0) {
            memberTable.setRowSelectionInterval(viewRepIdx, viewRepIdx);
        }

        memberTable.getSelectionModel().addListSelectionListener(ev -> {
            if (ev.getValueIsAdjusting()) {
                return;
            }
            int vRow = memberTable.getSelectedRow();
            if (vRow >= 0) {
                int mIdx = memberTable.convertRowIndexToModel(vRow);
                if (mIdx >= 0 && mIdx < members.size()) {
                    inspectResultItemOnEdt(members.get(mIdx));
                }
            }
        });

        JButton btnLoadMemberInspector = new JButton("Load into Evidence Inspector");
        JButton btnSendMemberRepeater = new JButton("Send Selected to Repeater");

        ActionListener loadAction = ev -> {
            int vRow = memberTable.getSelectedRow();
            if (vRow >= 0) {
                int mIdx = memberTable.convertRowIndexToModel(vRow);
                if (mIdx >= 0 && mIdx < members.size()) {
                    inspectResultItemOnEdt(members.get(mIdx));
                }
            }
        };
        btnLoadMemberInspector.addActionListener(loadAction);

        memberTable.addMouseListener(new MouseAdapter() {
            @Override
            public void mouseClicked(MouseEvent e) {
                if (e.getClickCount() == 2) {
                    loadAction.actionPerformed(null);
                }
            }
        });

        btnSendMemberRepeater.addActionListener(ev -> {
            int vRow = memberTable.getSelectedRow();
            if (vRow < 0) {
                return;
            }
            int mIdx = memberTable.convertRowIndexToModel(vRow);
            if (mIdx >= 0 && mIdx < members.size()) {
                ScanResultItem chosen = members.get(mIdx);
                if (chosen.getSentRequest() != null) {
                    String tabTitle = "PT #" + cluster.getRowIndex() + "." + (mIdx + 1)
                            + " (" + chosen.getParameter().getName() + ")";
                    api.repeater().sendToRepeater(chosen.getSentRequest(), tabTitle);
                    appendLog("[+] Đã gửi thành viên #" + (mIdx + 1) + " của cụm #" + cluster.getRowIndex()
                            + " sang Burp Repeater (" + tabTitle + ").");
                }
            }
        });

        String headerSummary = String.format(
                "[%s] %s | param=%s (%s) | Tier=%s | Members=%d",
                rep != null ? rep.getHost() : "",
                rep != null ? rep.getEndpointLabel() : "",
                rep != null ? rep.getParameter().getName() : "",
                rep != null ? rep.getParameter().getType().name() : "",
                cluster.getTier(),
                members.size()
        );

        JPanel headerPanel = new JPanel(new GridLayout(2, 1, 0, 2));
        JLabel lblSummary = new JLabel(headerSummary);
        lblSummary.setFont(lblSummary.getFont().deriveFont(Font.BOLD));
        String obsText = cluster.getReason().isEmpty() ? "(none)" : cluster.getReason();
        JLabel lblObs = new JLabel("Observation: " + obsText);
        headerPanel.add(lblSummary);
        headerPanel.add(lblObs);

        JScrollPane tableScroll = new JScrollPane(memberTable);
        tableScroll.setPreferredSize(new Dimension(620, 260));

        JPanel actionRow = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 0));
        actionRow.add(btnLoadMemberInspector);
        actionRow.add(btnSendMemberRepeater);

        JPanel dialogPanel = new JPanel(new BorderLayout(0, 8));
        dialogPanel.add(headerPanel, BorderLayout.NORTH);
        dialogPanel.add(tableScroll, BorderLayout.CENTER);
        dialogPanel.add(actionRow, BorderLayout.SOUTH);

        api.userInterface().applyThemeToComponent(dialogPanel);

        JOptionPane.showMessageDialog(
                SwingUtilities.getWindowAncestor(this),
                dialogPanel,
                "Cluster #" + cluster.getRowIndex() + " Members (×" + members.size() + ")",
                JOptionPane.PLAIN_MESSAGE
        );
    }

    private void resetEvidenceEditorsOnEdt() {
        requestEditor.setRequest(HttpRequest.httpRequest());
        responseEditor.setResponse(HttpResponse.httpResponse());
        baselineEditor.setResponse(HttpResponse.httpResponse());
    }

    private void updateResultStatsLabelOnEdt() {
        int clusterCount = resultsTableModel.getRowCount();
        int rawRequests = resultsTableModel.getTotalRawRequestsCount();
        int confirmedCount = resultsTableModel.getCountByTier(ScanResultItem.TIER_CONFIRMED);
        int notableCount = resultsTableModel.getCountByTier(ScanResultItem.TIER_NOTABLE);
        int lowCount = resultsTableModel.getCountByTier(ScanResultItem.TIER_LOW);
        int normalCount = resultsTableModel.getCountByTier(ScanResultItem.TIER_NORMAL);

        lblResultStats.setText(String.format(
                "Clusters: %d (%d reqs) | C:%d N:%d L:%d",
                clusterCount, rawRequests, confirmedCount, notableCount, lowCount
        ));
        lblResultStats.setToolTipText(String.format(
                "Clusters: %d | Raw Requests: %d | CONFIRMED: %d | NOTABLE: %d | LOW: %d | NORMAL: %d",
                clusterCount, rawRequests, confirmedCount, notableCount, lowCount, normalCount
        ));
    }

    private void refreshSummaryLabelOnEdt() {
        int totalInputs = inputTableModel.getTotalRowCount();
        int selectedInputs = inputTableModel.getSelectedRowCount();
        int zeroParamCount = inputTableModel.getZeroParamEndpointCount();

        if (totalInputs == 0 && (currentSourceLabel == null || currentSourceLabel.isEmpty())) {
            lblInputSummary.setText(DEFAULT_SUMMARY_TEXT);
            return;
        }

        if (totalInputs == 0) {
            lblInputSummary.setText(String.format(
                    "[%s] 0 injectable URL/Body parameters found (%d dynamic endpoints with 0 visible params).",
                    currentSourceLabel, zeroParamCount
            ));
        } else {
            lblInputSummary.setText(String.format(
                    "[%s] Selected %d / %d injectable inputs  |  0-param endpoints recorded: %d",
                    currentSourceLabel, selectedInputs, totalInputs, zeroParamCount
            ));
        }
    }

    private static boolean containsComboItem(JComboBox<String> combo, String target) {
        for (int i = 0; i < combo.getItemCount(); i++) {
            if (target.equalsIgnoreCase(combo.getItemAt(i))) {
                return true;
            }
        }
        return false;
    }

    /**
     * Mở hộp thoại chọn file .txt và nạp dữ liệu vào TestInputManager.
     */
    private void handleChooseFile() {
        JFileChooser fileChooser = new JFileChooser();
        fileChooser.setDialogTitle("Select UTF-8 .txt Test Input File");
        fileChooser.setFileFilter(new FileNameExtensionFilter("Text Files (*.txt)", "txt"));
        if (lastDirectory != null && lastDirectory.isDirectory()) {
            fileChooser.setCurrentDirectory(lastDirectory);
        }

        Window parentWindow = SwingUtilities.getWindowAncestor(this);
        int result = fileChooser.showOpenDialog(parentWindow);
        if (result != JFileChooser.APPROVE_OPTION) {
            return;
        }

        File selectedFile = fileChooser.getSelectedFile();
        if (selectedFile == null) {
            return;
        }
        lastDirectory = selectedFile.getParentFile();

        try {
            int loadedCount = testInputManager.loadFromFile(selectedFile);
            lblPayloadSource.setText(testInputManager.getSourceDescription());
            appendLog("[+] Đã nạp file ngoài thành công: " + selectedFile.getAbsolutePath()
                    + " -> " + loadedCount + " dòng hợp lệ.");
            if (loadedCount == 0) {
                appendLog("[!] Cảnh báo: File đã chọn không chứa dòng dữ liệu hợp lệ nào (chỉ có dòng trống hoặc '#').");
            }
        } catch (IOException ex) {
            appendLog("[-] Lỗi khi đọc file '" + selectedFile.getName() + "': " + ex.getMessage());
            JOptionPane.showMessageDialog(
                    parentWindow,
                    "Không thể đọc file:\n" + ex.getMessage(),
                    "File Load Error",
                    JOptionPane.ERROR_MESSAGE
            );
        }
    }

    // =========================================================================
    // CÁC PHƯƠNG THỨC ĐỒNG BỘ & BẤT ĐỒNG BỘ AN TOÀN TUYỆT ĐỐI VỚI SWING EDT
    // =========================================================================

    private static void runOnEdtAsync(Runnable task) {
        if (SwingUtilities.isEventDispatchThread()) {
            task.run();
        } else {
            SwingUtilities.invokeLater(task);
        }
    }

    /**
     * Đọc giá trị từ Swing component an toàn từ cả luồng nền lẫn EDT
     * (không bao giờ gọi invokeAndWait khi đang đứng sẵn trên EDT để tránh deadlock).
     */
    private static <T> T callOnEdtSync(Supplier<T> supplier, T fallback) {
        if (SwingUtilities.isEventDispatchThread()) {
            return supplier.get();
        }
        AtomicReference<T> resultRef = new AtomicReference<>(fallback);
        try {
            SwingUtilities.invokeAndWait(() -> resultRef.set(supplier.get()));
        } catch (InterruptedException ie) {
            Thread.currentThread().interrupt();
        } catch (InvocationTargetException ite) {
            // Giữ giá trị fallback an toàn
        }
        return resultRef.get();
    }

    /**
     * Xóa sạch bảng kết quả, reset bộ lọc Host và đặt lại trình xem Evidence Inspector trước phiên quét mới.
     */
    public void clearResultsForNewScan() {
        runOnEdtAsync(() -> {
            resultsTable.clearSelection();
            resultsTableModel.clear();
            updatingResultHostFilter = true;
            try {
                cmbResultHostFilter.removeAllItems();
                cmbResultHostFilter.addItem(ALL_HOSTS_OPTION);
                cmbResultHostFilter.setSelectedIndex(0);
            } finally {
                updatingResultHostFilter = false;
            }
            applyResultsFilterOnEdt();
            btnSendRepeater.setEnabled(false);
            btnViewMembers.setEnabled(false);
            btnViewMembers.setText("Members (×1)");
            resetEvidenceEditorsOnEdt();
            updateResultStatsLabelOnEdt();
        });
    }

    /**
     * Thêm 1 dòng kết quả mới vào bảng "2. Scan Results" theo cụm ClusterKey và cập nhật ComboBox lọc Host.
     */
    public void addScanResultRow(ScanResultItem item) {
        if (item == null) {
            return;
        }
        SwingUtilities.invokeLater(() -> {
            String host = item.getHost();
            if (host != null && !host.isBlank() && !containsComboItem(cmbResultHostFilter, host)) {
                updatingResultHostFilter = true;
                try {
                    cmbResultHostFilter.addItem(host);
                } finally {
                    updatingResultHostFilter = false;
                }
            }
            ResultCluster updatedCluster = resultsTableModel.addResult(item);
            if (updatedCluster != null) {
                liveDashboardBridge.onClusterUpserted(updatedCluster);
            }
            updateResultStatsLabelOnEdt();
            updateSelectedClusterMembersButtonOnEdt();
        });
    }

    /**
     * Hạ bậc toàn bộ cụm 5xx của một Endpoint sang Tier LOW trên Swing EDT (chuẩn bị cho Task 8.3).
     */
    public void demoteEndpoint5xxClusters(EndpointTarget endpoint, String infraReason) {
        if (endpoint == null) {
            return;
        }
        runOnEdtAsync(() -> {
            int updated = resultsTableModel.demoteEndpoint5xxToInfraError(endpoint, infraReason);
            if (updated > 0) {
                updateResultStatsLabelOnEdt();
                handleResultSelectionChangedOnEdt();
            }
        });
    }

    /**
     * Cập nhật bảng "1A. Target Sources (Multi-Host)", bảo toàn các lựa chọn checkbox cũ của người dùng
     * và mặc định tick sẵn các Host hợp lệ khi mới nạp lần đầu.
     */
    public void updateHostEntries(List<HistoryCollector.HostEntry> entries, Set<String> preferredSelectedHosts) {
        runOnEdtAsync(() -> {
            if (hostTable.isEditing() && hostTable.getCellEditor() != null) {
                hostTable.getCellEditor().stopCellEditing();
            }

            this.cachedHostEntries = (entries != null)
                    ? new ArrayList<>(entries)
                    : new ArrayList<>();

            if (preferredSelectedHosts != null) {
                for (String pref : preferredSelectedHosts) {
                    if (pref != null && !pref.isBlank()) {
                        hostSelectionState.put(pref.trim().toLowerCase(Locale.ROOT), true);
                    }
                }
            }

            rebuildHostTableOnEdt();
        });
    }

    /**
     * Trả về tập các Host hợp lệ đang được tick chọn trên bảng "1A. Target Sources" (an toàn mọi luồng).
     */
    public Set<String> getSelectedHosts() {
        return callOnEdtSync(() -> {
            if (hostTable.isEditing() && hostTable.getCellEditor() != null) {
                hostTable.getCellEditor().stopCellEditing();
            }
            Set<String> selected = new LinkedHashSet<>();
            for (int i = 0; i < visibleHostEntries.size() && i < hostTableModel.getRowCount(); i++) {
                HistoryCollector.HostEntry entry = visibleHostEntries.get(i);
                if (!entry.isFilteredOut() && Boolean.TRUE.equals(hostTableModel.getValueAt(i, 0))) {
                    selected.add(entry.host());
                }
            }
            return selected;
        }, new LinkedHashSet<>());
    }

    /**
     * Kiểm tra bảng Host hiện có đang hoàn toàn trống (chưa có dữ liệu nạp từ Proxy History) hay không.
     */
    public boolean isHostTableEmpty() {
        return callOnEdtSync(() -> cachedHostEntries.isEmpty(), true);
    }

    /**
     * Đổ danh sách EndpointTarget thu thập được vào bảng Injectable Inputs,
     * cập nhật nhãn thống kê và kích hoạt nút "2. Start Scan" nếu có ít nhất 1 tham số.
     */
    public void loadDiscoveredTargets(String sourceTitle, List<EndpointTarget> allTargets) {
        SwingUtilities.invokeLater(() -> {
            if (inputTable.isEditing() && inputTable.getCellEditor() != null) {
                inputTable.getCellEditor().stopCellEditing();
            }

            this.currentSourceLabel = (sourceTitle != null && !sourceTitle.isBlank()) ? sourceTitle : "Target";
            inputTableModel.setTargets(allTargets);
            refreshSummaryLabelOnEdt();

            if (!currentlyRunning) {
                boolean hasInputs = inputTableModel.getTotalRowCount() > 0;
                btnCaptureBaselines.setEnabled(hasInputs);
                btnStartScan.setEnabled(hasInputs);
                btnSelectAllInputs.setEnabled(hasInputs);
                btnClearAllInputs.setEnabled(hasInputs);
            }
        });
    }

    /**
     * Bổ sung các tham số ẩn đã chọn từ Tab "2. Hidden Param Discovery" vào bảng 1B. Injectable Inputs
     * mà không ghi đè các dòng hiện có và chống trùng lặp.
     *
     * @return số lượng tham số mới thực sự được thêm vào bảng
     */
    public int appendDiscoveredParameters(List<HiddenParamResult> selectedResults) {
        int added = callOnEdtSync(() -> {
            if (inputTable.isEditing() && inputTable.getCellEditor() != null) {
                inputTable.getCellEditor().stopCellEditing();
            }

            int newlyAdded = inputTableModel.appendDiscoveredParameters(selectedResults);
            if (newlyAdded > 0) {
                if (this.currentSourceLabel == null || this.currentSourceLabel.isBlank()) {
                    this.currentSourceLabel = "Hidden Param Discovery";
                }
                refreshSummaryLabelOnEdt();

                if (!currentlyRunning) {
                    boolean hasInputs = inputTableModel.getTotalRowCount() > 0;
                    btnCaptureBaselines.setEnabled(hasInputs);
                    btnStartScan.setEnabled(hasInputs);
                    btnSelectAllInputs.setEnabled(hasInputs);
                    btnClearAllInputs.setEnabled(hasInputs);
                }
            }
            return newlyAdded;
        }, 0);

        if (added > 0) {
            appendLog("[+] Đã bổ sung " + added
                    + " tham số ẩn từ Hidden Param Discovery vào bảng '1B. Injectable Inputs'.");
        }
        return added;
    }

    /**
     * Trả về danh sách EndpointTarget duy nhất đang được tick (giữ tham chiếu gốc để cập nhật Base Status / Health).
     */
    public List<EndpointTarget> getSelectedUniqueEndpointsForBaseline() {
        return callOnEdtSync(() -> {
            if (inputTable.isEditing() && inputTable.getCellEditor() != null) {
                inputTable.getCellEditor().stopCellEditing();
            }
            return inputTableModel.getAllSelectedUniqueEndpoints();
        }, List.of());
    }

    /**
     * Cập nhật bảng 1B ngay sau khi capture baseline cho 1 Endpoint và tự động bỏ tick nếu UNREACHABLE.
     */
    public void notifyEndpointBaselineUpdated(EndpointTarget endpoint, boolean autoUncheckIfUnreachable) {
        if (endpoint == null) {
            return;
        }
        runOnEdtAsync(() -> {
            inputTableModel.applyEndpointBaselineResult(endpoint, autoUncheckIfUnreachable);
            refreshSummaryLabelOnEdt();
        });
    }

    /**
     * Trả về danh sách EndpointTarget chỉ chứa đúng các tham số được tick chọn trên bảng (an toàn gọi từ mọi thread).
     */
    public List<EndpointTarget> getSelectedTargetsForScan() {
        return callOnEdtSync(() -> {
            if (inputTable.isEditing() && inputTable.getCellEditor() != null) {
                inputTable.getCellEditor().stopCellEditing();
            }
            return inputTableModel.buildSelectedEndpointTargets();
        }, List.of());
    }

    public boolean isPreservePrefixEnabled() {
        return callOnEdtSync(chkPreservePrefix::isSelected, false);
    }

    public boolean isAppendExtensionEnabled() {
        return callOnEdtSync(chkAppendExtension::isSelected, false);
    }

    public int getThreads() {
        return callOnEdtSync(() -> ((Number) spinnerThreads.getValue()).intValue(), 10);
    }

    public int getDelayMs() {
        return callOnEdtSync(() -> ((Number) spinnerDelayMs.getValue()).intValue(), 0);
    }

    public int getBaselineTimeoutSeconds() {
        return callOnEdtSync(() -> ((Number) spinnerBaselineTimeoutSec.getValue()).intValue(), 15);
    }

    public boolean isStopOnConfirmedEnabled() {
        return callOnEdtSync(chkStopOnConfirmed::isSelected, false);
    }

    /**
     * Ghi thêm 1 dòng thông báo vào Cửa sổ Mini Log và tự động cuộn xuống cuối.
     */
    public void appendLog(String message) {
        String safeMessage = (message != null) ? message : "";
        SwingUtilities.invokeLater(() -> {
            txtLog.append(safeMessage + "\n");
            txtLog.setCaretPosition(txtLog.getDocument().getLength());
        });
    }

    /**
     * Cập nhật thanh tiến độ JProgressBar kèm phần trăm và số luồng đang hoạt động.
     */
    public void updateProgress(int completed, int total, int activeThreads) {
        SwingUtilities.invokeLater(() -> {
            if (total <= 0) {
                progressBar.setMinimum(0);
                progressBar.setMaximum(100);
                progressBar.setValue(0);
                progressBar.setString("Ready");
                return;
            }

            int clampedCompleted = Math.min(Math.max(0, completed), total);
            int percentage = (int) Math.round((clampedCompleted * 100.0) / total);

            progressBar.setMinimum(0);
            progressBar.setMaximum(total);
            progressBar.setValue(clampedCompleted);
            progressBar.setString(String.format(
                    "%d / %d (%d%%) | Active Threads: %d",
                    clampedCompleted, total, percentage, Math.max(0, activeThreads)
            ));
        });
    }

    /**
     * Cập nhật nhãn trạng thái tùy chỉnh trên thanh JProgressBar (ví dụ: Capturing Baselines / Completed / Stopped).
     */
    public void setProgressStatus(int completed, int total, String statusText) {
        SwingUtilities.invokeLater(() -> {
            int safeTotal = Math.max(1, total);
            int safeCompleted = (total <= 0) ? 0 : Math.min(Math.max(0, completed), total);
            progressBar.setMinimum(0);
            progressBar.setMaximum(safeTotal);
            progressBar.setValue(safeCompleted);
            progressBar.setString(statusText != null ? statusText : "");
        });
    }

    /**
     * Khóa/mở các điều khiển và bảng chọn tương ứng 3 trạng thái IDLE / RUNNING / PAUSED.
     */
    public void setScanState(ScanUiState state) {
        final ScanUiState targetState = (state != null) ? state : ScanUiState.IDLE;
        runOnEdtAsync(() -> {
            boolean isActive = (targetState != ScanUiState.IDLE);
            boolean isPaused = (targetState == ScanUiState.PAUSED);
            boolean wasActive = this.currentlyRunning;
            this.currentlyRunning = isActive;

            if (!wasActive && isActive) {
                this.lastScanStartMs = System.currentTimeMillis();
                this.lastScanDurationMs = 0L;
            } else if (wasActive && !isActive && this.lastScanStartMs > 0L) {
                this.lastScanDurationMs = Math.max(0L, System.currentTimeMillis() - this.lastScanStartMs);
            }

            if (isActive) {
                if (inputTable.isEditing() && inputTable.getCellEditor() != null) {
                    inputTable.getCellEditor().stopCellEditing();
                }
                if (hostTable.isEditing() && hostTable.getCellEditor() != null) {
                    hostTable.getCellEditor().stopCellEditing();
                }
            }
            inputTableModel.setEditable(!isActive);

            chkInScopeOnly.setEnabled(!isActive);
            btnFilterRules.setEnabled(!isActive);
            btnRefreshHosts.setEnabled(!isActive);
            chkShowNoiseHosts.setEnabled(!isActive);
            btnLoadFile.setEnabled(!isActive);
            btnResetDefault.setEnabled(!isActive);
            chkPreservePrefix.setEnabled(!isActive);
            chkAppendExtension.setEnabled(!isActive);
            spinnerBaselineTimeoutSec.setEnabled(!isActive);
            chkStopOnConfirmed.setEnabled(!isActive);

            // Cho phép chỉnh động Threads và Delay(ms) khi IDLE hoặc PAUSED
            boolean allowDynamicTuning = !isActive || isPaused;
            spinnerThreads.setEnabled(allowDynamicTuning);
            spinnerDelayMs.setEnabled(allowDynamicTuning);

            if (isActive) {
                btnSelectAllHosts.setEnabled(false);
                btnClearAllHosts.setEnabled(false);
                btnCollectHostInputs.setEnabled(false);
                btnCaptureBaselines.setEnabled(false);
                btnStartScan.setEnabled(false);
                btnSelectAllInputs.setEnabled(false);
                btnClearAllInputs.setEnabled(false);
                btnPauseContinue.setEnabled(true);
                btnPauseContinue.setText(isPaused ? "Continue" : "Pause");
                btnRefreshAuthContinue.setEnabled(isPaused);
                if (!isPaused) {
                    applyRefreshAuthHighlightOnEdt(false);
                }
                btnStop.setEnabled(true);
            } else {
                boolean hasInputs = inputTableModel.getTotalRowCount() > 0;
                btnCaptureBaselines.setEnabled(hasInputs);
                btnStartScan.setEnabled(hasInputs);
                btnSelectAllInputs.setEnabled(hasInputs);
                btnClearAllInputs.setEnabled(hasInputs);
                btnPauseContinue.setText("Pause");
                btnPauseContinue.setEnabled(false);
                btnRefreshAuthContinue.setEnabled(false);
                applyRefreshAuthHighlightOnEdt(false);
                btnStop.setEnabled(false);
                updateHostSelectionStatsAndButtonsOnEdt();
            }

            hostTable.repaint();
        });
    }

    /**
     * Tương thích ngược: chuyển tiếp sang setScanState(RUNNING / IDLE).
     */
    public void setRunningState(boolean isRunning) {
        setScanState(isRunning ? ScanUiState.RUNNING : ScanUiState.IDLE);
    }

    public int getHealthCheckThreshold() {
        return healthCheckThreshold;
    }

    public int getRateLimitThreshold() {
        return rateLimitThreshold;
    }

    public int getAuthExpireThreshold() {
        return authExpireThreshold;
    }

    /**
     * Hiển thị thanh cảnh báo vận hành gọn 1 dòng ngay dưới thanh NORTH (không bật JOptionPane chặn luồng).
     */
    public void showOperationalAlert(String alertType, String message) {
        String safeType = (alertType != null) ? alertType.trim().toUpperCase(Locale.ROOT) : "ALERT";
        String safeMessage = (message != null) ? message.trim() : "";
        runOnEdtAsync(() -> {
            boolean dark = isDarkColor(getBackground());
            Color bg;
            Color fg;
            if ("ENDPOINT_DEAD".equals(safeType)) {
                bg = dark ? new Color(95, 36, 40) : CONFIRMED_BG_COLOR;
                fg = dark ? new Color(255, 190, 195) : CONFIRMED_FG_COLOR;
            } else if ("AUTH_EXPIRED".equals(safeType)) {
                bg = dark ? new Color(115, 62, 16) : new Color(255, 224, 178);
                fg = dark ? new Color(255, 224, 178) : new Color(130, 58, 0);
            } else {
                bg = dark ? new Color(95, 72, 22) : NOTABLE_BG_COLOR;
                fg = dark ? new Color(255, 230, 150) : NOTABLE_FG_COLOR;
            }

            alertBannerPanel.setBackground(bg);
            lblAlertBannerText.setForeground(fg);
            String displayText = "[" + safeType + "] " + safeMessage;
            lblAlertBannerText.setText(displayText);
            lblAlertBannerText.setToolTipText(displayText);

            if ("AUTH_EXPIRED".equals(safeType)) {
                applyRefreshAuthHighlightOnEdt(true);
            }

            alertBannerPanel.setVisible(true);
            alertBannerPanel.revalidate();
            alertBannerPanel.repaint();
        });
    }

    /**
     * Ẩn thanh cảnh báo vận hành và khôi phục giao diện mặc định cho nút Refresh Auth & Continue.
     */
    public void clearOperationalAlert() {
        runOnEdtAsync(() -> {
            lblAlertBannerText.setText("");
            lblAlertBannerText.setToolTipText(null);
            alertBannerPanel.setVisible(false);
            applyRefreshAuthHighlightOnEdt(false);
            alertBannerPanel.revalidate();
            alertBannerPanel.repaint();
        });
    }

    private void applyRefreshAuthHighlightOnEdt(boolean highlighted) {
        if (highlighted) {
            boolean dark = isDarkColor(getBackground());
            btnRefreshAuthContinue.setFont(defaultRefreshAuthFont.deriveFont(Font.BOLD));
            btnRefreshAuthContinue.setBackground(dark ? new Color(145, 78, 18) : new Color(255, 213, 145));
            btnRefreshAuthContinue.setForeground(dark ? new Color(255, 240, 210) : new Color(120, 48, 0));
            btnRefreshAuthContinue.setOpaque(true);
        } else {
            btnRefreshAuthContinue.setFont(defaultRefreshAuthFont);
            btnRefreshAuthContinue.setBackground(defaultRefreshAuthBg);
            btnRefreshAuthContinue.setForeground(defaultRefreshAuthFg);
            btnRefreshAuthContinue.setOpaque(false);
        }
        btnRefreshAuthContinue.repaint();
    }

    // =========================================================================
    // ACTION LISTENER SETTERS
    // =========================================================================

    public void setFilterChangedListener(ActionListener listener) {
        this.filterChangedListener = listener;
    }

    public void setRefreshHostsListener(ActionListener listener) {
        replaceListeners(btnRefreshHosts, listener);
    }

    public void setCollectHostInputsListener(ActionListener listener) {
        replaceListeners(btnCollectHostInputs, listener);
    }

    public void setCaptureBaselinesListener(ActionListener listener) {
        replaceListeners(btnCaptureBaselines, listener);
    }

    public void setStartScanListener(ActionListener listener) {
        replaceListeners(btnStartScan, listener);
    }

    public void setPauseContinueListener(ActionListener listener) {
        replaceListeners(btnPauseContinue, listener);
    }

    public void setRefreshAuthListener(ActionListener listener) {
        replaceListeners(btnRefreshAuthContinue, listener);
    }

    public void setStopListener(ActionListener listener) {
        replaceListeners(btnStop, listener);
    }

    public void setHiddenParamsCountSupplier(IntSupplier hiddenParamsCountSupplier) {
        this.hiddenParamsCountSupplier = hiddenParamsCountSupplier;
    }

    public LiveDashboardBridge getLiveDashboardBridge() {
        return liveDashboardBridge;
    }

    public List<ResultCluster> getClustersSnapshotSafe() {
        return callOnEdtSync(resultsTableModel::getClustersSnapshot, List.of());
    }

    public int getTotalRawRequestsCountSafe() {
        return callOnEdtSync(resultsTableModel::getTotalRawRequestsCount, 0);
    }

    public int getHiddenParamsCountSafe() {
        return (hiddenParamsCountSupplier != null) ? Math.max(0, hiddenParamsCountSupplier.getAsInt()) : 0;
    }

    public String getCurrentSourceLabelSafe() {
        return callOnEdtSync(() -> currentSourceLabel != null ? currentSourceLabel : "", "");
    }

    private String formatDefaultLiveSyncStatus() {
        return dashboardConfig.isLiveSyncReady()
                ? ("Live: " + dashboardConfig.getProjectSlug() + " (Ready)")
                : "Live: Chưa nối";
    }

    private String buildLiveSyncTooltip() {
        String hosts = dashboardConfig.getAllowedHosts();
        String hostsSuffix = (hosts != null && !hosts.isBlank()) ? (" | Hosts: " + hosts) : "";
        return String.format(
                "Dashboard: %s | Project: %s | Env: %s | Build: %s%s",
                dashboardConfig.getDashboardUrl(),
                dashboardConfig.getProjectSlug(),
                dashboardConfig.getEnvironment(),
                dashboardConfig.getBuildVersion(),
                hostsSuffix
        );
    }

    private void onDashboardConfigAutoReloaded(DashboardConfig cfg) {
        runOnEdtAsync(() -> {
            if (!liveDashboardBridge.isLiveSessionActive()) {
                lblLiveSyncStatus.setText(formatDefaultLiveSyncStatus());
            }
            lblLiveSyncStatus.setToolTipText(buildLiveSyncTooltip());
        });
    }

    private void updateLiveSyncStatusLabel(String status) {
        String safe = (status != null && !status.isBlank()) ? status : formatDefaultLiveSyncStatus();
        runOnEdtAsync(() -> {
            lblLiveSyncStatus.setText(safe);
            lblLiveSyncStatus.setToolTipText(buildLiveSyncTooltip());
        });
    }

    private Set<String> getScannedTargetsSnapshotOnEdt() {
        Set<String> targets = new LinkedHashSet<>();
        for (EndpointTarget ep : inputTableModel.buildSelectedEndpointTargets()) {
            if (ep == null || ep.getBaseRequest() == null) {
                continue;
            }
            HttpRequest baseReq = ep.getBaseRequest();
            String hostWithPort = DashboardPayloadBuilder.formatHostWithPort(baseReq, ep.getHost());
            String method = (baseReq.method() != null) ? baseReq.method().toUpperCase(Locale.ROOT) : "GET";
            String cleanPath = HistoryCollector.extractCleanPath(baseReq);
            for (TargetParameter param : ep.getParameters()) {
                targets.add(DashboardPayloadBuilder.buildTargetKey(
                        hostWithPort,
                        method,
                        cleanPath,
                        param.getName(),
                        param.getType().name()
                ));
            }
        }
        for (ResultCluster cluster : resultsTableModel.getClustersSnapshot()) {
            if (cluster == null || cluster.getRepresentativeItem() == null) {
                continue;
            }
            ScanResultItem rep = cluster.getRepresentativeItem();
            HttpRequest sentReq = rep.getSentRequest();
            String hostWithPort = DashboardPayloadBuilder.formatHostWithPort(sentReq, rep.getHost());
            String method = (sentReq != null && sentReq.method() != null)
                    ? sentReq.method().toUpperCase(Locale.ROOT)
                    : "GET";
            String cleanPath = (sentReq != null) ? HistoryCollector.extractCleanPath(sentReq) : "/";
            targets.add(DashboardPayloadBuilder.buildTargetKey(
                    hostWithPort,
                    method,
                    cleanPath,
                    rep.getParameter().getName(),
                    rep.getParameter().getType().name()
            ));
        }
        return targets;
    }

    private void showPushDashboardDialogOnEdt() {
        dashboardConfig.reloadIfFileChanged();
        List<ResultCluster> clustersSnapshot = resultsTableModel.getClustersSnapshot();
        Set<String> scannedTargets = getScannedTargetsSnapshotOnEdt();
        boolean hasSnapshotData = !clustersSnapshot.isEmpty() || !scannedTargets.isEmpty();

        int totalRawRequests = resultsTableModel.getTotalRawRequestsCount();
        long durationMs = (lastScanDurationMs > 0L)
                ? lastScanDurationMs
                : (currentlyRunning && lastScanStartMs > 0L ? (System.currentTimeMillis() - lastScanStartMs) : 0L);
        int hiddenCount = (hiddenParamsCountSupplier != null) ? Math.max(0, hiddenParamsCountSupplier.getAsInt()) : 0;
        String sourceLabel = currentSourceLabel;

        Window owner = SwingUtilities.getWindowAncestor(this);
        JDialog dialog = new JDialog(owner, "PT Assistant Dashboard — Live Sync & Push", Dialog.ModalityType.APPLICATION_MODAL);
        dialog.setSize(540, 360);
        dialog.setLocationRelativeTo(owner);

        JPanel root = new JPanel(new BorderLayout(8, 10));
        root.setBorder(new EmptyBorder(12, 14, 12, 14));

        JPanel form = new JPanel(new GridBagLayout());
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(4, 4, 4, 4);
        gbc.fill = GridBagConstraints.HORIZONTAL;
        gbc.anchor = GridBagConstraints.WEST;

        JTextField txtUrl = new JTextField(dashboardConfig.getDashboardUrl(), 24);
        JTextField txtApiKey = new JTextField(dashboardConfig.getApiKey(), 24);
        JTextField txtProjectSlug = new JTextField(dashboardConfig.getProjectSlug(), 24);
        JComboBox<String> cmbEnv = new JComboBox<>(new String[]{"Staging", "Pre-Prod", "Local"});
        cmbEnv.setEditable(true);
        cmbEnv.setSelectedItem(dashboardConfig.getEnvironment());
        JTextField txtBuildVersion = new JTextField(dashboardConfig.getBuildVersion(), 24);
        JCheckBox chkIncludeLow = new JCheckBox("Include LOW tier (4xx/5xx/DEAD)", dashboardConfig.isIncludeLowTier());
        JLabel lblConnStatus = new JLabel(" ");

        int row = 0;
        gbc.gridx = 0; gbc.gridy = row; gbc.weightx = 0; form.add(new JLabel("Dashboard URL:"), gbc);
        gbc.gridx = 1; gbc.weightx = 1; form.add(txtUrl, gbc);
        JButton btnTestConn = new JButton("Test Connection");
        gbc.gridx = 2; gbc.weightx = 0; form.add(btnTestConn, gbc);

        row++;
        gbc.gridx = 0; gbc.gridy = row; gbc.weightx = 0; form.add(new JLabel("X-API-Key:"), gbc);
        gbc.gridx = 1; gbc.gridwidth = 2; gbc.weightx = 1; form.add(txtApiKey, gbc);
        gbc.gridwidth = 1;

        row++;
        gbc.gridx = 0; gbc.gridy = row; gbc.weightx = 0; form.add(new JLabel("Project Slug:"), gbc);
        gbc.gridx = 1; gbc.gridwidth = 2; gbc.weightx = 1; form.add(txtProjectSlug, gbc);
        gbc.gridwidth = 1;

        row++;
        gbc.gridx = 0; gbc.gridy = row; gbc.weightx = 0; form.add(new JLabel("Environment:"), gbc);
        gbc.gridx = 1; gbc.gridwidth = 2; gbc.weightx = 1; form.add(cmbEnv, gbc);
        gbc.gridwidth = 1;

        row++;
        gbc.gridx = 0; gbc.gridy = row; gbc.weightx = 0; form.add(new JLabel("Build Version:"), gbc);
        gbc.gridx = 1; gbc.gridwidth = 2; gbc.weightx = 1; form.add(txtBuildVersion, gbc);
        gbc.gridwidth = 1;

        row++;
        gbc.gridx = 1; gbc.gridy = row; gbc.gridwidth = 2; form.add(chkIncludeLow, gbc);
        gbc.gridwidth = 1;

        row++;
        gbc.gridx = 0; gbc.gridy = row; gbc.gridwidth = 3; form.add(lblConnStatus, gbc);
        gbc.gridwidth = 1;

        JPanel btnBar = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 0));
        JButton btnSaveConfig = new JButton("Save Config");
        JButton btnPush = new JButton("Push Snapshot Now");
        btnPush.setEnabled(hasSnapshotData);
        if (!hasSnapshotData) {
            btnPush.setToolTipText("Chưa có dữ liệu quét trong bảng 2. Scan Results (dùng Save Config để bật Live Sync trước khi quét)");
        }
        JButton btnCancel = new JButton("Close");
        btnBar.add(btnCancel);
        btnBar.add(btnSaveConfig);
        btnBar.add(btnPush);

        root.add(form, BorderLayout.CENTER);
        root.add(btnBar, BorderLayout.SOUTH);
        dialog.setContentPane(root);

        btnCancel.addActionListener(e -> dialog.dispose());

        btnTestConn.addActionListener(e -> {
            String url = txtUrl.getText().trim();
            btnTestConn.setEnabled(false);
            lblConnStatus.setText("Testing connection...");
            Thread t = new Thread(() -> {
                DashboardClient.PushResult health = dashboardClient.testHealth(url);
                SwingUtilities.invokeLater(() -> {
                    btnTestConn.setEnabled(true);
                    if (health.success()) {
                        lblConnStatus.setText("[OK] Kết nối Dashboard thành công (HTTP " + health.statusCode() + ").");
                    } else {
                        lblConnStatus.setText("[ERR] " + health.errorMessage());
                    }
                });
            }, "PT-Dashboard-Health");
            t.setDaemon(true);
            t.start();
        });

        btnSaveConfig.addActionListener(e -> {
            String url = txtUrl.getText().trim();
            String apiKey = txtApiKey.getText().trim();
            String slug = txtProjectSlug.getText().trim();
            Object envSel = cmbEnv.getSelectedItem();
            String env = (envSel != null) ? envSel.toString().trim() : "Staging";
            String buildVer = txtBuildVersion.getText().trim();
            boolean includeLow = chkIncludeLow.isSelected();

            dashboardConfig.setDashboardUrl(url);
            dashboardConfig.setApiKey(apiKey);
            dashboardConfig.setProjectSlug(slug);
            dashboardConfig.setEnvironment(env);
            dashboardConfig.setBuildVersion(buildVer);
            dashboardConfig.setLiveSyncEnabled(true);
            dashboardConfig.setIncludeLowTier(includeLow);
            try {
                dashboardConfig.save();
            } catch (IOException ignored) {
                // Không chặn thao tác UI nếu lưu file lỗi
            }
            lblLiveSyncStatus.setText(formatDefaultLiveSyncStatus());
            lblLiveSyncStatus.setToolTipText(buildLiveSyncTooltip());
            liveDashboardBridge.notifyConfigUpdated();
            appendLog(String.format(
                    "[+] Đã lưu cấu hình Dashboard: URL=%s | Slug=%s | Build=%s | LiveSync=%s",
                    dashboardConfig.getDashboardUrl(), dashboardConfig.getProjectSlug(),
                    dashboardConfig.getBuildVersion(), dashboardConfig.isLiveSyncReady() ? "ON" : "OFF"
            ));
            dialog.dispose();
        });

        btnPush.addActionListener(e -> {
            String url = txtUrl.getText().trim();
            String apiKey = txtApiKey.getText().trim();
            String slug = txtProjectSlug.getText().trim();
            Object envSel = cmbEnv.getSelectedItem();
            String env = (envSel != null) ? envSel.toString().trim() : "Staging";
            String buildVer = txtBuildVersion.getText().trim();
            boolean includeLow = chkIncludeLow.isSelected();

            if (apiKey.isEmpty() || buildVer.isEmpty()) {
                JOptionPane.showMessageDialog(
                        dialog,
                        "Vui lòng nhập đầy đủ X-API-Key và Build Version.",
                        "Missing Dashboard Fields",
                        JOptionPane.WARNING_MESSAGE
                );
                return;
            }

            dashboardConfig.setDashboardUrl(url);
            dashboardConfig.setApiKey(apiKey);
            dashboardConfig.setProjectSlug(slug);
            dashboardConfig.setEnvironment(env);
            dashboardConfig.setBuildVersion(buildVer);
            dashboardConfig.setLiveSyncEnabled(true);
            dashboardConfig.setIncludeLowTier(includeLow);
            try {
                dashboardConfig.save();
            } catch (IOException ignored) {
                // Không chặn push nếu lưu properties lỗi
            }
            lblLiveSyncStatus.setText(formatDefaultLiveSyncStatus());
            lblLiveSyncStatus.setToolTipText(buildLiveSyncTooltip());
            liveDashboardBridge.notifyConfigUpdated();

            btnPush.setEnabled(false);
            btnSaveConfig.setEnabled(false);
            btnTestConn.setEnabled(false);
            lblConnStatus.setText("Pushing run to Dashboard...");

            Thread pushWorker = new Thread(() -> {
                String jsonPayload = DashboardPayloadBuilder.buildRunPayloadJson(
                        slug,
                        env,
                        buildVer,
                        sourceLabel,
                        durationMs,
                        totalRawRequests,
                        hiddenCount,
                        scannedTargets,
                        clustersSnapshot,
                        includeLow
                );
                DashboardClient.PushResult result = dashboardClient.pushRun(url, apiKey, jsonPayload);
                SwingUtilities.invokeLater(() -> {
                    btnPush.setEnabled(true);
                    btnSaveConfig.setEnabled(true);
                    btnTestConn.setEnabled(true);
                    if (result.success()) {
                        String body = result.responseBody();
                        int runId = DashboardClient.extractJsonIntField(body, "run_id", 0);
                        String gateStatus = DashboardClient.extractJsonStringField(body, "status");
                        int newCnt = DashboardClient.extractJsonIntField(body, "new", 0);
                        int persCnt = DashboardClient.extractJsonIntField(body, "persistent", 0);
                        int resCnt = DashboardClient.extractJsonIntField(body, "resolved", 0);
                        int supCnt = DashboardClient.extractJsonIntField(body, "suppressed_fp", 0);

                        String summary = String.format(
                                "Run #%d (%s) pushed thành công!\n- NEW: %d | PERSISTENT: %d | RESOLVED: %d | SUPPRESSED: %d\n- Release Gate: %s",
                                runId, buildVer, newCnt, persCnt, resCnt, supCnt,
                                gateStatus.isEmpty() ? "-" : gateStatus
                        );
                        appendLog("[+] Dashboard Push OK -> " + summary.replace("\n", " | "));
                        dialog.dispose();
                        JOptionPane.showMessageDialog(
                                SwingUtilities.getWindowAncestor(this),
                                summary,
                                "Dashboard Push Success",
                                JOptionPane.INFORMATION_MESSAGE
                        );
                    } else {
                        String err = "Đẩy Run thất bại: " + result.errorMessage();
                        lblConnStatus.setText("[ERR] " + result.errorMessage());
                        appendLog("[-] " + err);
                        JOptionPane.showMessageDialog(
                                dialog,
                                err,
                                "Dashboard Push Failed",
                                JOptionPane.ERROR_MESSAGE
                        );
                    }
                });
            }, "PT-Dashboard-Push");
            pushWorker.setDaemon(true);
            pushWorker.start();
        });

        dialog.setVisible(true);
    }

    private static void replaceListeners(JButton button, ActionListener listener) {
        for (ActionListener existing : button.getActionListeners()) {
            button.removeActionListener(existing);
        }
        if (listener != null) {
            button.addActionListener(listener);
        }
    }
}

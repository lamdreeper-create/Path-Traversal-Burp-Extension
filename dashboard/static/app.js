(function () {
  "use strict";

  const ROLE_LABELS = {
    ADMIN_LEAD: "Quản lý / Lead",
    PENTESTER: "Pentester",
    DEVELOPER: "Developer",
  };

  const STATUS_LABELS = {
    NEW_TRIAGE: "Chờ Pentester lọc",
    OPEN: "Chờ Admin duyệt",
    ASSIGNED: "Đã giao Dev",
    FIXED_PENDING_RETEST: "Chờ Re-test",
    VERIFIED_FIXED: "Đã vá",
    REOPENED: "Tái phát",
    DEFERRED: "Tạm hoãn",
    FALSE_POSITIVE: "Báo nhầm (FP)",
  };

  const SEV_LABELS = {
    BLOCKER: "Blocker",
    CRITICAL: "Critical",
    HIGH: "High",
    MEDIUM: "Medium",
    LOW: "Low",
  };

  const RUN_STATUS_LABELS = {
    RUNNING: "Đang quét",
    PAUSED: "Tạm dừng",
    COMPLETED: "Hoàn tất",
    STOPPED: "Đã dừng",
  };

  const KIND_LABELS = {
    OPERATIONAL: "Vận hành Burp",
    REALTIME: "Cảnh báo tức thời",
    TICKET_EVENT: "Sự kiện Ticket",
    PERIODIC_DIGEST: "Bản tin định kỳ",
  };

  const state = {
    theme: "light",
    user: null,
    projects: [],
    currentProjectId: null,
    overview: null,
    activeRun: null,
    runs: [],
    tickets: [],
    selectedTicketId: null,
    inspEvidenceTab: "http",
    ticketFilterTab: "ALL",
    ticketHostFilter: "ALL",
    ticketSevFilter: "ALL",
    ticketSearch: "",
    selectedRunId: null,
    rawFindings: [],
    selectedRawFindingId: null,
    rawTierFilter: "ALL",
    rawHostFilter: "ALL",
    rawSearch: "",
    rawEvTab: "reqresp",
    diffData: null,
    diffGroupFilter: "ALL",
    notifications: [],
    unreadCount: 0,
    notifKindFilter: "ALL",
    users: [],
    suppressions: [],
    activeView: "workbench",
    dismissedOpsAlertId: null,
    sse: null,
    refreshTimer: null,
  };

  const $ = (id) => document.getElementById(id);

  function esc(str) {
    if (str === null || str === undefined) return "";
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function labelStatus(code) {
    return STATUS_LABELS[code] || code || "-";
  }

  function labelSeverity(code) {
    return SEV_LABELS[code] || code || "-";
  }

  function labelRunStatus(code) {
    return RUN_STATUS_LABELS[code] || code || "Hoàn tất";
  }

  function labelKind(code) {
    return KIND_LABELS[code] || code || "-";
  }

  function formatTime(iso) {
    if (!iso) return "-";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return String(iso);
    const pad = (n) => String(n).padStart(2, "0");
    const timeStr = `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
    const dateStr = `${pad(d.getDate())}/${pad(d.getMonth() + 1)}`;
    const diffSec = Math.max(0, Math.floor((Date.now() - d.getTime()) / 1000));
    let rel;
    if (diffSec < 60) rel = `${diffSec}s trước`;
    else if (diffSec < 3600) rel = `${Math.floor(diffSec / 60)} phút trước`;
    else if (diffSec < 86400) rel = `${Math.floor(diffSec / 3600)} giờ trước`;
    else rel = dateStr;
    return `${timeStr} · ${dateStr} (${rel})`;
  }

  function applyTheme(theme) {
    state.theme = theme === "dark" ? "dark" : "light";
    document.documentElement.dataset.theme = state.theme;
    try {
      localStorage.setItem("pt_dashboard_theme", state.theme);
    } catch (_e) {
      // ignore storage errors
    }
    const btn = $("btn-theme-toggle");
    if (btn) {
      btn.textContent = state.theme === "dark" ? "☀ Giao diện sáng" : "☾ Giao diện tối";
    }
  }

  async function api(url, options = {}) {
    const opts = {
      credentials: "same-origin",
      headers: { ...(options.headers || {}) },
      ...options,
    };
    if (opts.body && typeof opts.body !== "string") {
      opts.headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(opts.body);
    }
    const resp = await fetch(url, opts);
    if (resp.status === 401 && url !== "/api/auth/login" && url !== "/api/auth/me") {
      showLogin();
      throw new Error("Phiên đăng nhập đã hết hạn.");
    }
    const contentType = resp.headers.get("content-type") || "";
    const data = contentType.includes("application/json") ? await resp.json() : await resp.text();
    if (!resp.ok) {
      const msg = (data && data.detail) ? data.detail : (typeof data === "string" ? data : "Thao tác thất bại");
      throw new Error(Array.isArray(msg)
        ? msg.map(e => (e.loc || []).slice(1).join(".") + " — " + e.msg).join("\n")
        : msg);
    }
    return data;
  }

  async function copyText(text) {
    if (!text) return showToast("Không có nội dung để sao chép.", "WARNING");
    try {
      await navigator.clipboard.writeText(text);
    } catch {
      const field = document.createElement("textarea");
      field.value = text;
      document.body.appendChild(field);
      try {
        field.select();
        if (!document.execCommand("copy")) throw new Error();
      } catch {
        return showToast("Trình duyệt chặn sao chép. Hãy chọn nội dung rồi nhấn Ctrl+C.", "WARNING");
      } finally {
        field.remove();
      }
    }
    showToast("Đã sao chép.");
  }

  function showToast(message, severity = "INFO") {
    const stack = $("live-toast-stack");
    if (!stack) return;
    const isErr = severity === true || severity === "CRITICAL" || severity === "ERROR";
    const sevClass = isErr ? "sev-CRITICAL" : (severity === "HIGH" || severity === "WARNING" ? "sev-WARNING" : "sev-SUCCESS");

    const toast = document.createElement("div");
    toast.className = `live-toast ${sevClass}`;
    toast.innerHTML = `
      <div>${esc(message)}</div>
      <button type="button" class="live-toast-close" aria-label="Close">×</button>
    `;
    toast.querySelector(".live-toast-close").addEventListener("click", () => toast.remove());
    stack.appendChild(toast);
    while (stack.children.length > 4) {
      stack.firstElementChild.remove();
    }
    setTimeout(() => {
      if (toast.parentNode) toast.remove();
    }, 5200);
  }

  function setSseStatus(connected) {
    const pill = $("sse-status-pill");
    const txt = $("sse-status-text");
    if (!pill || !txt) return;
    pill.classList.toggle("live", connected);
    pill.classList.toggle("offline", !connected);
    txt.textContent = connected ? "Live" : "Mất nối";
  }

  function disconnectSse() {
    if (state.sse) {
      try {
        state.sse.close();
      } catch (_e) {
        // ignore
      }
      state.sse = null;
    }
    setSseStatus(false);
  }

  function scheduleLiveRefresh() {
    clearTimeout(state.refreshTimer);
    state.refreshTimer = setTimeout(async () => {
      if (!state.user || !state.currentProjectId) return;
      try {
        await Promise.all([refreshProjectsListOnly(), refreshCurrentProjectData(), loadNotifications()]);
      } catch (_e) {
        // ignore transient errors
      }
    }, 350);
  }

  function connectSse() {
    disconnectSse();
    if (!state.user || typeof EventSource === "undefined") return;

    const es = new EventSource("/api/events/stream");
    state.sse = es;
    let hasConnectedOnce = false;
    es.onopen = () => {
      setSseStatus(true);
      if (hasConnectedOnce) {
        scheduleLiveRefresh();
      }
      hasConnectedOnce = true;
    };
    es.onerror = () => setSseStatus(false);
    es.addEventListener("connected", () => setSseStatus(true));

    const handleEnvelope = (rawEvt, fn) => {
      try {
        fn(JSON.parse(rawEvt.data));
      } catch (_e) {
        // ignore malformed frame
      }
    };

    es.addEventListener("run_started", (e) => handleEnvelope(e, (env) => {
      if (!state.user || state.user.role !== "PENTESTER") return;
      if (env.project_id === state.currentProjectId) {
        state.activeRun = env.data;
        renderActiveScanBanner();
      }
      showToast(`Burp bắt đầu quét (${(env.data.hosts || []).join(", ") || "target"})`, "INFO");
      scheduleLiveRefresh();
    }));

    es.addEventListener("run_progress", (e) => handleEnvelope(e, (env) => {
      if (!state.user || state.user.role !== "PENTESTER") return;
      if (env.project_id === state.currentProjectId) {
        state.activeRun = { ...(state.activeRun || {}), ...env.data, id: env.data.run_id };
        renderActiveScanBanner();
      }
    }));

    es.addEventListener("finding_ingested", (e) => handleEnvelope(e, (env) => {
      if (!state.user || state.user.role !== "PENTESTER") return;
      if (env.project_id === state.currentProjectId) {
        state.activeRun = { ...(state.activeRun || {}), ...env.data, id: env.data.run_id };
        renderActiveScanBanner();
      }
      scheduleLiveRefresh();
    }));

    es.addEventListener("security_alert", (e) => handleEnvelope(e, (env) => {
      showToast(env.data.title || "Cảnh báo bảo mật tức thời", "CRITICAL");
      scheduleLiveRefresh();
    }));

    es.addEventListener("operational_alert", (e) => handleEnvelope(e, (env) => {
      if (!state.user || state.user.role !== "PENTESTER") return;
      const n = env.data;
      if (env.project_id === state.currentProjectId && n) {
        state.dismissedOpsAlertId = null;
        if (!state.overview) state.overview = {};
        const prev = state.overview.recent_operational_alerts || [];
        state.overview.recent_operational_alerts = [n, ...prev.filter((x) => x.id !== n.id)].slice(0, 8);
        renderOpsAlertBanner();
      }
      showToast(n ? n.title : "Cảnh báo vận hành từ Burp", (n && n.severity) || "WARNING");
      scheduleLiveRefresh();
    }));

    es.addEventListener("run_finished", (e) => handleEnvelope(e, (env) => {
      if (env.project_id === state.currentProjectId) {
        state.activeRun = null;
        renderActiveScanBanner();
      }
      const st = env.data.status || "COMPLETED";
      showToast(`Đợt quét #${env.data.run_id}: ${labelRunStatus(st)}`, st === "STOPPED" ? "WARNING" : "INFO");
      scheduleLiveRefresh();
    }));

    es.addEventListener("ticket_updated", () => scheduleLiveRefresh());
    es.addEventListener("projects_updated", () => scheduleLiveRefresh());
  }

  function showLogin() {
    disconnectSse();
    clearTimeout(state.refreshTimer);
    $("cfg-api-key").textContent = "";
    $("create-project-modal").classList.add("hidden");
    state.currentProjectId = null;
    state.projects = [];
    state.users = [];
    state.tickets = [];
    state.runs = [];
    state.rawFindings = [];
    state.notifications = [];
    state.overview = null;
    state.diffData = null;
    state.user = null;
    state.activeRun = null;
    state.selectedTicketId = null;
    state.selectedRunId = null;
    state.selectedRawFindingId = null;
    $("app-shell").classList.add("hidden");
    $("login-view").classList.remove("hidden");
  }

  function showApp() {
    $("login-view").classList.add("hidden");
    $("app-shell").classList.remove("hidden");
  }

  async function bootstrap() {
    try {
      const res = await api("/api/auth/me");
      state.user = res.user;
      await initWorkspace();
    } catch (_err) {
      showLogin();
    }
  }

  function configureRoleNavigation() {
    const role = state.user.role;
    const isAdmin = role === "ADMIN_LEAD";
    const isPentester = role === "PENTESTER";
    const isDev = role === "DEVELOPER";

    $("role-badge").textContent = ROLE_LABELS[role] || role;
    $("user-display").textContent = state.user.display_name || state.user.username;
    $("user-username-sub").textContent = `@${state.user.username}`;

    $("nav-portfolio").classList.toggle("hidden", !isAdmin);
    $("nav-runs").classList.toggle("hidden", !isPentester);
    $("nav-diff").classList.toggle("hidden", isPentester);
    $("nav-settings").classList.toggle("hidden", !isAdmin);
    $("btn-launch-burp").classList.toggle("hidden", !isPentester);
    $("ticket-sev-filter").classList.toggle("hidden", isPentester);
    if (!isPentester) {
      $("sidebar-burp-sync-hint").classList.add("hidden");
    }
    $("btn-sidebar-create-project").classList.toggle("hidden", !isAdmin);
    $("btn-sidebar-delete-project").classList.toggle("hidden", !isAdmin);
    $("btn-open-create-project").classList.toggle("hidden", !isAdmin);

    $("notif-kind-tabs").classList.toggle("hidden", isDev);
    $("notif-tab-ops").classList.toggle("hidden", !isPentester);
    $("notif-tab-rt").classList.toggle("hidden", isDev);

    if (isDev) {
      $("nav-workbench-label").textContent = "Lỗi cần vá của tôi";
      $("nav-alerts-label").textContent = "Thông báo";
      $("workbench-heading").textContent = "Danh sách lỗi được giao xử lý";
      $("workbench-subtitle").textContent = "Chỉ hiển thị các Ticket đã được Admin duyệt & giao xử lý";
      $("alerts-heading").textContent = "Thông báo";
      $("alerts-subtitle").textContent = "Thông báo khi có Ticket mới giao hoặc tái phát.";
    } else if (isPentester) {
      $("nav-workbench-label").textContent = "Lọc lỗi & Gửi Admin";
      $("nav-alerts-label").textContent = "Thông báo";
      $("workbench-heading").textContent = "Sàng lọc lỗ hổng & Soi HTTP";
      $("workbench-subtitle").textContent = "Soi Request / Response, chỉnh PoC & gửi lỗi thật lên Admin duyệt";
      $("alerts-heading").textContent = "Thông báo";
      $("alerts-subtitle").textContent = "Sự cố vận hành Burp (Rate-Limit / Dead / 401), cảnh báo bảo mật và Ticket.";
    } else {
      $("nav-workbench-label").textContent = "Duyệt lỗi & Giao Dev";
      $("nav-alerts-label").textContent = "Thông báo";
      $("nav-settings-label").textContent = "Quản trị & API";
      $("workbench-heading").textContent = "Duyệt bằng chứng & Giao Developer";
      $("workbench-subtitle").textContent = "Xem bằng chứng / PoC do Pentester gửi lên, duyệt và giao thẳng cho Dev";
      $("alerts-heading").textContent = "Thông báo";
      $("alerts-subtitle").textContent = "Cảnh báo bảo mật nghiêm trọng và cập nhật Ticket.";
    }

    state.inspEvidenceTab = isDev ? "steps" : "http";
    state.ticketFilterTab = isDev ? "MY_OPEN" : (isPentester ? "NEEDS_SCREENING" : "PENDING_ADMIN");
    state.notifKindFilter = "ALL";
    document.querySelectorAll("#notif-kind-tabs .chip-btn").forEach((b) => {
      b.classList.toggle("active", b.dataset.kind === "ALL");
    });
  }

  async function initWorkspace() {
    showApp();
    configureRoleNavigation();

    const defaultView = state.user.role === "ADMIN_LEAD" ? "portfolio" : "workbench";
    state.activeView = defaultView;

    await loadProjectsAndSelect();
    await loadNotifications();
    switchView(defaultView);
    switchEvidenceTab(state.inspEvidenceTab);
    connectSse();
  }

  async function refreshProjectsListOnly() {
    const data = await api("/api/projects");
    state.projects = data.projects || [];
    syncProjectSelectDom();
  }

  function syncProjectSelectDom() {
    const sel = $("project-select");
    sel.innerHTML = "";
    for (const p of state.projects) {
      const opt = document.createElement("option");
      opt.value = String(p.id);
      const openCount = Number(p.open_tickets_count || 0);
      opt.textContent = openCount > 0 ? `${p.name} (${openCount} mở)` : p.name;
      if (p.id === state.currentProjectId) opt.selected = true;
      sel.appendChild(opt);
    }
  }

  async function loadProjectsAndSelect(preferredId = null) {
    const data = await api("/api/projects");
    state.projects = data.projects || [];
    if (state.projects.length === 0) {
      state.currentProjectId = null;
      state.overview = null;
      state.runs = [];
      state.tickets = [];
      state.activeRun = null;
      $("cfg-api-key").textContent = "";
      $("members-editor-list").replaceChildren();
      $("edit-project-form").reset();
      renderWorkbenchView();
      renderDiffSelectors();
      renderRunsView();
      renderPortfolioView();
      syncProjectSelectDom();
      return;
    }
    const targetId = preferredId || state.currentProjectId;
    const matched = state.projects.find((p) => p.id === targetId) || state.projects[0];
    if (state.currentProjectId !== matched.id) {
      state.selectedTicketId = null;
      state.selectedRunId = null;
      state.selectedRawFindingId = null;
      state.ticketHostFilter = "ALL";
      state.rawHostFilter = "ALL";
    }
    state.currentProjectId = matched.id;
    syncProjectSelectDom();
    await refreshCurrentProjectData();
  }

  async function refreshCurrentProjectData() {
    if (!state.currentProjectId) return;
    const viewer = state.user;
    const pid = state.currentProjectId;
    const [overview, runsRes, ticketsRes] = await Promise.all([
      api(`/api/projects/${pid}/overview`),
      api(`/api/projects/${pid}/runs`),
      api(`/api/projects/${pid}/tickets`),
    ]);
    if (pid !== state.currentProjectId || viewer !== state.user) return;
    state.overview = overview;
    state.activeRun = overview.active_run || null;
    state.runs = runsRes.runs || [];
    state.tickets = ticketsRes.tickets || [];

    if (state.user.role === "ADMIN_LEAD") {
      try {
        const usersRes = await api("/api/users");
        state.users = usersRes.users || [];
      } catch (_e) {
        state.users = [];
      }
    }

    if (state.activeView === "workbench") {
      markWorkbenchSeen();
    } else if (state.activeView === "runs") {
      markRunsSeen();
    }
    renderNavBadges();
    renderActiveScanBanner();
    renderOpsAlertBanner();
    renderPortfolioView();
    renderWorkbenchView();
    if (state.user.role === "PENTESTER") {
      renderRunsView();
    }
    if (state.user.role !== "PENTESTER") {
      renderDiffSelectors();
    }
    renderSettingsView();
  }

  const SEEN_STORE_KEY = "pt_dashboard_seen_v1";

  function getSeenStore() {
    try {
      const parsed = JSON.parse(localStorage.getItem(SEEN_STORE_KEY) || "{}");
      return {
        tickets: (parsed && parsed.tickets && typeof parsed.tickets === "object") ? parsed.tickets : {},
        runs: (parsed && parsed.runs && typeof parsed.runs === "object") ? parsed.runs : {},
      };
    } catch (_e) {
      return { tickets: {}, runs: {} };
    }
  }

  function saveSeenStore(store) {
    try {
      localStorage.setItem(SEEN_STORE_KEY, JSON.stringify(store));
    } catch (_e) {
      // ignore storage quota errors
    }
  }

  function seenScopeKey() {
    const uname = state.user ? state.user.username : "anon";
    return `${uname}:${state.currentProjectId || 0}`;
  }

  function getActionableTicketsForBadge() {
    if (!state.user) return [];
    const role = state.user.role;
    if (role === "DEVELOPER") {
      return state.tickets.filter((t) => t.assignee_user_id === state.user.id && ["ASSIGNED", "REOPENED"].includes(t.status));
    }
    if (role === "PENTESTER") {
      return state.tickets.filter((t) => (["NEW_TRIAGE", "FIXED_PENDING_RETEST"].includes(t.status) || (t.status === "REOPENED" && !t.assignee_user_id)));
    }
    return state.tickets.filter((t) => ["OPEN", "REOPENED"].includes(t.status));
  }

  function ticketSeenToken(t) {
    return `${t.id}:${t.status}`;
  }

  function markWorkbenchSeen() {
    if (!state.user || !state.currentProjectId) return;
    const store = getSeenStore();
    store.tickets[seenScopeKey()] = getActionableTicketsForBadge().map(ticketSeenToken);
    saveSeenStore(store);
  }

  function markRunsSeen() {
    if (!state.user || !state.currentProjectId) return;
    const store = getSeenStore();
    store.runs[seenScopeKey()] = state.runs.map((r) => String(r.id));
    saveSeenStore(store);
  }

  function updateUnreadAlertsBadgeDom() {
    const badge = $("notif-unread-badge");
    if (badge) {
      badge.textContent = String(state.unreadCount);
      badge.classList.toggle("hidden", state.unreadCount === 0);
    }
    const kpiUnread = $("kpi-unread-alerts");
    if (kpiUnread) kpiUnread.textContent = String(state.unreadCount);
  }

  function markAlertsViewed() {
    if (!state.user || state.unreadCount === 0) return;
    state.unreadCount = 0;
    state.notifications.forEach((n) => { n.is_read = true; });
    updateUnreadAlertsBadgeDom();
    renderPortfolioFeed();
    api("/api/notifications/read-all", { method: "POST" }).catch(() => {});
  }

  function renderNavBadges() {
    if (!state.user) return;
    const store = getSeenStore();
    const key = seenScopeKey();

    let triageCount = 0;
    if (state.activeView !== "workbench") {
      const seenTickets = new Set(store.tickets[key] || []);
      triageCount = getActionableTicketsForBadge().filter((t) => !seenTickets.has(ticketSeenToken(t))).length;
    }
    const badge = $("nav-badge-triage");
    badge.textContent = String(triageCount);
    badge.classList.toggle("hidden", triageCount === 0);

    let unseenRunsCount = 0;
    if (state.activeView !== "runs") {
      const seenRuns = new Set(store.runs[key] || []);
      unseenRunsCount = state.runs.filter((r) => !seenRuns.has(String(r.id))).length;
    }
    const runBadge = $("nav-badge-runs");
    runBadge.textContent = String(unseenRunsCount);
    runBadge.classList.toggle("hidden", unseenRunsCount === 0);
  }

  function renderActiveScanBanner() {
    const banner = $("active-scan-banner");
    const run = state.activeRun;
    if (!state.user || state.user.role !== "PENTESTER" || !run) {
      banner.classList.add("hidden");
      return;
    }
    banner.classList.remove("hidden");
    const isPaused = String(run.status).toUpperCase() === "PAUSED";
    const pill = $("active-scan-state-pill");
    pill.textContent = isPaused ? "⏸ TẠM DỪNG" : "● ĐANG QUÉT LIVE";
    pill.className = `live-state-pill ${isPaused ? "paused" : "running"}`;

    const runId = run.run_id || run.id || "-";
    $("active-scan-title").textContent = `Đợt quét #${runId}`;
    $("active-scan-meta").textContent = (run.hosts && run.hosts.length) ? `Hosts: ${run.hosts.join(", ")}` : "";
    $("active-scan-confirmed").textContent = String(run.confirmed_clusters || 0);
    $("active-scan-notable").textContent = String(run.notable_clusters || 0);
    $("active-scan-workers").textContent = String(run.active_workers || 0);

    const comp = Number(run.progress_completed || 0);
    const total = Math.max(0, Number(run.progress_total || 0));
    const pct = total > 0 ? Math.min(100, Math.round((comp * 100) / total)) : 0;
    $("active-scan-bar").style.width = `${pct}%`;
    const msgSuffix = run.status_message ? ` — ${run.status_message}` : "";
    $("active-scan-sub").textContent = total > 0
      ? `${comp} / ${total} requests (${pct}%)${msgSuffix}`
      : `${comp} requests đã xử lý${msgSuffix}`;
  }

  function renderOpsAlertBanner() {
    const banner = $("ops-alert-banner");
    if (!state.user || state.user.role !== "PENTESTER" || state.activeView === "alerts") {
      banner.classList.add("hidden");
      return;
    }
    const alerts = (state.overview && state.overview.recent_operational_alerts) || [];
    const unreadOp = alerts.find((a) => !a.is_read && a.id !== state.dismissedOpsAlertId)
      || state.notifications.find((n) => n.kind === "OPERATIONAL" && !n.is_read && n.id !== state.dismissedOpsAlertId);
    if (!unreadOp) {
      banner.classList.add("hidden");
      return;
    }
    const p = unreadOp.payload || {};
    banner.dataset.alertId = String(unreadOp.id);
    banner.className = `ops-alert-banner sev-${esc(unreadOp.severity || "WARNING")}`;
    $("ops-alert-badge").textContent = p.alert_type || "VẬN HÀNH BURP";
    $("ops-alert-badge").className = `badge sev-${esc(unreadOp.severity || "WARNING")}`;
    $("ops-alert-title").textContent = p.host ? `[${p.host}]` : "";
    $("ops-alert-msg").textContent = p.message || unreadOp.title || "";
    banner.classList.remove("hidden");
  }

  /* =========================================================================
   * VIEW 1: PORTFOLIO COMMAND CENTER (ADMIN_LEAD)
   * ========================================================================= */
  function renderPortfolioView() {
    if (!state.user || state.user.role !== "ADMIN_LEAD") return;
    const pid = state.currentProjectId;

    const projectsWithOpen = state.projects.filter((p) => Number(p.open_tickets_count || 0) > 0).length;
    $("kpi-blocked-projects").textContent = String(projectsWithOpen);
    $("kpi-total-projects").textContent = `Tổng ${state.projects.length} dự án đang theo dõi`;

    const ov = state.overview;
    if (ov) {
      const sev = ov.severity_counts || {};
      const critHigh = (sev.BLOCKER || 0) + (sev.CRITICAL || 0) + (sev.HIGH || 0);
      const medLow = (sev.MEDIUM || 0) + (sev.LOW || 0);
      $("kpi-critical-high").textContent = String(critHigh);
      $("kpi-med-low").textContent = `Medium/Low mở: ${medLow}`;

      const st = ov.status_counts || {};
      $("kpi-needs-triage").textContent = String(st.OPEN || 0);
      $("kpi-resolved-count").textContent = `Đã giao Dev: ${st.ASSIGNED || 0} · Đã vá: ${st.VERIFIED_FIXED || 0}`;
      $("kpi-unread-alerts").textContent = String(state.unreadCount || 0);
      $("portfolio-cur-proj-name").textContent = ov.project ? ov.project.name : "-";
      const blockersCount = ((ov.release_gate && ov.release_gate.blocking_tickets) || []).length;
      $("overview-gate-summary").textContent = blockersCount > 0
        ? "Các lỗi mức Critical / High chưa đóng"
        : "Chưa có lỗi nghiêm trọng nào đang mở";
    }

    // Portfolio Multi-Project Table
    const tbody = $("portfolio-table-body");
    tbody.innerHTML = "";
    const curProj = state.projects.find((p) => p.id === pid);
    $("portfolio-selected-hint").textContent = curProj ? `Đang xem chi tiết: ${curProj.name}` : "";

    for (const p of state.projects) {
      const isSelected = p.id === pid;
      const hostsText = (p.allowed_hosts && p.allowed_hosts.length) ? p.allowed_hosts.join(", ") : "(Mọi host)";

      const tr = document.createElement("tr");
      tr.className = isSelected ? "clickable-row selected-row" : "clickable-row";
      tr.innerHTML = `
        <td>
          <div class="btn-row">
            <strong>${esc(p.name)}</strong>
            ${isSelected ? '<span class="badge st-OPEN">Đang xem</span>' : ""}
          </div>
          <div><small class="muted-text"><code>${esc(p.slug)}</code> · ${(p.members || []).length} thành viên</small></div>
        </td>
        <td><code>${esc(hostsText)}</code></td>
        <td>${p.runs_count || 0}</td>
        <td><strong>${p.open_tickets_count || 0}</strong></td>
        <td class="actions-cell">
          <div class="btn-row">
            <button type="button" class="btn btn-primary btn-xs btn-proj-triage">Duyệt lỗi</button>
            <a class="btn btn-ghost btn-xs btn-proj-html" href="/api/projects/${p.id}/report?format=html" target="_blank">HTML</a>
            <button type="button" class="btn btn-danger-outline btn-xs btn-proj-del">Xóa</button>
          </div>
        </td>
      `;
      tr.addEventListener("click", async () => {
        await selectProject(p.id);
      });
      tr.querySelector(".btn-proj-triage").addEventListener("click", async (e) => {
        e.stopPropagation();
        state.ticketFilterTab = "PENDING_ADMIN";
        await selectProject(p.id);
        switchView("workbench");
      });
      tr.querySelector(".btn-proj-html").addEventListener("click", (e) => {
        e.stopPropagation();
      });
      tr.querySelector(".btn-proj-del").addEventListener("click", (e) => {
        e.stopPropagation();
        deleteProjectById(p.id);
      });
      tbody.appendChild(tr);
    }

    // Release Blockers
    const blockEl = $("overview-blocking-list");
    blockEl.innerHTML = "";
    const blockers = (ov && ov.release_gate && ov.release_gate.blocking_tickets) || [];
    if (blockers.length === 0) {
      blockEl.innerHTML = `<div class="muted-text">Không có lỗi mức Critical / High nào đang mở.</div>`;
    } else {
      for (const bt of blockers) {
        const isPendingPentester = bt.status === "NEW_TRIAGE";
        const div = document.createElement("div");
        div.className = isPendingPentester ? "list-item" : "list-item clickable";
        div.innerHTML = `
          <div>
            <span class="badge sev-${esc(bt.severity)}">${esc(labelSeverity(bt.severity))}</span>
            <strong>#${bt.id}</strong> <code>${esc(bt.endpoint_label)}</code>
            <small class="muted-text">(${esc(bt.param_name)}) · ${esc(bt.host || "")}</small>
          </div>
          <span class="badge st-${esc(bt.status)}">${esc(labelStatus(bt.status))}</span>
        `;
        if (!isPendingPentester) {
          div.addEventListener("click", () => openTicketInWorkbench(bt.id));
        }
        blockEl.appendChild(div);
      }
    }

    // Recent Runs Trend (clickable to jump into Runs)
    const trendEl = $("overview-build-trend");
    trendEl.innerHTML = "";
    const trend = (ov && ov.build_trend) || [];
    const recentSix = [...trend].reverse().slice(0, 6);
    $("overview-trend-meta").textContent = `${trend.length} phiên gần nhất`;
    if (recentSix.length === 0) {
      trendEl.innerHTML = `<div class="muted-text">Chưa có đợt quét nào được đẩy từ Burp Extension.</div>`;
    } else {
      for (const r of recentSix) {
        const stName = r.status || "COMPLETED";
        const card = document.createElement("div");
        card.className = "trend-item";
        card.innerHTML = `
          <div style="display:flex;justify-content:space-between;gap:6px;align-items:center;">
            <strong>Đợt quét #${r.id}</strong>
            <span class="badge st-${esc(stName)}">${esc(labelRunStatus(stName))}</span>
          </div>
          <small class="muted-text">${esc(formatTime(r.created_at))}</small>
          <div class="btn-row">
            <span class="badge sev-CRITICAL">${r.confirmed_clusters} xác nhận</span>
            <span class="badge sev-MEDIUM">${r.notable_clusters} đáng chú ý</span>
          </div>
          <small class="muted-text">${esc((r.hosts || []).join(", ") || "-")}</small>
        `;
        trendEl.appendChild(card);
      }
    }

    renderPortfolioFeed();
  }

  function renderPortfolioFeed() {
    const feedEl = $("overview-live-feed");
    if (!feedEl) return;
    feedEl.innerHTML = "";
    const projNotifs = state.notifications.filter((n) => n.project_id === state.currentProjectId).slice(0, 7);
    if (projNotifs.length === 0) {
      feedEl.innerHTML = `<div class="muted-text">Chưa có biến động mới nào trong dự án này.</div>`;
      return;
    }
    for (const n of projNotifs) {
      const div = document.createElement("div");
      div.className = `feed-item clickable ${n.is_read ? "" : "unread"} sev-${esc(n.severity)}`;
      div.innerHTML = `
        <div class="feed-item-head">
          <div>
            <span class="badge sev-${esc(n.severity)}">${esc(labelKind(n.kind))}</span>
            <strong>${esc(n.title)}</strong>
          </div>
          ${n.is_read ? "" : `<button type="button" class="btn btn-secondary btn-xs btn-feed-read">Đã đọc</button>`}
        </div>
        <small class="muted-text">${esc(formatTime(n.created_at))}${n.webhook_status && n.webhook_status !== "NONE" ? ` · Webhook: ${esc(n.webhook_status)}` : ""}</small>
      `;
      div.addEventListener("click", () => openNotificationTarget(n));
      const btnRead = div.querySelector(".btn-feed-read");
      if (btnRead) {
        btnRead.addEventListener("click", async (e) => {
          e.stopPropagation();
          await api(`/api/notifications/${n.id}/read`, { method: "PATCH" });
          await loadNotifications();
        });
      }
      feedEl.appendChild(div);
    }
  }

  /* =========================================================================
   * VIEW 2: WORKBENCH (MASTER-DETAIL SPLIT PANE)
   * ========================================================================= */
  function isConfirmedTicket(t) {
    return /^\[(CONFIRMED|Path Traversal)\]/i.test((t && t.title) || "");
  }

  function formatDetectionBadge(t) {
    return isConfirmedTicket(t)
      ? { cls: "badge sev-CRITICAL", text: "CONFIRMED" }
      : { cls: "badge sev-MEDIUM", text: "NOTABLE" };
  }

  function cvssToSeverity(score) {
    if (score >= 9.0) return "CRITICAL";
    if (score >= 7.0) return "HIGH";
    if (score >= 4.0) return "MEDIUM";
    return "LOW";
  }

  function formatCvssBadge(t) {
    if (t && t.cvss_score !== null && t.cvss_score !== undefined && !Number.isNaN(Number(t.cvss_score))) {
      const score = Number(t.cvss_score);
      const sev = cvssToSeverity(score);
      return {
        cls: `badge sev-${sev}`,
        text: `CVSS ${score.toFixed(1)} · ${labelSeverity(sev)}`,
      };
    }
    if (isConfirmedTicket(t)) {
      return {
        cls: "badge sev-CRITICAL",
        text: "CONFIRMED · Chưa chấm CVSS",
      };
    }
    return {
      cls: "badge sev-MEDIUM",
      text: "NOTABLE · Chưa chấm CVSS",
    };
  }

  function updateAdminCvssPreview() {
    const input = $("admin-cvss-score");
    const preview = $("admin-cvss-preview");
    if (!input || !preview) return;
    const raw = input.value.trim();
    if (raw === "") {
      preview.className = "badge st-DEFERRED";
      preview.textContent = "Chưa chấm";
      return;
    }
    const val = Number(raw);
    if (Number.isNaN(val) || val < 0 || val > 10) {
      preview.className = "badge sev-CRITICAL";
      preview.textContent = "0.0 - 10.0";
      return;
    }
    const sev = cvssToSeverity(val);
    preview.className = `badge sev-${sev}`;
    preview.textContent = labelSeverity(sev);
  }

  function getWorkbenchTabConfigs() {
    const role = state.user.role;
    if (role === "DEVELOPER") {
      return [
        { key: "MY_OPEN", label: "Cần tôi sửa", match: (t) => t.assignee_user_id === state.user.id && ["ASSIGNED", "REOPENED"].includes(t.status) },
        { key: "VERIFIED_FIXED", label: "Đã báo vá", match: (t) => ["FIXED_PENDING_RETEST", "VERIFIED_FIXED"].includes(t.status) },
        { key: "ALL", label: "Tất cả", match: () => true },
      ];
    }
    if (role === "PENTESTER") {
      return [
        { key: "NEEDS_SCREENING", label: "Cần lọc", match: (t) => (t.status === "NEW_TRIAGE" || (t.status === "REOPENED" && !t.assignee_user_id)) },
        { key: "SENT_ADMIN", label: "Đã gửi Admin", match: (t) => t.status === "OPEN" },
        { key: "ALL", label: "Tất cả", match: (t) => t.status !== "FALSE_POSITIVE" },
      ];
    }
    return [
      { key: "PENDING_ADMIN", label: "Chờ duyệt", match: (t) => ["OPEN", "REOPENED"].includes(t.status) },
      { key: "ASSIGNED", label: "Đã giao Dev", match: (t) => t.status === "ASSIGNED" },
      { key: "VERIFIED_FIXED", label: "Đã vá", match: (t) => t.status === "VERIFIED_FIXED" },
      { key: "DEFERRED", label: "Tạm hoãn", match: (t) => t.status === "DEFERRED" },
      { key: "ALL", label: "Tất cả", match: (t) => !["NEW_TRIAGE", "FALSE_POSITIVE"].includes(t.status) },
    ];
  }

  function getWorkbenchPool() {
    if (state.user && state.user.role === "ADMIN_LEAD") {
      return state.tickets.filter((t) => !["NEW_TRIAGE", "FALSE_POSITIVE"].includes(t.status));
    }
    return state.tickets;
  }

  function formatTicketOwner(t) {
    if (t.assignee_username) return `Giao Dev: @${t.assignee_username}`;
    if (t.status === "OPEN") return "Chờ Admin duyệt";
    if (t.status === "NEW_TRIAGE") return "Chờ Pentester lọc";
    return labelStatus(t.status);
  }

  function getFilteredWorkbenchTickets() {
    const tabConfigs = getWorkbenchTabConfigs();
    const activeCfg = tabConfigs.find((c) => c.key === state.ticketFilterTab) || tabConfigs[0];
    const q = state.ticketSearch.trim().toLowerCase();
    return getWorkbenchPool().filter((t) => {
      if (!activeCfg.match(t)) return false;
      if (state.ticketHostFilter !== "ALL" && t.host !== state.ticketHostFilter) return false;
      if (state.ticketSevFilter !== "ALL" && t.severity !== state.ticketSevFilter) return false;
      if (!q) return true;
      return (
        (t.title || "").toLowerCase().includes(q) ||
        (t.endpoint_label || "").toLowerCase().includes(q) ||
        (t.param_name || "").toLowerCase().includes(q) ||
        (t.host || "").toLowerCase().includes(q)
      );
    }).sort((a, b) => {
      const ca = isConfirmedTicket(a) ? 0 : 1;
      const cb = isConfirmedTicket(b) ? 0 : 1;
      if (ca !== cb) return ca - cb;
      return (b.id || 0) - (a.id || 0);
    });
  }

  function renderWorkbenchView() {
    const pid = state.currentProjectId;
    if (pid) {
      $("wb-export-html").href = `/api/projects/${pid}/report?format=html`;
      $("wb-export-md").href = `/api/projects/${pid}/report?format=md&download=1`;
      $("wb-export-json").href = `/api/projects/${pid}/report?format=json&download=1`;
    }

    // Status filter chips with live counts
    const tabConfigs = getWorkbenchTabConfigs();
    if (!tabConfigs.some((c) => c.key === state.ticketFilterTab)) {
      state.ticketFilterTab = tabConfigs[0].key;
    }
    const pool = getWorkbenchPool();
    const chipBar = $("workbench-status-chips");
    chipBar.innerHTML = "";
    for (const cfg of tabConfigs) {
      const count = pool.filter(cfg.match).length;
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "chip-btn" + (state.ticketFilterTab === cfg.key ? " active" : "");
      btn.textContent = `${cfg.label} (${count})`;
      btn.addEventListener("click", () => {
        state.ticketFilterTab = cfg.key;
        renderWorkbenchView();
      });
      chipBar.appendChild(btn);
    }

    // Host filter dropdown options
    const hostSel = $("ticket-host-filter");
    const uniqueHosts = Array.from(new Set(pool.map((t) => t.host).filter(Boolean)));
    const prevHost = state.ticketHostFilter;
    hostSel.innerHTML = `<option value="ALL">Mọi Host (${uniqueHosts.length})</option>`;
    for (const h of uniqueHosts) {
      const opt = document.createElement("option");
      opt.value = h;
      opt.textContent = h;
      hostSel.appendChild(opt);
    }
    hostSel.value = uniqueHosts.includes(prevHost) ? prevHost : "ALL";
    state.ticketHostFilter = hostSel.value;

    const filtered = getFilteredWorkbenchTickets();
    const listEl = $("workbench-ticket-list");
    listEl.innerHTML = "";

    if (filtered.length === 0) {
      listEl.innerHTML = `<div style="padding:18px;" class="muted-text">Không có Ticket nào khớp bộ lọc hiện tại.</div>`;
      if (!pool.some((t) => t.id === state.selectedTicketId)) {
        state.selectedTicketId = null;
      }
      renderWorkbenchInspector();
      return;
    }

    // Auto-select first ticket when none selected or previous vanished from filtered queue
    if (!filtered.some((t) => t.id === state.selectedTicketId)) {
      state.selectedTicketId = filtered[0].id;
    }

    const isPentesterRole = state.user.role === "PENTESTER";
    for (const t of filtered) {
      const card = document.createElement("div");
      const isActive = t.id === state.selectedTicketId;
      card.dataset.ticketId = String(t.id);
      const tierBadge = isPentesterRole ? formatDetectionBadge(t) : formatCvssBadge(t);
      const stripeSev = isPentesterRole
        ? (isConfirmedTicket(t) ? "CRITICAL" : "MEDIUM")
        : ((t.cvss_score !== null && t.cvss_score !== undefined) ? cvssToSeverity(Number(t.cvss_score)) : (isConfirmedTicket(t) ? "CRITICAL" : "MEDIUM"));
      card.className = `ticket-row-card sev-stripe-${stripeSev} ${isActive ? "active" : ""}`;
      card.innerHTML = `
        <div class="ticket-card-top">
          <div class="btn-row">
            <strong>#${t.id}</strong>
            <span class="${tierBadge.cls}">${esc(tierBadge.text)}</span>
          </div>
          <span class="badge st-${esc(t.status)}">${esc(labelStatus(t.status))}</span>
        </div>
        <div class="ticket-card-endpoint">${esc(t.endpoint_label)} <small class="muted-text">(${esc(t.param_name)})</small></div>
        <div class="ticket-card-meta">
          <span><code>${esc(t.host)}</code></span>
          <span>${esc(formatTicketOwner(t))}</span>
        </div>
      `;
      card.addEventListener("click", () => {
        state.selectedTicketId = t.id;
        renderWorkbenchView();
      });
      listEl.appendChild(card);
    }

    renderWorkbenchInspector();
  }

  function isUserEditingTicketInspector(ticketId) {
    const active = document.activeElement;
    if (!active) return false;
    const inPentester = $("insp-pentester-bar") && $("insp-pentester-bar").contains(active);
    const inAdmin = $("insp-admin-bar") && $("insp-admin-bar").contains(active);
    const inDev = $("insp-dev-bar") && $("insp-dev-bar").contains(active);
    const inPoc = active === $("insp-steps");
    const renderedId = Number($("workbench-inspector").dataset.ticketId || "0");
    return (inPentester || inAdmin || inDev || inPoc) && renderedId === ticketId;
  }

  function renderWorkbenchInspector() {
    const emptyEl = $("workbench-inspector-empty");
    const inspEl = $("workbench-inspector");
    const t = getWorkbenchPool().find((x) => x.id === state.selectedTicketId);

    if (!t) {
      emptyEl.classList.remove("hidden");
      inspEl.classList.add("hidden");
      inspEl.dataset.ticketId = "";
      return;
    }

    emptyEl.classList.add("hidden");
    inspEl.classList.remove("hidden");

    const preserveFormInputs = isUserEditingTicketInspector(t.id);
    inspEl.dataset.ticketId = String(t.id);

    const isDev = state.user.role === "DEVELOPER";
    const isAdmin = state.user.role === "ADMIN_LEAD";
    const isPentester = state.user.role === "PENTESTER";

    $("insp-id-badge").textContent = `#${t.id}`;
    const inspSevEl = $("insp-sev-badge");
    const headerBadge = isPentester ? formatDetectionBadge(t) : formatCvssBadge(t);
    inspSevEl.className = headerBadge.cls;
    inspSevEl.textContent = headerBadge.text;
    $("insp-status-badge").className = `badge st-${esc(t.status)}`;
    $("insp-status-badge").textContent = labelStatus(t.status);
    $("insp-title").textContent = t.title || `${t.endpoint_label} (${t.param_name})`;
    $("insp-btn-html").href = `/api/tickets/${t.id}/report?format=html`;
    $("insp-btn-md").href = `/api/tickets/${t.id}/report?format=md&download=1`;

    $("insp-meta-row").innerHTML = `
      <span class="meta-chip">Host: <code>${esc(t.host)}</code></span>
      <span class="meta-chip">Tham số: <code>${esc(t.param_name)}</code> (${esc(t.param_location)})</span>
      <span class="meta-chip">Đợt quét: <strong>#${esc(t.last_seen_run_id || "-")}</strong></span>
      <span class="meta-chip">Luồng xử lý: <strong>${esc(formatTicketOwner(t))}</strong></span>
    `;

    // Role action bars
    $("insp-pentester-bar").classList.toggle("hidden", !isPentester);
    $("insp-admin-bar").classList.toggle("hidden", !isAdmin);
    $("insp-dev-bar").classList.toggle("hidden", !isDev);

    if (isPentester) {
      const isScreening = (t.status === "NEW_TRIAGE" || (t.status === "REOPENED" && !t.assignee_user_id));
      const isRetest = t.status === "FIXED_PENDING_RETEST";
      const isSummary = !isScreening && !isRetest;

      $("pentester-triage-form").classList.toggle("hidden", !isScreening);
      $("pentester-retest-form").classList.toggle("hidden", !isRetest);
      $("pentester-status-banner").classList.toggle("hidden", !isSummary);

      if (isSummary) {
        const statusTexts = {
          OPEN: "Đã gửi lên Admin duyệt — đang chờ Admin xem xét & giao cho Developer.",
          ASSIGNED: `Admin đã duyệt và giao cho @${t.assignee_username || "Developer"}.`,
          VERIFIED_FIXED: "Lỗi đã được xác nhận vá sạch.",
          DEFERRED: "Admin đã tạm hoãn xử lý lỗi này.",
        };
        $("pentester-status-text").textContent = statusTexts[t.status] || labelStatus(t.status);
        const undoBtn = $("btn-pentester-undo");
        if (t.status === "OPEN") {
          undoBtn.textContent = "Thu hồi";
          undoBtn.classList.remove("hidden");
        } else {
          undoBtn.classList.add("hidden");
        }
      }
    }

    if (isAdmin) {
      const isApprovable = ["OPEN", "REOPENED", "ASSIGNED"].includes(t.status);
      const isRetest = t.status === "FIXED_PENDING_RETEST";
      const isClosed = !isApprovable && !isRetest;

      $("admin-approve-form").classList.toggle("hidden", !isApprovable);
      $("admin-retest-form").classList.toggle("hidden", !isRetest);
      $("admin-closed-banner").classList.toggle("hidden", !isClosed);

      if (!preserveFormInputs) {
        $("admin-cvss-score").value = (t.cvss_score !== null && t.cvss_score !== undefined) ? String(t.cvss_score) : "";
        updateAdminCvssPreview();

        const devSel = $("admin-dev-assignee");
        devSel.innerHTML = "";
        const proj = state.projects.find((p) => p.id === state.currentProjectId);
        const devMembers = ((proj && proj.members) ? proj.members : []).filter((m) => m.role === "DEVELOPER");
        if (devMembers.length === 0) {
          const opt = document.createElement("option");
          opt.value = "";
          opt.textContent = "-- Chưa có Developer --";
          opt.disabled = true;
          opt.selected = true;
          devSel.appendChild(opt);
          $("btn-admin-approve-dev").disabled = true;
          $("admin-no-dev-hint").classList.remove("hidden");
        } else {
          $("btn-admin-approve-dev").disabled = false;
          $("admin-no-dev-hint").classList.add("hidden");
          const hasCurrentDev = devMembers.some((m) => m.id === t.assignee_user_id);
          devMembers.forEach((m, idx) => {
            const opt = document.createElement("option");
            opt.value = String(m.id);
            opt.textContent = `Giao: ${m.username}${m.display_name ? ` (${m.display_name})` : ""}`;
            if (hasCurrentDev ? (m.id === t.assignee_user_id) : (idx === 0)) {
              opt.selected = true;
            }
            devSel.appendChild(opt);
          });
        }
        $("btn-admin-approve-dev").textContent = t.status === "ASSIGNED" ? "Cập nhật & Giao Dev" : "Duyệt & Giao Dev";
      }

      if (isClosed) {
        const closedTexts = {
          VERIFIED_FIXED: "Đã xác nhận vá xong.",
          DEFERRED: "Đang tạm hoãn xử lý (Deferred).",
          FALSE_POSITIVE: "Đã đánh dấu Báo nhầm (False Positive).",
        };
        $("admin-closed-text").textContent = closedTexts[t.status] || labelStatus(t.status);
      }
    }

    if (isDev) {
      const isMine = t.assignee_user_id === state.user.id;
      const canDevAct = isMine && ["ASSIGNED", "REOPENED"].includes(t.status);
      $("btn-dev-mark-fixed").disabled = !canDevAct;
      const hint = $("insp-dev-readonly-hint");
      if (!canDevAct) {
        hint.textContent = isMine
          ? "Ticket hiện không cho phép cập nhật trạng thái."
          : "Ticket này đang giao cho thành viên khác — bạn chỉ có quyền xem thông tin.";
        hint.classList.remove("hidden");
      } else {
        hint.classList.add("hidden");
      }
    }

    // Raw HTTP & Steps (always safe via textContent!)
    $("insp-raw-req").textContent = t.raw_request || "(Không có dữ liệu HTTP Request)";
    $("insp-raw-resp").textContent = t.raw_response || "(Không có dữ liệu HTTP Response)";
    $("insp-cmp-resp").textContent = t.raw_response || "(Không có dữ liệu HTTP Response)";
    $("insp-base-resp").textContent = t.baseline_response || "(Không có dữ liệu Baseline gốc)";
    const pocEditor = $("insp-steps");
    if (!preserveFormInputs) {
      pocEditor.value = t.steps_to_reproduce || "";
    }
    pocEditor.readOnly = isDev;
    $("btn-save-poc").classList.toggle("hidden", isDev);
  }

  function switchEvidenceTab(tabKey) {
    state.inspEvidenceTab = tabKey;
    document.querySelectorAll("#insp-evidence-tabs .ev-tab").forEach((b) => {
      b.classList.toggle("active", b.dataset.evtab === tabKey);
    });
    $("ev-pane-http").classList.toggle("hidden", tabKey !== "http");
    $("ev-pane-baseline").classList.toggle("hidden", tabKey !== "baseline");
    $("ev-pane-steps").classList.toggle("hidden", tabKey !== "steps");
  }

  async function openTicketInWorkbench(ticketId) {
    const isActiveTicket = (t) => t && t.status !== "FALSE_POSITIVE";
    if (!getWorkbenchPool().some((t) => t.id === ticketId && isActiveTicket(t))) {
      showToast(`Ticket #${ticketId} không nằm trong danh sách cần xử lý hiện tại.`, "WARNING");
      return;
    }
    state.ticketFilterTab = "ALL";
    state.ticketHostFilter = "ALL";
    state.ticketSevFilter = "ALL";
    state.ticketSearch = "";
    $("ticket-search").value = "";
    $("ticket-sev-filter").value = "ALL";
    state.selectedTicketId = ticketId;
    switchView("workbench");
    renderWorkbenchView();

    const row = $("workbench-ticket-list").querySelector(`[data-ticket-id="${ticketId}"]`);
    if (row && typeof row.scrollIntoView === "function") {
      row.scrollIntoView({ block: "nearest" });
    }
  }

  /* =========================================================================
   * VIEW 3: RUNS & RAW CLUSTERS (ADMIN_LEAD / PENTESTER)
   * ========================================================================= */
  function renderRunsView() {
    if (!state.user || state.user.role === "DEVELOPER") return;
    $("runs-count-label").textContent = String(state.runs.length);
    const runsList = $("runs-list");
    runsList.innerHTML = "";

    if (state.runs.length === 0) {
      runsList.innerHTML = `<div style="padding:16px;" class="muted-text">Chưa có đợt quét nào được đẩy từ Burp Suite.</div>`;
      state.rawFindings = [];
      renderRawClustersPane();
      return;
    }

    if (!state.runs.some((r) => r.id === state.selectedRunId)) {
      state.selectedRunId = state.runs[0].id;
    }

    for (const r of state.runs) {
      const card = document.createElement("div");
      const isActive = r.id === state.selectedRunId;
      const stName = r.status || "COMPLETED";
      card.className = `run-card ${isActive ? "active" : ""}`;
      card.innerHTML = `
        <div class="run-card-top">
          <strong>Đợt quét #${r.id}</strong>
          <span class="badge st-${esc(stName)}">${esc(labelRunStatus(stName))}</span>
        </div>
        <div class="btn-row">
          <span class="badge sev-CRITICAL">${r.confirmed_clusters} xác nhận</span>
          <span class="badge sev-MEDIUM">${r.notable_clusters} đáng chú ý</span>
          <span class="badge sev-INFO">${r.low_clusters} thấp</span>
        </div>
        <small class="muted-text">${esc((r.hosts || []).join(", ") || "-")} · ${esc(formatTime(r.created_at))}</small>
      `;
      card.addEventListener("click", () => {
        state.selectedRunId = r.id;
        state.selectedRawFindingId = null;
        renderRunsView();
      });
      runsList.appendChild(card);
    }

    loadRawFindingsForRun(state.selectedRunId);
  }

  async function loadRawFindingsForRun(runId) {
    if (!runId || !state.currentProjectId || state.user.role === "DEVELOPER") return;
    try {
      const data = await api(`/api/projects/${state.currentProjectId}/runs/${runId}/findings`);
      if (runId !== state.selectedRunId || state.user?.role !== "PENTESTER") return;
      state.rawFindings = data.findings || [];
      renderRawClustersPane();
    } catch (_e) {
      state.rawFindings = [];
      renderRawClustersPane();
    }
  }

  function renderRawClustersPane() {
    const hostSel = $("raw-host-filter");
    const hosts = Array.from(new Set(state.rawFindings.map((f) => f.host).filter(Boolean)));
    const prevHost = state.rawHostFilter;
    hostSel.innerHTML = `<option value="ALL">Mọi Host (${hosts.length})</option>`;
    for (const h of hosts) {
      const opt = document.createElement("option");
      opt.value = h;
      opt.textContent = h;
      hostSel.appendChild(opt);
    }
    hostSel.value = hosts.includes(prevHost) ? prevHost : "ALL";
    state.rawHostFilter = hostSel.value;

    const q = state.rawSearch.trim().toLowerCase();
    const filtered = state.rawFindings.filter((f) => {
      if (state.rawTierFilter !== "ALL") {
        if (f.tier !== state.rawTierFilter) return false;
      }
      if (state.rawHostFilter !== "ALL" && f.host !== state.rawHostFilter) return false;
      if (!q) return true;
      return (
        (f.endpoint_label || "").toLowerCase().includes(q) ||
        (f.param_name || "").toLowerCase().includes(q) ||
        (f.observation || "").toLowerCase().includes(q) ||
        (f.host || "").toLowerCase().includes(q)
      );
    });

    const listEl = $("raw-clusters-list");
    listEl.innerHTML = "";
    if (filtered.length === 0) {
      listEl.innerHTML = `<div style="padding:14px;" class="muted-text">Không có cụm thô nào phù hợp bộ lọc trong đợt quét này.</div>`;
      $("raw-inspector").classList.add("hidden");
      return;
    }

    if (!filtered.some((f) => f.id === state.selectedRawFindingId)) {
      state.selectedRawFindingId = filtered[0].id;
    }

    for (const f of filtered) {
      const activeTicket = f.ticket_id
        ? getWorkbenchPool().find((t) => t.id === f.ticket_id && t.status !== "FALSE_POSITIVE")
        : null;
      const sevClass = f.tier === "CONFIRMED" ? "CRITICAL" : (f.tier === "NOTABLE" ? "MEDIUM" : "LOW");
      const row = document.createElement("div");
      row.className = `raw-cluster-row ${f.id === state.selectedRawFindingId ? "active" : ""}`;
      row.innerHTML = `
        <div class="flex-1">
          <div class="btn-row">
            <span class="badge sev-${sevClass}">${esc(f.tier)}</span>
            <span class="badge st-DEFERRED">×${f.count_in_cluster}</span>
            <strong><code>${esc(f.endpoint_label)}</code></strong>
            <small class="muted-text">param: <code>${esc(f.param_name)}</code></small>
          </div>
          <small class="muted-text">${esc(f.host)} · HTTP ${f.status_code} · ${esc(f.observation || "")}</small>
        </div>
        <div>
          ${activeTicket ? `<span class="badge st-ASSIGNED">Ticket #${f.ticket_id}</span>` : ""}
        </div>
      `;
      row.addEventListener("click", () => {
        state.selectedRawFindingId = f.id;
        renderRawClustersPane();
      });
      listEl.appendChild(row);
    }

    renderRawFindingInspector();
  }

  function renderRawFindingInspector() {
    const f = state.rawFindings.find((x) => x.id === state.selectedRawFindingId);
    const box = $("raw-inspector");
    if (!f) {
      box.classList.add("hidden");
      return;
    }
    box.classList.remove("hidden");
    $("raw-insp-title").textContent = `[${f.tier} ×${f.count_in_cluster}] ${f.endpoint_label} (${f.param_name}) — ${f.host}`;
    $("raw-insp-obs").textContent = f.observation || "";

    const openBtn = $("btn-raw-open-ticket");
    const activeLinked = f.ticket_id
      ? getWorkbenchPool().find((t) => t.id === f.ticket_id && t.status !== "FALSE_POSITIVE")
      : null;
    if (activeLinked) {
      openBtn.classList.remove("hidden");
      openBtn.dataset.ticketId = String(f.ticket_id);
      openBtn.textContent = `Mở Ticket #${f.ticket_id} trong Workbench →`;
    } else {
      openBtn.classList.add("hidden");
    }

    $("raw-insp-req").textContent = f.raw_request || "(Không có dữ liệu HTTP Request)";
    $("raw-insp-resp").textContent = f.raw_response || "(Không có dữ liệu HTTP Response)";
    $("raw-insp-cmp-resp").textContent = f.raw_response || "(Không có dữ liệu HTTP Response)";
    $("raw-insp-base").textContent = f.baseline_response || "(Không có dữ liệu Baseline gốc)";
  }

  function switchRawEvTab(tabKey) {
    state.rawEvTab = tabKey;
    document.querySelectorAll("#raw-ev-tabs .ev-tab").forEach((b) => {
      b.classList.toggle("active", b.dataset.rawtab === tabKey);
    });
    $("raw-pane-reqresp").classList.toggle("hidden", tabKey !== "reqresp");
    $("raw-pane-baseline").classList.toggle("hidden", tabKey !== "baseline");
  }

  /* =========================================================================
   * VIEW 4: BUILD DIFF
   * ========================================================================= */
  function renderDiffSelectors() {
    const selA = $("diff-run-a");
    const selB = $("diff-run-b");
    const prevA = selA.value;
    const prevB = selB.value;
    selA.innerHTML = "";
    selB.innerHTML = "";

    if (state.diffData?.project_id !== state.currentProjectId) {
      state.diffData = null;
      $("diff-summary-cards").replaceChildren();
      $("diff-empty-summary").textContent = "";
      $("diff-groups-container").replaceChildren();
    }
    const btnRunDiff = $("btn-run-diff");
    const btnSwapDiff = $("btn-swap-diff");
    if (state.runs.length < 2) {
      state.diffData = null;
      $("diff-summary-cards").innerHTML = "";
      $("diff-empty-summary").textContent = "";
      $("diff-groups-container").innerHTML = `<div class="panel muted-text">Cần ít nhất 2 đợt quét để so sánh sự thay đổi (hiện có ${state.runs.length} đợt quét).</div>`;
      if (btnRunDiff) btnRunDiff.disabled = true;
      if (btnSwapDiff) btnSwapDiff.disabled = true;
      return;
    }
    if (btnRunDiff) btnRunDiff.disabled = false;
    if (btnSwapDiff) btnSwapDiff.disabled = false;

    for (const r of state.runs) {
      const text = `Đợt quét #${r.id} (${formatTime(r.created_at)})`;
      selA.add(new Option(text, String(r.id)));
      selB.add(new Option(text, String(r.id)));
    }

    if (prevA && state.runs.some((r) => String(r.id) === prevA) && prevB && state.runs.some((r) => String(r.id) === prevB) && prevA !== prevB) {
      selA.value = prevA;
      selB.value = prevB;
    } else {
      selB.value = String(state.runs[0].id);
      selA.value = String(state.runs[1].id);
    }
    runDiff();
  }

  async function runDiff() {
    const pid = state.currentProjectId;
    const runA = Number($("diff-run-a").value);
    const runB = Number($("diff-run-b").value);
    if (!pid || !runA || !runB) return;

    try {
      const viewer = state.user;
      const data = await api(`/api/projects/${pid}/diff?run_a=${runA}&run_b=${runB}`);
      if (viewer !== state.user || pid !== state.currentProjectId ||
          runA !== Number($("diff-run-a").value) || runB !== Number($("diff-run-b").value)) return;
      state.diffData = data;
      renderDiffResults();
    } catch (err) {
      showToast(err.message, "ERROR");
    }
  }

  function renderDiffResults() {
    const data = state.diffData;
    if (!data) return;
    const c = data.counts;

    const kpiDefs = [
      { key: "new", cls: "diff-NEW", title: "Mới phát hiện", count: c.new },
      { key: "reopened", cls: "diff-REOPENED", title: "Tái phát", count: c.reopened },
      { key: "persistent", cls: "diff-PERSISTENT", title: "Còn tồn tại", count: c.persistent },
      { key: "resolved", cls: "diff-RESOLVED", title: "Đã vá sạch", count: c.resolved },
      { key: "not_tested", cls: "diff-NOT_TESTED", title: "Chưa quét lại", count: c.not_tested },
    ];

    const summaryEl = $("diff-summary-cards");
    summaryEl.innerHTML = "";
    for (const kd of kpiDefs) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = `diff-kpi ${kd.cls} ${state.diffGroupFilter === kd.key ? "active" : ""}`;
      btn.innerHTML = `<strong>${kd.count}</strong><span>${esc(kd.title)}</span>`;
      btn.addEventListener("click", () => {
        state.diffGroupFilter = (state.diffGroupFilter === kd.key) ? "ALL" : kd.key;
        renderDiffResults();
      });
      summaryEl.appendChild(btn);
    }

    const groups = [
      { key: "new", label: "Mới phát hiện", title: "Mới phát hiện ở Build B (NEW)", badge: "sev-CRITICAL" },
      { key: "reopened", label: "Tái phát", title: "Tái phát sau khi báo vá (RE-OPENED)", badge: "sev-CRITICAL" },
      { key: "persistent", label: "Còn tồn tại", title: "Còn tồn tại qua cả 2 Build (PERSISTENT)", badge: "sev-HIGH" },
      { key: "resolved", label: "Đã vá sạch", title: "Đã kiểm thử lại & không còn lỗi (RESOLVED)", badge: "st-VERIFIED_FIXED" },
      { key: "not_tested", label: "Chưa quét lại", title: "Chưa được quét lại ở Build B (NOT_TESTED)", badge: "st-DEFERRED" },
    ];

    const container = $("diff-groups-container");
    container.innerHTML = "";
    const emptyLabels = [];
    for (const g of groups) {
      if (state.diffGroupFilter !== "ALL" && state.diffGroupFilter !== g.key) continue;
      const items = data[g.key] || [];
      if (items.length === 0) {
        emptyLabels.push(g.label);
        continue;
      }
      const panel = document.createElement("div");
      panel.className = "panel";
      const rowsHtml = `<div class="list-stack">` + items.map((it) => `
        <div class="list-item">
          <div>
            <span class="badge ${g.badge}">${esc(g.label)}</span>
            <strong>${esc(it.tier)}</strong>
            <code>${esc(it.host)}</code> · <code>${esc(it.endpoint_label)}</code>
            <small class="muted-text">(param: <code>${esc(it.param_name)}</code>)</small>
            <div class="muted-text">${esc(it.observation || "")}</div>
          </div>
          <div>
            ${it.ticket_id ? `<button type="button" class="btn btn-secondary btn-sm diff-open-ticket" data-tid="${it.ticket_id}">Mở trong Workbench &rarr;</button>` : ""}
          </div>
        </div>
      `).join("") + `</div>`;
      panel.innerHTML = `<div class="panel-header"><h3>${esc(g.title)} (${items.length})</h3></div>${rowsHtml}`;
      panel.querySelectorAll(".diff-open-ticket").forEach((btn) => {
        btn.addEventListener("click", () => openTicketInWorkbench(Number(btn.dataset.tid)));
      });
      container.appendChild(panel);
    }

    $("diff-empty-summary").textContent = emptyLabels.length > 0
      ? `Các nhóm không phát sinh mục nào (0): ${emptyLabels.join(", ")}`
      : "";
  }

  /* =========================================================================
   * VIEW 5: ALERTS & PERIODIC DIGEST
   * ========================================================================= */
  async function loadNotifications() {
    if (!state.user) return;
    try {
      const data = await api("/api/notifications");
      state.notifications = data.notifications || [];
      state.unreadCount = data.unread_count || 0;

      updateUnreadAlertsBadgeDom();
      renderNotificationsView();
      renderPortfolioFeed();
      renderOpsAlertBanner();
      if (state.activeView === "alerts" && state.unreadCount > 0) {
        markAlertsViewed();
      }
    } catch (_e) {
      // ignore
    }
  }

  function formatNotificationBody(raw) {
    if (!raw) return "";
    const skipPrefixes = [
      "periodic delta digest",
      "burp operational alert",
      "real-time security alert",
    ];
    return String(raw)
      .split(/\r?\n/)
      .map((line) => line.replace(/^#{1,6}\s*/, "").replace(/^\s*-\s+/, "").replace(/\*\*/g, "").replace(/`/g, "").trim())
      .filter((line) => {
        if (!line) return false;
        const lower = line.toLowerCase();
        return !skipPrefixes.some((prefix) => lower.startsWith(prefix));
      })
      .join("\n");
  }

  function renderNotificationsView() {
    const listEl = $("notifications-list");
    listEl.innerHTML = "";
    const filtered = state.notifications.filter((n) => {
      if (n.kind === "PERIODIC_DIGEST") return false;
      return state.notifKindFilter === "ALL" ? true : n.kind === state.notifKindFilter;
    });
    if (filtered.length === 0) {
      listEl.innerHTML = `<div class="panel muted-text">Chưa có thông báo nào.</div>`;
      return;
    }
    for (const n of filtered) {
      const p = n.payload || {};
      const badgeLabel = n.kind === "OPERATIONAL" && p.alert_type
        ? `Burp Ops · ${p.alert_type}`
        : labelKind(n.kind);
      const card = document.createElement("div");
      card.className = `notif-card clickable ${n.is_read ? "" : "unread"} sev-${esc(n.severity)}`;
      card.innerHTML = `
        <div class="notif-head">
          <div class="btn-row">
            <span class="badge sev-${esc(n.severity)}">${esc(badgeLabel)}</span>
            <span class="badge st-DEFERRED">${esc(n.project_slug || "")}</span>
            <strong>${esc(n.title)}</strong>
          </div>
          <div class="btn-row">
            <small class="muted-text">${esc(formatTime(n.created_at))}</small>
            ${n.is_read ? "" : `<button type="button" class="btn btn-secondary btn-xs btn-read-notif">Đã đọc</button>`}
            <button type="button" class="btn btn-ghost btn-xs btn-del-notif" title="Xóa thông báo này">Xóa</button>
          </div>
        </div>
        <pre class="notif-body"></pre>
      `;
      const bodyText = formatNotificationBody(n.summary_markdown || "");
      const bodyEl = card.querySelector(".notif-body");
      if (bodyText) {
        bodyEl.textContent = bodyText;
      } else {
        bodyEl.remove();
      }
      card.addEventListener("click", () => openNotificationTarget(n));
      const btnRead = card.querySelector(".btn-read-notif");
      if (btnRead) {
        btnRead.addEventListener("click", async (e) => {
          e.stopPropagation();
          await api(`/api/notifications/${n.id}/read`, { method: "PATCH" });
          await loadNotifications();
        });
      }
      const btnDel = card.querySelector(".btn-del-notif");
      if (btnDel) {
        btnDel.addEventListener("click", async (e) => {
          e.stopPropagation();
          try {
            await api(`/api/notifications/${n.id}`, { method: "DELETE" });
            await loadNotifications();
          } catch (err) {
            showToast(err.message, "ERROR");
          }
        });
      }
      listEl.appendChild(card);
    }
  }

  /* =========================================================================
   * VIEW 6: PROJECTS, API & RBAC
   * ========================================================================= */
  function renderSettingsView() {
    if (!state.user || state.user.role !== "ADMIN_LEAD") return;
    const proj = state.projects.find((p) => p.id === state.currentProjectId);
    if (!proj) return;

    const isAdmin = state.user.role === "ADMIN_LEAD";
    $("settings-heading").textContent = "Quản trị Dự án, RBAC & Tích hợp Burp";

    $("cfg-dashboard-url").textContent = window.location.origin;
    $("cfg-project-slug").textContent = proj.slug;
    $("cfg-api-key").textContent = proj.api_key || "(Chỉ xem được khi được phân quyền)";

    $("btn-rotate-key").classList.toggle("hidden", !isAdmin);
    $("btn-delete-project").classList.toggle("hidden", !isAdmin);
    $("edit-project-form").classList.toggle("hidden", !isAdmin);
    $("edit-project-readonly").classList.toggle("hidden", isAdmin);
    $("btn-save-members").classList.toggle("hidden", !isAdmin);

    if (isAdmin) {
      $("edit-proj-name").value = proj.name || "";
      $("edit-proj-hosts").value = (proj.allowed_hosts || []).join(", ");
    } else {
      $("edit-project-readonly").innerHTML = `
        <div><strong>Tên Dự án:</strong> ${esc(proj.name)}</div>
        <div><strong>Hosts cho phép:</strong> <code>${esc((proj.allowed_hosts || []).join(", ") || "(Mọi host)")}</code></div>
        <small class="muted-text">Chỉ Admin / Security Lead mới được chỉnh sửa cấu hình dự án.</small>
      `;
    }

    const memBox = $("members-editor-list");
    memBox.innerHTML = "";
    const currentMemberIds = new Set((proj.members || []).map((m) => m.id));
    if (isAdmin && state.users.length > 0) {
      for (const u of state.users) {
        const lbl = document.createElement("label");
        lbl.className = "member-item";
        lbl.innerHTML = `
          <input type="checkbox" value="${u.id}" ${currentMemberIds.has(u.id) ? "checked" : ""} />
          <span><strong>${esc(u.username)}</strong> <small class="muted-text">(${esc(ROLE_LABELS[u.role] || u.role)})</small></span>
        `;
        memBox.appendChild(lbl);
      }
    } else {
      for (const m of proj.members || []) {
        const div = document.createElement("div");
        div.className = "member-item";
        div.innerHTML = `<span><strong>${esc(m.username)}</strong> <small class="muted-text">(${esc(ROLE_LABELS[m.role] || m.role)})</small></span>`;
        memBox.appendChild(div);
      }
    }
  }

  /* =========================================================================
   * NAVIGATION & EVENT BINDINGS
   * ========================================================================= */
  function switchView(viewKey) {
    if (viewKey === "runs" && state.user && state.user.role !== "PENTESTER") {
      viewKey = state.user.role === "ADMIN_LEAD" ? "portfolio" : "workbench";
    }
    if (viewKey === "diff" && state.user && state.user.role === "PENTESTER") {
      viewKey = "workbench";
    }
    if (["portfolio", "settings"].includes(viewKey) && state.user?.role !== "ADMIN_LEAD") {
      viewKey = "workbench";
    }
    state.activeView = viewKey;
    document.querySelectorAll(".nav-item").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.view === viewKey);
    });
    document.querySelectorAll(".view-pane").forEach((pane) => {
      pane.classList.toggle("hidden", pane.id !== `view-${viewKey}`);
    });
    if (viewKey === "workbench") {
      markWorkbenchSeen();
      renderNavBadges();
    } else if (viewKey === "runs") {
      markRunsSeen();
      renderNavBadges();
    } else if (viewKey === "alerts") {
      markAlertsViewed();
    }
    renderOpsAlertBanner();
  }

  async function openNotificationTarget(n) {
    if (!n || !state.user) return;
    if (!n.is_read) {
      n.is_read = true;
      state.unreadCount = Math.max(0, state.notifications.filter((x) => !x.is_read).length);
      updateUnreadAlertsBadgeDom();
      api(`/api/notifications/${n.id}/read`, { method: "PATCH" }).catch(() => {});
    }

    const targetPid = Number(n.project_id || 0);
    if (targetPid && state.currentProjectId !== targetPid) {
      if (!state.projects.some((p) => p.id === targetPid)) {
        await refreshProjectsListOnly();
      }
      if (state.projects.some((p) => p.id === targetPid)) {
        await selectProject(targetPid);
      }
    }

    const p = n.payload || {};
    let targetTicketId = p.ticket_id ? Number(p.ticket_id) : 0;
    if (!targetTicketId && Array.isArray(p.reopened) && p.reopened[0] && p.reopened[0].id) {
      targetTicketId = Number(p.reopened[0].id);
    }
    const pool = getWorkbenchPool();
    if (!targetTicketId && Array.isArray(p.new_confirmed) && p.new_confirmed[0]) {
      const nc = p.new_confirmed[0];
      const matched = pool.find((t) =>
        t.status !== "FALSE_POSITIVE" &&
        t.endpoint_label === nc.endpoint_label &&
        t.param_name === nc.param_name
      );
      if (matched) targetTicketId = matched.id;
    }

    if (targetTicketId && pool.some((t) => t.id === targetTicketId && t.status !== "FALSE_POSITIVE")) {
      await openTicketInWorkbench(targetTicketId);
      return;
    }

    if (n.kind === "OPERATIONAL" && state.user.role === "PENTESTER") {
      if (p.run_id) state.selectedRunId = Number(p.run_id);
      switchView("runs");
      renderRunsView();
      return;
    }

    switchView("workbench");
    renderWorkbenchView();
  }

  async function selectProject(projectId) {
    state.currentProjectId = projectId;
    state.selectedTicketId = null;
    state.selectedRunId = null;
    state.selectedRawFindingId = null;
    state.ticketHostFilter = "ALL";
    state.rawHostFilter = "ALL";
    syncProjectSelectDom();
    await refreshCurrentProjectData();
  }

  async function triggerLaunchBurp() {
    if (!state.currentProjectId) return;
    const btnSidebar = $("btn-launch-burp");
    if (btnSidebar) btnSidebar.disabled = true;
    try {
      const res = await api(`/api/projects/${state.currentProjectId}/launch-burp`, { method: "POST" });
      showToast(res.message || "Đã đồng bộ cấu hình sang Burp Suite.", res.executable_missing ? "WARNING" : "INFO");
      const hint = $("sidebar-burp-sync-hint");
      if (hint) {
        hint.textContent = `✓ Đã đồng bộ Burp: ${res.project_slug}`;
        hint.classList.remove("hidden");
      }
    } catch (err) {
      showToast(err.message, "ERROR");
    } finally {
      if (btnSidebar) btnSidebar.disabled = false;
    }
  }

  async function deleteProjectById(projectId) {
    if (!projectId) return;
    const proj = state.projects.find((p) => p.id === projectId);
    if (!window.confirm(`Xác nhận xóa vĩnh viễn dự án '${proj ? proj.name : projectId}' và toàn bộ dữ liệu liên quan?`)) {
      return;
    }
    try {
      await api(`/api/projects/${projectId}`, { method: "DELETE" });
      if (state.currentProjectId === projectId) {
        state.currentProjectId = null;
      }
      showToast("Đã xóa dự án.");
      await loadProjectsAndSelect(state.currentProjectId);
    } catch (err) {
      showToast(err.message, "ERROR");
    }
  }

  async function submitTriageUpdate(payload, toastMessage) {
    if (!state.selectedTicketId || !payload) return;
    const tid = state.selectedTicketId;
    try {
      await api(`/api/tickets/${tid}/triage`, { method: "PATCH", body: payload });
      showToast(toastMessage || `Đã cập nhật Ticket #${tid}.`);
      await loadProjectsAndSelect(state.currentProjectId);
      await loadNotifications();
    } catch (err) {
      showToast(err.message, "ERROR");
    }
  }

  function bindEvents() {
    $("login-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      $("login-error").classList.add("hidden");
      try {
        const res = await api("/api/auth/login", {
          method: "POST",
          body: {
            username: $("login-username").value.trim(),
            password: $("login-password").value,
          },
        });
        state.user = res.user;
        await initWorkspace();
      } catch (err) {
        $("login-error").textContent = err.message;
        $("login-error").classList.remove("hidden");
      }
    });

    document.querySelectorAll(".quick-login").forEach((btn) => {
      btn.addEventListener("click", () => {
        $("login-username").value = btn.dataset.u;
        $("login-password").value = btn.dataset.p;
        $("login-form").dispatchEvent(new Event("submit"));
      });
    });

    $("btn-theme-toggle").addEventListener("click", () => {
      applyTheme(state.theme === "dark" ? "light" : "dark");
    });

    $("btn-logout").addEventListener("click", async () => {
      await api("/api/auth/logout", { method: "POST" });
      const toastStack = $("live-toast-stack");
      if (toastStack) toastStack.innerHTML = "";
      showLogin();
    });

    $("btn-launch-burp").addEventListener("click", triggerLaunchBurp);

    $("project-select").addEventListener("change", async (e) => {
      await selectProject(Number(e.target.value));
    });

    document.querySelectorAll("#sidebar-nav .nav-item").forEach((btn) => {
      btn.addEventListener("click", () => {
        switchView(btn.dataset.view);
        if (btn.dataset.view === "alerts") loadNotifications();
      });
    });

    // Portfolio KPI clicks
    $("kpi-card-blocked").addEventListener("click", () => {
      state.ticketFilterTab = "ALL";
      state.ticketSevFilter = "CRITICAL";
      $("ticket-sev-filter").value = "CRITICAL";
      switchView("workbench");
      renderWorkbenchView();
    });
    $("kpi-card-crit").addEventListener("click", () => {
      state.ticketFilterTab = "ALL";
      state.ticketSevFilter = "HIGH";
      $("ticket-sev-filter").value = "HIGH";
      switchView("workbench");
      renderWorkbenchView();
    });
    $("kpi-card-triage").addEventListener("click", () => {
      state.ticketFilterTab = "PENDING_ADMIN";
      state.ticketSevFilter = "ALL";
      $("ticket-sev-filter").value = "ALL";
      switchView("workbench");
      renderWorkbenchView();
    });
    $("kpi-card-alerts").addEventListener("click", () => {
      switchView("alerts");
      loadNotifications();
    });
    $("btn-goto-workbench").addEventListener("click", () => switchView("workbench"));

    // Ops Banner
    $("btn-ops-view-all").addEventListener("click", () => {
      state.notifKindFilter = "OPERATIONAL";
      document.querySelectorAll("#notif-kind-tabs .chip-btn").forEach((b) => {
        b.classList.toggle("active", b.dataset.kind === "OPERATIONAL");
      });
      switchView("alerts");
      loadNotifications();
    });
    $("btn-ops-dismiss").addEventListener("click", () => {
      const id = Number($("ops-alert-banner").dataset.alertId || "0");
      if (id) state.dismissedOpsAlertId = id;
      $("ops-alert-banner").classList.add("hidden");
    });

    // Workbench filters & keyboard navigation
    $("ticket-search").addEventListener("input", (e) => {
      state.ticketSearch = e.target.value;
      renderWorkbenchView();
    });
    $("ticket-host-filter").addEventListener("change", (e) => {
      state.ticketHostFilter = e.target.value;
      renderWorkbenchView();
    });
    $("ticket-sev-filter").addEventListener("change", (e) => {
      state.ticketSevFilter = e.target.value;
      renderWorkbenchView();
    });

    document.addEventListener("keydown", (e) => {
      if (state.activeView !== "workbench" || !state.user) return;
      const tag = document.activeElement ? document.activeElement.tagName : "";
      if (["INPUT", "TEXTAREA", "SELECT"].includes(tag)) return;
      if (e.key !== "ArrowDown" && e.key !== "ArrowUp") return;

      const filtered = getFilteredWorkbenchTickets();
      if (filtered.length === 0) return;
      e.preventDefault();
      const idx = filtered.findIndex((t) => t.id === state.selectedTicketId);
      const nextIdx = e.key === "ArrowDown"
        ? Math.min(filtered.length - 1, idx + 1)
        : Math.max(0, idx - 1);
      state.selectedTicketId = filtered[nextIdx].id;
      renderWorkbenchView();
      const row = $("workbench-ticket-list").querySelector(`[data-ticket-id="${state.selectedTicketId}"]`);
      if (row) row.scrollIntoView({ block: "nearest" });
    });

    // Evidence tabs & Copy buttons
    document.querySelectorAll("#insp-evidence-tabs .ev-tab").forEach((btn) => {
      btn.addEventListener("click", () => switchEvidenceTab(btn.dataset.evtab));
    });
    document.querySelectorAll(".btn-copy-text").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const el = $(btn.dataset.target);
        const text = el ? ((el.tagName === "TEXTAREA" || el.tagName === "INPUT") ? el.value : el.textContent) : "";
        await copyText(text);
      });
    });

    $("admin-cvss-score").addEventListener("input", updateAdminCvssPreview);
    $("btn-save-poc").addEventListener("click", () => {
      submitTriageUpdate(
        { steps_to_reproduce: $("insp-steps").value },
        "Đã lưu PoC & Ghi chú."
      );
    });

    // Inline Pentester Action Bar
    $("btn-pentester-send-admin").addEventListener("click", () => {
      const tid = state.selectedTicketId;
      submitTriageUpdate(
        {
          status: "OPEN",
          clear_assignee: true,
          steps_to_reproduce: $("insp-steps").value,
        },
        `Đã gửi Ticket #${tid} lên Admin duyệt.`
      );
    });
    $("btn-pentester-verify-fixed").addEventListener("click", () => {
      const tid = state.selectedTicketId;
      submitTriageUpdate(
        { status: "VERIFIED_FIXED" },
        `Đã xác nhận Ticket #${tid} được vá sạch.`
      );
    });
    $("btn-pentester-reopen").addEventListener("click", () => {
      const tid = state.selectedTicketId;
      submitTriageUpdate(
        { status: "REOPENED" },
        `Đã mở lại Ticket #${tid} (Vẫn còn lỗi).`
      );
    });
    $("btn-pentester-undo").addEventListener("click", () => {
      const tid = state.selectedTicketId;
      submitTriageUpdate(
        {
          status: "NEW_TRIAGE",
          clear_assignee: true,
        },
        `Đã đưa Ticket #${tid} về danh sách Cần lọc.`
      );
    });

    // Inline Admin Action Bar
    $("btn-admin-approve-dev").addEventListener("click", () => {
      const tid = state.selectedTicketId;
      const devId = Number($("admin-dev-assignee").value);
      if (!devId) {
        showToast("Vui lòng chọn Developer để giao xử lý.", "ERROR");
        return;
      }
      const rawCvss = $("admin-cvss-score").value.trim();
      const cvssVal = rawCvss === "" ? NaN : Number(rawCvss);
      if (Number.isNaN(cvssVal) || cvssVal < 0 || cvssVal > 10) {
        showToast("Vui lòng nhập điểm CVSS hợp lệ (0.0 đến 10.0) trước khi giao Dev.", "ERROR");
        $("admin-cvss-score").focus();
        return;
      }
      submitTriageUpdate(
        {
          cvss_score: Math.round(cvssVal * 10) / 10,
          status: "ASSIGNED",
          assignee_user_id: devId,
          steps_to_reproduce: $("insp-steps").value,
        },
        `Đã chấm CVSS ${cvssVal.toFixed(1)} & giao Ticket #${tid} cho Developer.`
      );
    });
    $("btn-admin-defer").addEventListener("click", () => {
      const tid = state.selectedTicketId;
      const rawCvss = $("admin-cvss-score").value.trim();
      const cvssVal = rawCvss === "" ? NaN : Number(rawCvss);
      const payload = {
        status: "DEFERRED",
        clear_assignee: true,
        steps_to_reproduce: $("insp-steps").value,
      };
      if (!Number.isNaN(cvssVal) && cvssVal >= 0 && cvssVal <= 10) {
        payload.cvss_score = Math.round(cvssVal * 10) / 10;
      }
      submitTriageUpdate(payload, `Đã chuyển Ticket #${tid} sang Tạm hoãn.`);
    });
    $("btn-admin-verify-fixed").addEventListener("click", () => {
      const tid = state.selectedTicketId;
      submitTriageUpdate(
        { status: "VERIFIED_FIXED" },
        `Đã xác nhận Ticket #${tid} được vá sạch.`
      );
    });
    $("btn-admin-reopen").addEventListener("click", () => {
      const tid = state.selectedTicketId;
      submitTriageUpdate(
        { status: "REOPENED" },
        `Đã mở lại Ticket #${tid}.`
      );
    });
    $("btn-admin-reopen-closed").addEventListener("click", () => {
      const tid = state.selectedTicketId;
      submitTriageUpdate(
        {
          status: "OPEN",
          clear_assignee: true,
        },
        `Đã đưa Ticket #${tid} về Chờ Admin duyệt.`
      );
    });

    $("btn-dev-mark-fixed").addEventListener("click", async () => {
      if (!state.selectedTicketId) return;
      const tid = state.selectedTicketId;
      try {
        await api(`/api/tickets/${tid}/dev-status`, {
          method: "PATCH",
          body: {
            status: "FIXED_PENDING_RETEST",
            fix_note: "",
          },
        });
        showToast(`Đã báo Ticket #${tid} đã vá.`);
        await loadProjectsAndSelect(state.currentProjectId);
      } catch (err) {
        showToast(err.message, "ERROR");
      }
    });

    // Runs & Raw Clusters
    document.querySelectorAll("#raw-tier-chips .chip-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.querySelectorAll("#raw-tier-chips .chip-btn").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        state.rawTierFilter = btn.dataset.tier;
        renderRawClustersPane();
      });
    });
    $("raw-search").addEventListener("input", (e) => {
      state.rawSearch = e.target.value;
      renderRawClustersPane();
    });
    $("raw-host-filter").addEventListener("change", (e) => {
      state.rawHostFilter = e.target.value;
      renderRawClustersPane();
    });
    document.querySelectorAll("#raw-ev-tabs .ev-tab").forEach((btn) => {
      btn.addEventListener("click", () => switchRawEvTab(btn.dataset.rawtab));
    });
    $("btn-raw-open-ticket").addEventListener("click", () => {
      const tid = Number($("btn-raw-open-ticket").dataset.ticketId || "0");
      if (tid) openTicketInWorkbench(tid);
    });

    // Diff
    $("btn-run-diff").addEventListener("click", runDiff);
    $("btn-swap-diff").addEventListener("click", () => {
      const a = $("diff-run-a").value;
      const b = $("diff-run-b").value;
      $("diff-run-a").value = b;
      $("diff-run-b").value = a;
      runDiff();
    });

    // Alerts & Digest
    document.querySelectorAll("#notif-kind-tabs .chip-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.querySelectorAll("#notif-kind-tabs .chip-btn").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        state.notifKindFilter = btn.dataset.kind;
        renderNotificationsView();
      });
    });

    const markAllRead = async () => {
      try {
        await api("/api/notifications/read-all", { method: "POST" });
        await loadNotifications();
        showToast("Đã đánh dấu toàn bộ thông báo là đã đọc.");
      } catch (err) {
        showToast(err.message, "ERROR");
      }
    };
    $("btn-mark-all-read").addEventListener("click", markAllRead);
    $("btn-feed-mark-read").addEventListener("click", markAllRead);

    $("btn-clear-all-notifs").addEventListener("click", async () => {
      if (state.notifications.length === 0) return;
      if (!window.confirm("Xóa toàn bộ thông báo hiện có?")) return;
      try {
        const qs = state.notifKindFilter && state.notifKindFilter !== "ALL"
          ? `?kind=${encodeURIComponent(state.notifKindFilter)}`
          : "";
        await api(`/api/notifications${qs}`, { method: "DELETE" });
        await loadNotifications();
        showToast("Đã xóa thông báo.");
      } catch (err) {
        showToast(err.message, "ERROR");
      }
    });

    // Settings & Projects
    document.querySelectorAll(".btn-copy").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const el = $(btn.dataset.copy);
        await copyText(el?.value ?? el?.textContent);
      });
    });

    $("btn-rotate-key").addEventListener("click", async () => {
      if (!state.currentProjectId) return;
      try {
        await api(`/api/projects/${state.currentProjectId}/rotate-key`, { method: "POST" });
        showToast("Đã xoay API Key mới cho dự án.");
        await loadProjectsAndSelect(state.currentProjectId);
      } catch (err) {
        showToast(err.message, "ERROR");
      }
    });

    const btnSidebarDel = $("btn-sidebar-delete-project");
    if (btnSidebarDel) {
      btnSidebarDel.addEventListener("click", () => deleteProjectById(state.currentProjectId));
    }

    $("btn-delete-project").addEventListener("click", () => deleteProjectById(state.currentProjectId));

    const openCreateModal = () => $("create-project-modal").classList.remove("hidden");
    $("btn-open-create-project").addEventListener("click", openCreateModal);
    $("btn-sidebar-create-project").addEventListener("click", openCreateModal);
    $("btn-portfolio-create-project").addEventListener("click", openCreateModal);
    $("create-proj-close").addEventListener("click", () => $("create-project-modal").classList.add("hidden"));
    $("create-proj-cancel").addEventListener("click", () => $("create-project-modal").classList.add("hidden"));

    const exportMenu = $("wb-export-menu");
    if (exportMenu) {
      exportMenu.querySelectorAll(".export-item").forEach((link) => {
        link.addEventListener("click", () => { exportMenu.open = false; });
      });
      document.addEventListener("click", (e) => {
        if (exportMenu.open && !exportMenu.contains(e.target)) {
          exportMenu.open = false;
        }
      });
    }

    $("create-project-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        const hosts = $("new-proj-hosts").value.split(",").map((s) => s.trim()).filter(Boolean);
        const res = await api("/api/projects", {
          method: "POST",
          body: {
            slug: $("new-proj-slug").value.trim(),
            name: $("new-proj-name").value.trim(),
            description: "",
            allowed_hosts: hosts,
            default_environment: "Staging",
            default_build_version: "v1.0",
            webhook_url: null,
          },
        });
        e.target.reset();
        $("create-project-modal").classList.add("hidden");
        showToast(`Đã tạo dự án '${res.project.name}' với API Key mới.`);
        await loadProjectsAndSelect(res.project.id);
      } catch (err) {
        showToast(err.message, "ERROR");
      }
    });

    $("edit-project-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      if (!state.currentProjectId) return;
      try {
        const hosts = $("edit-proj-hosts").value.split(",").map((s) => s.trim()).filter(Boolean);
        await api(`/api/projects/${state.currentProjectId}`, {
          method: "PUT",
          body: {
            name: $("edit-proj-name").value.trim(),
            allowed_hosts: hosts,
          },
        });
        showToast("Đã lưu cấu hình dự án.");
        await loadProjectsAndSelect(state.currentProjectId);
      } catch (err) {
        showToast(err.message, "ERROR");
      }
    });

    $("btn-save-members").addEventListener("click", async () => {
      if (!state.currentProjectId) return;
      const checkedIds = Array.from(
        $("members-editor-list").querySelectorAll('input[type="checkbox"]:checked')
      ).map((cb) => Number(cb.value));
      try {
        await api(`/api/projects/${state.currentProjectId}/members`, {
          method: "PUT",
          body: { user_ids: checkedIds },
        });
        showToast("Đã cập nhật danh sách thành viên dự án.");
        await loadProjectsAndSelect(state.currentProjectId);
      } catch (err) {
        showToast(err.message, "ERROR");
      }
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    try {
      const savedTheme = localStorage.getItem("pt_dashboard_theme");
      if (savedTheme === "dark" || savedTheme === "light") {
        applyTheme(savedTheme);
      }
    } catch (_e) {
      applyTheme("light");
    }
    bindEvents();
    bootstrap();
  });
})();

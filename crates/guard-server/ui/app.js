(function () {
  "use strict";

  const PAGE_META = {
    overview: {
      title: "Overview",
      subtitle: "Live family status, active PCs, screen-time budgets, and instant controls",
    },
    approvals: {
      title: "Approval Queue",
      subtitle: "Approve or deny time requests, chore claims, blocked executables, USB drives, and domains",
    },
    alerts: {
      title: "Safety & Alerts",
      subtitle: "Severity-filtered safety events with slang glosses, escalation reasons, and encrypted snapshots",
    },
    policy: {
      title: "Policies & Rules",
      subtitle: "Visual schedule & DNS editor, 1-click OS account binding, rules hot-reload, audit log, and backup/restore",
    },
    agents: {
      title: "Agents",
      subtitle: "Online agent fleet, discovered accounts per PC, tamper/offline history, and signed updates",
    },
    remote: {
      title: "Remote Control",
      subtitle: "Tether-style live desktop streaming, Live Wall monitoring, remote terminal, and file manager",
    },
    settings: {
      title: "Settings",
      subtitle: "Opt-in server auto-start persistence, service status, and runtime configuration",
    },
    "config-editor": {
      title: "Config Editor",
      subtitle: "Edit server TOML & JSON configuration files directly with key-setting highlighting and Save & Restart",
    },
  };

  const state = {
    parent: null,
    activeTab: "overview",
    overview: null,
    approvals: [],
    approvalFilter: "all",
    alerts: [],
    snapshots: [],
    severityFilter: "all",
    kindFilter: "all",
    groupSimilarAlerts: true,
    expandedAlertGroups: new Set(),
    unackedOnly: false,
    policy: null,
    selectedProfileId: null,
    rulesToml: "",
    accounts: [],
    showIgnoredAccounts: false,
    agentAccountsOpen: {},
    machinesData: null,
    updatesData: null,
    agentUpdateStatuses: {},
    remoteMode: "single",
    remoteSelectedMachine: null,
    serverPersistence: null,
    serverRuntime: null,
    serverTls: null,
    configFiles: [],
    activeConfigFileId: "config.toml",
    configDrafts: {},
    configSavedSnapshots: {},
    configJumpLine: null,
    configJumpTimer: null,
    configRestarting: false,
    sessions: [],
    ws: null,
    wsRetryTimer: null,
    wsRetryDelayMs: 1000,
    wsClosedByLogout: false,
  };

  function $(id) {
    return document.getElementById(id);
  }

  function el(tag, attrs, text) {
    const node = document.createElement(tag);
    if (attrs) {
      Object.keys(attrs).forEach((k) => {
        if (k === "className") node.className = attrs[k];
        else if (k === "disabled") node.disabled = Boolean(attrs[k]);
        else if (k === "checked") node.checked = Boolean(attrs[k]);
        else if (k === "value") node.value = attrs[k];
        else node.setAttribute(k, attrs[k]);
      });
    }
    if (text !== undefined && text !== null) {
      node.textContent = String(text);
    }
    return node;
  }

  function showToast(msg) {
    const box = $("toast");
    box.textContent = msg;
    box.classList.remove("hidden");
    clearTimeout(showToast._t);
    showToast._t = setTimeout(() => box.classList.add("hidden"), 4000);
  }

  function formatEpoch(sec) {
    if (!sec) return "—";
    try {
      return new Date(sec * 1000).toLocaleString();
    } catch (_) {
      return String(sec);
    }
  }

  function formatBytes(bytes) {
    if (!bytes && bytes !== 0) return "—";
    if (bytes < 1024) return bytes + " B";
    if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + " KB";
    return (bytes / (1024 * 1024)).toFixed(2) + " MB";
  }

  function normalizeOsFamily(raw) {
    if (!raw) return null;
    const s = String(raw).trim().toLowerCase();
    if (s === "windows" || s === "win") return "windows";
    if (s === "linux") return "linux";
    if (s === "macos" || s === "mac_os" || s === "darwin" || s === "mac") return "macos";
    return null;
  }

  function targetToOsFamily(target) {
    if (!target) return null;
    const s = String(target).trim().toLowerCase();
    if (s.startsWith("windows")) return "windows";
    if (s.startsWith("linux")) return "linux";
    if (s.startsWith("macos") || s.startsWith("darwin")) return "macos";
    return null;
  }

  function formatOsShortLabel(osFamily) {
    const norm = normalizeOsFamily(osFamily);
    if (norm === "windows") return "Windows";
    if (norm === "linux") return "Linux";
    if (norm === "macos") return "macOS";
    return "Unknown OS";
  }

  function createOsBadge(osFamily, arch) {
    const norm = normalizeOsFamily(osFamily);
    if (!norm) {
      return el("span", { className: "badge" }, "OS: —");
    }
    const label = formatOsShortLabel(norm) + (arch ? " · " + String(arch) : "");
    return el("span", { className: "badge os-" + norm, title: label }, label);
  }

  function renderSvgSafe(container, svgMarkup) {
    container.textContent = "";
    if (!svgMarkup) return;
    try {
      const parser = new DOMParser();
      const doc = parser.parseFromString(svgMarkup, "image/svg+xml");
      const svg = doc.documentElement;
      if (svg && svg.nodeName.toLowerCase() === "svg") {
        container.appendChild(document.importNode(svg, true));
      }
    } catch (_) {
      container.textContent = "QR render unavailable";
    }
  }

  async function apiFetch(path, options) {
    const opts = Object.assign({ credentials: "same-origin", headers: {} }, options || {});
    opts.headers = Object.assign(
      { "X-Requested-With": "TetherGuard" },
      opts.body ? { "Content-Type": "application/json" } : {},
      opts.headers
    );
    const resp = await fetch(path, opts);
    if (!resp.ok) {
      let errMsg = "HTTP " + resp.status;
      try {
        const j = await resp.json();
        if (j && j.error) errMsg = j.error;
      } catch (_) {}
      const err = new Error(errMsg);
      err.status = resp.status;
      throw err;
    }
    const ct = resp.headers.get("content-type") || "";
    if (ct.includes("application/json")) {
      return resp.json();
    }
    return resp;
  }

  function setNavBadge(id, count) {
    const b = $(id);
    if (!b) return;
    if (count > 0) {
      b.textContent = String(count);
      b.classList.remove("hidden");
    } else {
      b.classList.add("hidden");
    }
  }

  function switchTab(tabName) {
    const prevTab = state.activeTab;
    state.activeTab = tabName;
    if (prevTab === "remote" && tabName !== "remote") {
      teardownRemoteStreams();
    }
    document.querySelectorAll(".nav-item").forEach((btn) => {
      const active = btn.dataset.tab === tabName;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-selected", active ? "true" : "false");
    });
    document.querySelectorAll(".tab-panel").forEach((panel) => {
      panel.classList.toggle("active", panel.id === "tab-" + tabName);
    });
    const meta = PAGE_META[tabName] || { title: tabName, subtitle: "" };
    $("page-title").textContent = meta.title;
    $("page-subtitle").textContent = meta.subtitle;

    if (tabName === "overview") loadOverview().catch(reportErr);
    if (tabName === "approvals") loadApprovals().catch(reportErr);
    if (tabName === "alerts") loadAlertsAndSnapshots().catch(reportErr);
    if (tabName === "policy") loadPolicyTab().catch(reportErr);
    if (tabName === "agents") loadAgentsTab().catch(reportErr);
    if (tabName === "remote") loadRemoteTab().catch(reportErr);
    if (tabName === "settings") loadSettingsTab().catch(reportErr);
    if (tabName === "config-editor") loadConfigEditorTab(false).catch(reportErr);
  }

  function reportErr(err) {
    showToast("Error: " + (err && err.message ? err.message : String(err)));
  }

  // -------------------------------------------------------------------------
  // Auth Gate & Live WebSocket Transport
  // -------------------------------------------------------------------------

  function showAuthGate(setupRequired, setupTokenRequired) {
    closeWebSocket(true);
    $("app-shell").classList.add("hidden");
    $("auth-gate").classList.remove("hidden");
    $("setup-mfa-result").classList.add("hidden");
    $("setup-form").classList.toggle("hidden", !setupRequired);
    $("login-form").classList.toggle("hidden", setupRequired);
    const tokWrap = $("setup-token-wrap");
    if (tokWrap) {
      tokWrap.classList.toggle("hidden", !(setupRequired && setupTokenRequired));
    }
  }

  async function enterDashboard() {
    $("auth-gate").classList.add("hidden");
    $("app-shell").classList.remove("hidden");
    const me = await apiFetch("/api/v1/auth/me");
    state.parent = me;
    $("current-parent-label").textContent = me.display_name + " (" + me.id + ")";
    state.wsClosedByLogout = false;
    await refreshAll();
    connectWebSocket();
  }

  function closeWebSocket(byLogout) {
    state.wsClosedByLogout = Boolean(byLogout);
    if (state.wsRetryTimer) {
      clearTimeout(state.wsRetryTimer);
      state.wsRetryTimer = null;
    }
    if (state.ws) {
      try {
        state.ws.close();
      } catch (_) {}
      state.ws = null;
    }
  }

  function connectWebSocket() {
    closeWebSocket(false);
    const pill = $("live-status");
    const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
    const wsUrl = proto + "//" + window.location.host + "/api/v1/ws";
    let ws;
    try {
      ws = new WebSocket(wsUrl);
    } catch (_) {
      pill.textContent = "Offline";
      pill.classList.remove("online");
      pill.classList.add("offline");
      return;
    }
    state.ws = ws;

    ws.onopen = function () {
      state.wsRetryDelayMs = 1000;
      pill.textContent = "Live Connected";
      pill.classList.remove("offline");
      pill.classList.add("online");
    };

    ws.onmessage = function (ev) {
      try {
        const data = JSON.parse(ev.data);
        handleServerEvent(data);
      } catch (_) {}
    };

    ws.onclose = function () {
      pill.textContent = state.wsClosedByLogout ? "Signed Out" : "Reconnecting...";
      pill.classList.remove("online");
      pill.classList.add("offline");
      if (!state.wsClosedByLogout) {
        const delay = state.wsRetryDelayMs;
        state.wsRetryDelayMs = Math.min(state.wsRetryDelayMs * 2, 15000);
        state.wsRetryTimer = setTimeout(connectWebSocket, delay);
      }
    };

    ws.onerror = function () {
      pill.textContent = "Reconnecting...";
      pill.classList.remove("online");
      pill.classList.add("offline");
    };
  }

  function handleServerEvent(ev) {
    if (!ev || !ev.type) return;
    if (ev.type === "alert_raised") {
      showToast("[" + ev.severity + "] " + ev.event_kind + ": " + ev.summary);
      loadOverview().catch(() => {});
      loadApprovals().catch(() => {});
      loadAlertsAndSnapshots().catch(() => {});
      if (ev.event_kind === "TamperDetected" || ev.event_kind === "ClientOffline") {
        loadAgentsTab().catch(() => {});
      }
    } else if (ev.type === "kid_telemetry_updated") {
      loadOverview().catch(() => {});
    } else if (ev.type === "approval_resolved") {
      loadOverview().catch(() => {});
      loadApprovals().catch(() => {});
      loadAlertsAndSnapshots().catch(() => {});
      loadAudit().catch(() => {});
    } else if (ev.type === "snapshot_stored") {
      loadAlertsAndSnapshots().catch(() => {});
      loadOverview().catch(() => {});
    } else if (ev.type === "machine_status_changed") {
      loadOverview().catch(() => {});
      loadAgentsTab().catch(() => {});
      if (state.activeTab === "remote") {
        loadRemoteTab().catch(() => {});
      }
    } else if (ev.type === "agent_update_status") {
      if (ev.machine_id) {
        state.agentUpdateStatuses[ev.machine_id] = ev;
      }
      if (ev.stage === "failed" || ev.stage === "completed" || ev.stage === "restarting") {
        showToast((ev.machine_id || "Agent") + " update (" + ev.stage + "): " + (ev.detail || ""));
      }
      renderAgentsList();
      renderUpdates();
      loadAudit().catch(() => {});
    } else if (ev.type === "lockdown_status_updated") {
      showToast((ev.machine_id || "Machine") + " lockdown (" + (ev.action || "run") + "): " + (ev.summary || "done"));
      loadAgentsTab().catch(() => {});
      loadAudit().catch(() => {});
    } else if (ev.type === "policy_updated") {
      loadOverview().catch(() => {});
      loadPolicyAndRules().catch(() => {});
    } else if (ev.type === "rules_updated") {
      loadPolicyAndRules().catch(() => {});
    } else if (ev.type === "account_discovered") {
      loadOverview().catch(() => {});
      loadAccounts().catch(() => {});
      loadAgentsTab().catch(() => {});
    } else if (ev.type === "audit_entry_added") {
      loadAudit().catch(() => {});
    }
  }

  async function refreshAll() {
    await Promise.all([
      loadOverview(),
      loadApprovals(),
      loadAlertsAndSnapshots(),
      loadPolicyTab(),
      loadAgentsTab(),
      loadSettingsTab().catch(() => {}),
    ]);
  }

  // -------------------------------------------------------------------------
  // VIEW 1: OVERVIEW
  // -------------------------------------------------------------------------

  async function loadOverview() {
    const data = await apiFetch("/api/v1/overview");
    state.overview = data;

    const onlineCount = (data.machines || []).filter((m) => m.online).length;
    $("policy-rev-badge").textContent = "rev: " + (data.policy_revision_id || "—");
    $("kpi-machines").textContent = onlineCount + " / " + (data.machines || []).length;
    $("kpi-profiles").textContent = String((data.profiles || []).length);
    $("kpi-approvals").textContent = String(data.pending_approvals_count || 0);
    $("kpi-alerts").textContent = String(data.unacked_alerts_count || 0);
    $("kpi-unassigned").textContent = String(data.unassigned_accounts_count || 0);
    $("kpi-audit").textContent = data.audit_chain_valid ? "Verified" : "TAMPERED";

    setNavBadge("nav-approvals-badge", data.pending_approvals_count || 0);
    setNavBadge("nav-alerts-badge", data.unacked_alerts_count || 0);
    setNavBadge("nav-unassigned-badge", data.unassigned_accounts_count || 0);
    setNavBadge("nav-remote-badge", onlineCount);

    renderKidsGrid(data);
    loadWeeklyDigest().catch(() => {});
  }

  async function loadWeeklyDigest() {
    const grid = $("weekly-digest-grid");
    if (!grid) return;
    const res = await apiFetch("/api/v1/digest/weekly?days=7");
    const d = res && res.digest;
    if (!d) return;
    const rangeEl = $("weekly-digest-range");
    if (rangeEl) {
      rangeEl.textContent =
        d.start_date +
        " to " +
        d.end_date +
        " — Household Total: " +
        Math.floor(d.household_total_screen_minutes / 60) +
        "h " +
        (d.household_total_screen_minutes % 60) +
        "m";
    }
    grid.textContent = "";
    if (!d.kids || d.kids.length === 0) {
      grid.appendChild(el("div", { className: "muted" }, "No kid profiles to summarize yet."));
      return;
    }
    d.kids.forEach((k) => {
      const card = el("div", { className: "kid-card" });
      const head = el("div", { className: "row-between" });
      head.appendChild(el("strong", null, k.display_name));
      head.appendChild(
        el(
          "span",
          { className: "badge" + (k.trust_mode ? " sev-low" : "") },
          k.trust_mode ? "Trust Mode" : k.daily_average_minutes + "m/day avg"
        )
      );
      card.appendChild(head);

      const totalHrs = Math.floor(k.total_screen_minutes / 60);
      const totalRem = k.total_screen_minutes % 60;
      const bankSign = k.time_bank_delta >= 0 ? "+" : "";
      card.appendChild(
        el(
          "div",
          { className: "muted" },
          "7-Day Screen Time: " +
            totalHrs +
            "h " +
            totalRem +
            "m · Time Bank: " +
            k.end_bank_minutes +
            "m (" +
            bankSign +
            k.time_bank_delta +
            "m)"
        )
      );

      const appsText =
        k.top_apps && k.top_apps.length > 0
          ? k.top_apps
              .slice(0, 3)
              .map((a) => a.app_name + " (" + a.minutes + "m)")
              .join(", ")
          : "None recorded";
      card.appendChild(el("div", { className: "muted" }, "Top Apps: " + appsText));

      const domsText =
        k.top_blocked_domains && k.top_blocked_domains.length > 0
          ? k.top_blocked_domains
              .slice(0, 3)
              .map((x) => x.domain + " (" + x.count + "x)")
              .join(", ")
          : "None";
      card.appendChild(el("div", { className: "muted" }, "Top Blocked: " + domsText));
      grid.appendChild(card);
    });
  }

  async function dispatchWeeklyDigestNow() {
    try {
      const res = await apiFetch("/api/v1/digest/weekly/dispatch", {
        method: "POST",
        body: JSON.stringify({ days: 7 }),
      });
      if (res && res.dispatched) {
        showToast("Weekly Family Digest generated & dispatched");
        await loadWeeklyDigest();
      }
    } catch (err) {
      showToast(err.message || "Failed to dispatch weekly digest", true);
    }
  }

  function renderKidsGrid(data) {
    const grid = $("kids-grid");
    grid.textContent = "";
    const profiles = data.profiles || [];
    const liveByProfile = data.kid_live_status || {};
    const machineById = {};
    (data.machines || []).forEach((m) => {
      machineById[m.machine_id] = m;
    });

    if (profiles.length === 0) {
      grid.appendChild(el("div", { className: "muted" }, "No kid profiles configured in policy.json yet."));
      return;
    }

    profiles.forEach((p) => {
      const live = liveByProfile[p.profile_id] || {};
      const isOnline = Boolean(live.online);
      const card = el("div", { className: "kid-card" + (isOnline ? " online" : "") });

      // Header row: name + badges
      const head = el("div", { className: "row-between" });
      const titleWrap = el("div", { className: "inline-cluster" });
      titleWrap.appendChild(el("strong", null, p.display_name));
      titleWrap.appendChild(el("span", { className: "muted" }, "(" + p.profile_id + ")"));
      head.appendChild(titleWrap);

      const badgeRow = el("div", { className: "inline-cluster" });
      badgeRow.appendChild(
        el("span", { className: "status-pill " + (isOnline ? "online" : "offline") }, isOnline ? "Active" : "Offline")
      );
      if (live.is_locked) {
        badgeRow.appendChild(el("span", { className: "badge sev-critical" }, "Locked"));
      }
      if (p.trust_mode) {
        badgeRow.appendChild(el("span", { className: "badge purple" }, "Trust Mode"));
      }
      if (p.holiday_override_active) {
        badgeRow.appendChild(el("span", { className: "badge info" }, "Holiday"));
      }
      if (live.homework_mode_active || (p.homework_mode && p.homework_mode.enabled_manual)) {
        badgeRow.appendChild(el("span", { className: "badge warn" }, "Homework"));
      }
      head.appendChild(badgeRow);
      card.appendChild(head);

      // Metrics grid
      const metrics = el("div", { className: "kid-metrics" });

      const activePcs = Array.isArray(live.active_pcs) ? live.active_pcs : [];
      const boundPcs = Array.isArray(live.bound_pcs) ? live.bound_pcs : [];
      const cPc = el("div", { className: "metric-cell" });
      cPc.appendChild(el("span", { className: "metric-label" }, "Active PC(s)"));
      const pcWrap = el("div", { className: "inline-cluster" });
      const shownPcs = activePcs.length > 0 ? activePcs : boundPcs;
      if (shownPcs.length === 0) {
        pcWrap.appendChild(el("span", { className: "metric-val" }, "No bound PC yet"));
      } else {
        if (activePcs.length === 0) {
          pcWrap.appendChild(el("span", { className: "muted" }, "Offline:"));
        }
        shownPcs.forEach((mid) => {
          const m = machineById[mid];
          pcWrap.appendChild(el("span", { className: "metric-val" }, mid));
          if (m && m.os_family) {
            pcWrap.appendChild(createOsBadge(m.os_family, m.arch));
          }
        });
      }
      cPc.appendChild(pcWrap);
      metrics.appendChild(cPc);

      const bankCfg = (p.budgets && p.budgets.time_bank) || {};
      let budgetText;
      if (live.remaining_minutes !== null && live.remaining_minutes !== undefined) {
        const bankVal = live.time_bank_minutes !== null && live.time_bank_minutes !== undefined ? live.time_bank_minutes : 0;
        budgetText = live.remaining_minutes + "m left · Bank " + bankVal + "m";
      } else {
        budgetText =
          "WD " +
          (p.budgets ? p.budgets.weekday_minutes : 0) +
          "m / WE " +
          (p.budgets ? p.budgets.weekend_minutes : 0) +
          "m" +
          (bankCfg.enabled ? " · Bank max " + bankCfg.max_bank_minutes + "m" : "");
      }
      const cBudget = el("div", { className: "metric-cell" });
      cBudget.appendChild(el("span", { className: "metric-label" }, "Remaining Budget + Time Bank"));
      cBudget.appendChild(el("span", { className: "metric-val" }, budgetText));
      metrics.appendChild(cBudget);

      const cApp = el("div", { className: "metric-cell" });
      cApp.appendChild(el("span", { className: "metric-label" }, "Active App"));
      cApp.appendChild(el("span", { className: "metric-val" }, live.active_app || (isOnline ? "Desktop / Idle" : "—")));
      metrics.appendChild(cApp);

      const hw = p.hardware_controls || {};
      const micText = live.mic_active
        ? "Mic: Active"
        : live.curfew_active && hw.mic_curfew_disable
        ? "Mic: Curfew Off"
        : "Mic: Idle";
      const camText = live.cam_active
        ? "Cam: Active"
        : live.curfew_active && hw.webcam_curfew_disable
        ? "Cam: Curfew Off"
        : "Cam: Idle";
      const cHw = el("div", { className: "metric-cell" });
      cHw.appendChild(el("span", { className: "metric-label" }, "Mic / Cam Status"));
      cHw.appendChild(el("span", { className: "metric-val" }, micText + " · " + camText));
      metrics.appendChild(cHw);

      card.appendChild(metrics);

      // Instant Actions Bar (all routed via unified POST /api/v1/kids/{id}/actions)
      const actions = el("div", { className: "kid-actions" });

      const btnLock = el("button", { type: "button", className: "btn btn-danger btn-sm" }, "Lock");
      btnLock.onclick = () =>
        runKidAction(p.profile_id, { action: "lock", reason: "Parent instant lock from Web UI" });
      actions.appendChild(btnLock);

      const btnBonus = el("button", { type: "button", className: "btn btn-success btn-sm" }, "+30m");
      btnBonus.onclick = () => runKidAction(p.profile_id, { action: "grant_bonus", minutes: 30 });
      actions.appendChild(btnBonus);

      const nextHw = !(p.homework_mode && p.homework_mode.enabled_manual);
      const btnHw = el(
        "button",
        { type: "button", className: "btn " + (nextHw ? "btn-primary" : "btn-warn") + " btn-sm" },
        nextHw ? "Homework: ON" : "Homework: OFF"
      );
      btnHw.onclick = () => runKidAction(p.profile_id, { action: "toggle_homework", enabled: nextHw });
      actions.appendChild(btnHw);

      const btnInstall = el("button", { type: "button", className: "btn btn-secondary btn-sm" }, "Install Mode");
      const defaultMachine = activePcs[0] || boundPcs[0] || ((data.machines && data.machines[0] && data.machines[0].machine_id) || "");
      btnInstall.onclick = () => openInstallModal(p.profile_id, p.display_name, defaultMachine);
      actions.appendChild(btnInstall);

      const nextHoliday = !p.holiday_override_active;
      const btnHol = el(
        "button",
        { type: "button", className: "btn btn-ghost btn-sm" },
        nextHoliday ? "Holiday: ON" : "Holiday: OFF"
      );
      btnHol.onclick = () => runKidAction(p.profile_id, { action: "toggle_holiday", enabled: nextHoliday });
      actions.appendChild(btnHol);

      const nextTrust = !p.trust_mode;
      const btnTrust = el(
        "button",
        { type: "button", className: "btn btn-ghost btn-sm" },
        nextTrust ? "Trust: ON" : "Trust: OFF"
      );
      btnTrust.onclick = () => runKidAction(p.profile_id, { action: "toggle_trust_mode", enabled: nextTrust });
      actions.appendChild(btnTrust);

      card.appendChild(actions);
      grid.appendChild(card);
    });
  }

  async function runKidAction(profileId, body) {
    try {
      const res = await apiFetch("/api/v1/kids/" + encodeURIComponent(profileId) + "/actions", {
        method: "POST",
        body: JSON.stringify(body),
      });
      const count = Array.isArray(res.delivered_machines) ? res.delivered_machines.length : 0;
      showToast("Action '" + body.action + "' applied to " + profileId + " (" + count + " online PC)");
      await Promise.all([loadOverview(), loadPolicyAndRules(), loadAudit()]);
    } catch (err) {
      reportErr(err);
    }
  }

  function openInstallModal(profileId, displayName, defaultMachine) {
    $("allow-profile").value = profileId;
    $("allow-profile-label").textContent = "Issuing signed Ed25519 AllowInstalls token for " + displayName + " (" + profileId + ")";
    $("allow-machine").value = defaultMachine || "";
    $("allow-sha256").value = "";
    $("allow-token-output").classList.add("hidden");
    $("allow-token-output").textContent = "";
    $("install-modal").classList.remove("hidden");
  }

  // -------------------------------------------------------------------------
  // VIEW 2: APPROVAL QUEUE
  // -------------------------------------------------------------------------

  async function loadApprovals() {
    const data = await apiFetch("/api/v1/approvals?limit=150");
    state.approvals = data.approvals || [];
    setNavBadge("nav-approvals-badge", state.approvals.length);
    $("kpi-approvals").textContent = String(state.approvals.length);
    renderApprovals();
  }

  function approvalKindLabel(kind) {
    switch (kind) {
      case "BonusRequested":
        return "Kid Time Request";
      case "ChoreSubmitted":
        return "Chore Claim";
      case "InstallBlocked":
        return "Blocked Executable";
      case "UsbBlocked":
        return "Blocked USB Drive";
      case "DnsBlocked":
        return "Blocked Domain";
      default:
        return kind;
    }
  }

  function renderApprovals() {
    const list = $("approvals-list");
    list.textContent = "";
    const filtered = state.approvals.filter((item) => {
      return state.approvalFilter === "all" || item.event_kind === state.approvalFilter;
    });

    if (filtered.length === 0) {
      list.appendChild(
        el("div", { className: "muted" }, "No pending approval requests in this category.")
      );
      return;
    }

    filtered.forEach((item) => {
      const card = el("div", { className: "approval-card" });

      const head = el("div", { className: "row-between" });
      const left = el("div", { className: "inline-cluster" });
      left.appendChild(el("span", { className: "badge info" }, approvalKindLabel(item.event_kind)));
      left.appendChild(el("strong", null, item.profile_id || "Unassigned"));
      left.appendChild(el("span", { className: "muted" }, "on " + item.machine_id));
      head.appendChild(left);
      head.appendChild(el("span", { className: "muted" }, formatEpoch(item.created_at)));
      card.appendChild(head);

      // Kind-specific metadata
      const details = el("div", { className: "stack" });
      let minsInput = null;
      let permCheck = null;

      if (item.event_kind === "BonusRequested") {
        details.appendChild(
          el("div", null, "Reason: " + (item.reason || "Kid requested extra screen time"))
        );
        const row = el("label", { className: "inline-cluster" });
        row.appendChild(el("span", { className: "muted" }, "Minutes to grant:"));
        minsInput = el("input", {
          type: "number",
          min: "1",
          max: "480",
          value: String(item.requested_minutes || 30),
        });
        row.appendChild(minsInput);
        details.appendChild(row);
      } else if (item.event_kind === "ChoreSubmitted") {
        details.appendChild(
          el(
            "div",
            null,
            "Chore: " + (item.chore_label || item.chore_id || "Completed chore") + " (ID: " + (item.chore_id || "—") + ")"
          )
        );
        const row = el("label", { className: "inline-cluster" });
        row.appendChild(el("span", { className: "muted" }, "Reward minutes:"));
        minsInput = el("input", {
          type: "number",
          min: "1",
          max: "480",
          value: String(item.reward_minutes || 20),
        });
        row.appendChild(minsInput);
        details.appendChild(row);
      } else if (item.event_kind === "InstallBlocked") {
        if (item.file_name) {
          const sizeLabel =
            typeof item.file_size_bytes === "number" && item.file_size_bytes > 0
              ? " (" + (item.file_size_bytes >= 1048576
                  ? (item.file_size_bytes / 1048576).toFixed(1) + " MB"
                  : Math.max(1, Math.round(item.file_size_bytes / 1024)) + " KB") + ")"
              : "";
          details.appendChild(el("div", null, "File: " + item.file_name + sizeLabel));
        }
        details.appendChild(el("div", { className: "mono-inline" }, "Path: " + (item.exe_path || "Unknown")));
        details.appendChild(
          el("div", { className: "muted" }, "Publisher: " + (item.verified_publisher || "Unsigned / Unverified"))
        );
        details.appendChild(el("div", { className: "mono-inline muted" }, "SHA-256: " + (item.sha256 || "Unavailable")));
        if (item.reason) details.appendChild(el("div", { className: "muted" }, "Reason: " + item.reason));
        const permLabel = el("label", { className: "checkbox-row compact" });
        permCheck = el("input", { type: "checkbox" });
        permLabel.appendChild(permCheck);
        permLabel.appendChild(el("span", null, "Also add SHA-256 / path to permanent profile install whitelist"));
        details.appendChild(permLabel);
      } else if (item.event_kind === "UsbBlocked") {
        details.appendChild(el("div", null, "Drive: " + (item.usb_label || "USB Storage Device")));
        details.appendChild(el("div", { className: "mono-inline muted" }, "Hardware ID: " + (item.usb_hardware_id || "—")));
        details.appendChild(el("div", { className: "mono-inline" }, "Serial Number: " + (item.usb_serial || "—")));
      } else if (item.event_kind === "DnsBlocked") {
        details.appendChild(el("div", { className: "mono-inline" }, "Domain: " + (item.domain || "—")));
        if (item.reason) details.appendChild(el("div", { className: "muted" }, "Rule / Reason: " + item.reason));
      }
      card.appendChild(details);

      const actionRow = el("div", { className: "kid-actions" });
      const approveLabel =
        item.event_kind === "InstallBlocked"
          ? item.sha256
            ? "Approve This File (SHA-256)"
            : "Approve (30m Allow)"
          : item.event_kind === "UsbBlocked"
          ? "Approve & Whitelist USB"
          : item.event_kind === "DnsBlocked"
          ? "Approve & Allow Domain"
          : "Approve";
      const btnApprove = el("button", { type: "button", className: "btn btn-success btn-sm" }, approveLabel);
      btnApprove.onclick = () =>
        resolveApproval(item.id, {
          decision: "approve",
          minutes: minsInput ? Number(minsInput.value) || undefined : undefined,
          permanent_whitelist: permCheck ? permCheck.checked : false,
        });

      const btnDeny = el("button", { type: "button", className: "btn btn-danger btn-sm" }, "Deny");
      btnDeny.onclick = () => resolveApproval(item.id, { decision: "deny" });

      actionRow.appendChild(btnApprove);
      actionRow.appendChild(btnDeny);
      card.appendChild(actionRow);
      list.appendChild(card);
    });
  }

  async function resolveApproval(id, payload) {
    try {
      const res = await apiFetch("/api/v1/approvals/" + encodeURIComponent(id) + "/resolve", {
        method: "POST",
        body: JSON.stringify(payload),
      });
      showToast(
        (res.decision === "approve" ? "Approved " : "Denied ") + res.event_kind + " (#" + id + ")"
      );
      await Promise.all([loadApprovals(), loadOverview(), loadPolicyAndRules(), loadAlertsAndSnapshots(), loadAudit()]);
    } catch (err) {
      reportErr(err);
    }
  }

  // -------------------------------------------------------------------------
  // VIEW 3: SAFETY & ALERTS + ENCRYPTED SNAPSHOTS
  // -------------------------------------------------------------------------

  async function loadAlertsAndSnapshots() {
    const [alertsData, snapsData] = await Promise.all([
      apiFetch("/api/v1/alerts?limit=200"),
      apiFetch("/api/v1/snapshots"),
    ]);
    state.alerts = alertsData.alerts || [];
    state.snapshots = snapsData.snapshots || [];
    renderAlerts();
    renderSnapshots();
    renderTamperHistory();
  }

  function extractAlertExeInfo(a) {
    const p = (a && a.payload_json) || {};
    const appPath = String(p.exe_path || p.file_path || "").trim();
    const appName = String(
      p.app_name ||
        p.file_name ||
        (appPath ? appPath.split(/[\\/]/).filter(Boolean).pop() || "" : "")
    ).trim();
    const sha256 = String(p.sha256 || p.file_sha256 || "").trim();
    return { appPath, appName, sha256 };
  }

  function alertSummaryText(a) {
    const p = (a && a.payload_json) || {};
    return (
      p.summary ||
      p.reason ||
      p.message ||
      (p.matched_term ? 'Matched term: "' + p.matched_term + '" (' + (p.category || "rule") + ")" : null) ||
      (p.domain ? "Domain: " + p.domain : null) ||
      (p.exe_path ? "Executable: " + p.exe_path : null) ||
      JSON.stringify(p)
    );
  }

  function alertGroupKey(a) {
    const p = (a && a.payload_json) || {};
    const { appPath, appName } = extractAlertExeInfo(a);
    const target = (
      appPath ||
      appName ||
      p.domain ||
      p.serial_number ||
      p.serial ||
      p.hardware_id ||
      p.matched_term ||
      p.reason ||
      p.summary ||
      ""
    )
      .toString()
      .trim()
      .replace(/\\/g, "/")
      .toLowerCase();
    return [
      a.event_kind || "",
      a.machine_id || "",
      a.profile_id || "",
      String(a.severity || "").toLowerCase(),
      a.rule_id || "",
      target,
    ].join("|");
  }

  function isExeApprovableAlert(a) {
    if (!a) return false;
    if (a.event_kind !== "AppBlocked" && a.event_kind !== "AppSoftWarn" && a.event_kind !== "InstallBlocked") {
      return false;
    }
    const { appPath, appName } = extractAlertExeInfo(a);
    return Boolean(appPath || appName);
  }

  function openApproveExeModal(alertRec, matchingCount) {
    const { appPath, appName, sha256 } = extractAlertExeInfo(alertRec);
    $("approve-exe-alert-id").value = String(alertRec.id);
    $("approve-exe-name").textContent = appName || appPath || "Executable";
    $("approve-exe-path").textContent = appPath || "(path unavailable — will match by filename)";
    const shaEl = $("approve-exe-sha");
    if (sha256) {
      shaEl.textContent = "SHA-256: " + sha256;
      shaEl.classList.remove("hidden");
    } else {
      shaEl.textContent = "";
      shaEl.classList.add("hidden");
    }
    const profileLabel = alertRec.profile_id || "System";
    $("approve-exe-meta").textContent =
      "Source: " + alertRec.event_kind + " · Profile: " + profileLabel + " · Machine: " + alertRec.machine_id;

    const scopeSel = $("approve-exe-scope");
    if (alertRec.profile_id) {
      scopeSel.options[0].textContent = "This Kid Profile (" + alertRec.profile_id + ")";
      scopeSel.options[0].disabled = false;
      scopeSel.value = "profile";
    } else {
      scopeSel.options[0].textContent = "This Kid Profile (none associated)";
      scopeSel.options[0].disabled = true;
      scopeSel.value = "global";
    }

    const matchSel = $("approve-exe-match");
    matchSel.options[0].disabled = !appPath;
    matchSel.value = appPath ? "exact_path" : "basename";
    $("approve-exe-homework").checked = true;
    $("approve-exe-ack-all").checked = true;
    $("approve-exe-ack-label").textContent =
      matchingCount > 1
        ? "Dismiss all " + matchingCount + " matching alerts"
        : "Dismiss matching alerts";
    $("approve-exe-modal").classList.remove("hidden");
  }

  async function exportAlertsLog(format) {
    try {
      const qs = new URLSearchParams();
      qs.set("format", format);
      if (state.severityFilter && state.severityFilter !== "all") qs.set("severity", state.severityFilter);
      if (state.kindFilter && state.kindFilter !== "all") qs.set("kind", state.kindFilter);
      if (state.unackedOnly) qs.set("unacked_only", "true");
      qs.set("limit", "5000");

      const resp = await fetch("/api/v1/alerts/export?" + qs.toString(), {
        credentials: "same-origin",
        headers: { "X-Requested-With": "TetherGuard" },
      });
      if (!resp.ok) {
        let msg = "Export failed (HTTP " + resp.status + ")";
        try {
          const j = await resp.json();
          if (j && j.error) msg = j.error;
        } catch (_) {}
        throw new Error(msg);
      }
      const blob = await resp.blob();
      const cd = resp.headers.get("content-disposition") || "";
      const m = cd.match(/filename="([^"]+)"/i);
      const filename = m ? m[1] : "tetherguard-alerts." + format;
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 5000);
      showToast("Exported alerts log (" + filename + ")");
      loadAudit().catch(() => {});
    } catch (err) {
      reportErr(err);
    }
  }

  function renderAlerts() {
    const list = $("alerts-list");
    list.textContent = "";

    const snapById = {};
    state.snapshots.forEach((s) => {
      snapById[s.alert_id] = s;
    });

    const filtered = state.alerts.filter((a) => {
      if (state.severityFilter !== "all" && String(a.severity).toLowerCase() !== state.severityFilter) {
        return false;
      }
      if (state.kindFilter !== "all" && a.event_kind !== state.kindFilter) {
        return false;
      }
      if (state.unackedOnly && a.acknowledged) {
        return false;
      }
      return true;
    });

    if (filtered.length === 0) {
      list.appendChild(el("div", { className: "muted" }, "No alerts match the current filters."));
      return;
    }

    const isAdmin = Boolean(state.parent && state.parent.role === "admin");

    // Build groups (preserving latest-first order) or 1-element groups when flat mode is selected.
    const groups = [];
    if (state.groupSimilarAlerts) {
      const byKey = new Map();
      filtered.forEach((a) => {
        const key = alertGroupKey(a);
        let grp = byKey.get(key);
        if (!grp) {
          grp = { key, items: [] };
          byKey.set(key, grp);
          groups.push(grp);
        }
        grp.items.push(a);
      });
    } else {
      filtered.forEach((a) => {
        groups.push({ key: "single:" + a.id, items: [a] });
      });
    }

    groups.forEach((grp) => {
      const latest = grp.items[0];
      const oldest = grp.items[grp.items.length - 1];
      const count = grp.items.length;
      const unackedItems = grp.items.filter((x) => !x.acknowledged);
      const allAcked = unackedItems.length === 0;
      const p = latest.payload_json || {};
      const { appPath, appName } = extractAlertExeInfo(latest);

      const card = el("div", { className: "alert-card" + (allAcked ? " acked" : "") });

      const head = el("div", { className: "row-between" });
      const left = el("div", { className: "inline-cluster" });
      left.appendChild(el("span", { className: "badge sev-" + String(latest.severity).toLowerCase() }, latest.severity));
      left.appendChild(el("span", { className: "badge" }, latest.event_kind));
      if (latest.rule_id) left.appendChild(el("span", { className: "badge info" }, latest.rule_id));
      if (count > 1) {
        left.appendChild(el("span", { className: "badge alert-count-badge" }, count + "×"));
        if (unackedItems.length > 0 && unackedItems.length < count) {
          left.appendChild(el("span", { className: "badge warn" }, unackedItems.length + " unacked"));
        }
      }
      left.appendChild(el("strong", null, latest.profile_id || "System"));
      left.appendChild(el("span", { className: "muted" }, "on " + latest.machine_id));
      head.appendChild(left);

      const timeText =
        count > 1
          ? "Latest #" + latest.id + " · " + formatEpoch(latest.created_at) + " (since " + formatEpoch(oldest.created_at) + ")"
          : "#" + latest.id + " · " + formatEpoch(latest.created_at);
      head.appendChild(el("span", { className: "muted" }, timeText));
      card.appendChild(head);

      card.appendChild(el("div", null, alertSummaryText(latest)));

      if (appName) {
        const appDetail =
          appPath && appPath !== appName
            ? "App: " + appName + " · " + appPath
            : "App: " + appName;
        card.appendChild(el("div", { className: "muted mono-inline" }, appDetail));
      }

      if (p.gloss) {
        card.appendChild(
          el("div", { className: "gloss-callout" }, "Slang / Emoji Gloss: " + p.gloss)
        );
      }

      if (p.escalated) {
        const baseSev = p.base_severity || "Low";
        const effSev = p.effective_severity || latest.severity;
        const scorePart = p.window_score !== undefined ? " (sliding-window score: " + p.window_score + ")" : "";
        card.appendChild(
          el(
            "div",
            { className: "escalation-callout" },
            "Escalated: " + baseSev + " -> " + effSev + scorePart
          )
        );
      }

      const foot = el("div", { className: "row-between" });
      const actRow = el("div", { className: "kid-actions" });

      const firstSnapItem = grp.items.find((x) => x.alert_id && snapById[x.alert_id]);
      if (firstSnapItem) {
        const viewSnapBtn = el("button", { type: "button", className: "btn btn-primary btn-sm" }, "View Triggered Snapshot");
        viewSnapBtn.onclick = () => openSnapshotLightbox(snapById[firstSnapItem.alert_id]);
        actRow.appendChild(viewSnapBtn);
      }

      if (isAdmin && isExeApprovableAlert(latest)) {
        const approveExeBtn = el(
          "button",
          { type: "button", className: "btn btn-success btn-sm" },
          "Permanently Approve Exe"
        );
        approveExeBtn.onclick = () => openApproveExeModal(latest, unackedItems.length);
        actRow.appendChild(approveExeBtn);
      }

      if (unackedItems.length > 0) {
        const ackLabel =
          unackedItems.length > 1
            ? "Dismiss All (" + unackedItems.length + ")"
            : "Dismiss / Acknowledge";
        const ackBtn = el("button", { type: "button", className: "btn btn-secondary btn-sm" }, ackLabel);
        ackBtn.onclick = async () => {
          try {
            if (unackedItems.length === 1) {
              await apiFetch("/api/v1/alerts/" + unackedItems[0].id + "/ack", { method: "POST" });
              showToast("Alert #" + unackedItems[0].id + " dismissed");
            } else {
              const ids = unackedItems.map((x) => x.id);
              const res = await apiFetch("/api/v1/alerts/ack-batch", {
                method: "POST",
                body: JSON.stringify({ ids }),
              });
              showToast("Dismissed " + (res.acknowledged_count || ids.length) + " grouped alert(s)");
            }
            await Promise.all([loadAlertsAndSnapshots(), loadOverview()]);
          } catch (err) {
            reportErr(err);
          }
        };
        actRow.appendChild(ackBtn);
      } else {
        actRow.appendChild(el("span", { className: "muted" }, "Handled: " + (latest.acked_by || "parent")));
      }

      if (count > 1) {
        const isExpanded = state.expandedAlertGroups.has(grp.key);
        const expBtn = el(
          "button",
          { type: "button", className: "btn btn-ghost btn-sm" },
          isExpanded ? "Hide " + count + " occurrences" : "Show " + count + " occurrences"
        );
        expBtn.onclick = () => {
          if (state.expandedAlertGroups.has(grp.key)) {
            state.expandedAlertGroups.delete(grp.key);
          } else {
            state.expandedAlertGroups.add(grp.key);
          }
          renderAlerts();
        };
        actRow.appendChild(expBtn);
      }

      foot.appendChild(actRow);
      card.appendChild(foot);

      // Expandable individual occurrences list
      if (count > 1 && state.expandedAlertGroups.has(grp.key)) {
        const childrenBox = el("div", { className: "alert-group-children" });
        grp.items.forEach((child) => {
          const cp = child.payload_json || {};
          const row = el("div", { className: "alert-child-row" + (child.acknowledged ? " acked" : "") });
          const cLeft = el("div", { className: "inline-cluster" });
          cLeft.appendChild(el("span", { className: "mono-inline" }, "#" + child.id));
          cLeft.appendChild(el("span", { className: "muted" }, formatEpoch(child.created_at)));
          if (cp.pid) cLeft.appendChild(el("span", { className: "badge" }, "PID " + cp.pid));
          if (cp.matched_rule) cLeft.appendChild(el("span", { className: "badge info" }, cp.matched_rule));
          row.appendChild(cLeft);

          const cRight = el("div", { className: "inline-cluster" });
          if (child.alert_id && snapById[child.alert_id]) {
            const sBtn = el("button", { type: "button", className: "btn btn-primary btn-sm" }, "Snapshot");
            sBtn.onclick = () => openSnapshotLightbox(snapById[child.alert_id]);
            cRight.appendChild(sBtn);
          }
          if (!child.acknowledged) {
            const dBtn = el("button", { type: "button", className: "btn btn-ghost btn-sm" }, "Dismiss");
            dBtn.onclick = async () => {
              try {
                await apiFetch("/api/v1/alerts/" + child.id + "/ack", { method: "POST" });
                await Promise.all([loadAlertsAndSnapshots(), loadOverview()]);
              } catch (err) {
                reportErr(err);
              }
            };
            cRight.appendChild(dBtn);
          } else {
            cRight.appendChild(el("span", { className: "muted" }, "Handled: " + (child.acked_by || "parent")));
          }
          row.appendChild(cRight);
          childrenBox.appendChild(row);
        });
        card.appendChild(childrenBox);
      }

      list.appendChild(card);
    });
  }

  function openSnapshotLightbox(s) {
    $("lightbox-title").textContent = s.rule_id + " · " + s.machine_id + " (" + s.alert_id + ")";
    $("lightbox-img").src = "/api/v1/snapshots/" + encodeURIComponent(s.alert_id) + "/image";
    $("lightbox").classList.remove("hidden");
  }

  function renderSnapshots() {
    const grid = $("snapshots-grid");
    grid.textContent = "";
    if (state.snapshots.length === 0) {
      grid.appendChild(el("div", { className: "muted" }, "No encrypted snapshots stored."));
      return;
    }

    state.snapshots.forEach((s) => {
      const card = el("div", { className: "snap-card" });

      const head = el("div", { className: "row-between" });
      head.appendChild(el("strong", null, s.rule_id));
      head.appendChild(
        el("span", { className: "badge " + (s.pinned ? "info" : "") }, s.pinned ? "Pinned" : "Auto-Prune")
      );
      card.appendChild(head);

      card.appendChild(
        el(
          "div",
          { className: "muted" },
          s.machine_id + (s.profile_id ? " · " + s.profile_id : "") + " · " + s.width + "x" + s.height
        )
      );
      card.appendChild(el("div", { className: "muted" }, formatEpoch(s.created_at)));

      const row = el("div", { className: "kid-actions" });
      const viewBtn = el("button", { type: "button", className: "btn btn-primary btn-sm" }, "View Decrypted");
      viewBtn.onclick = () => openSnapshotLightbox(s);
      row.appendChild(viewBtn);

      const pinBtn = el("button", { type: "button", className: "btn btn-secondary btn-sm" }, s.pinned ? "Unpin" : "Pin");
      pinBtn.onclick = async () => {
        try {
          await apiFetch("/api/v1/snapshots/" + encodeURIComponent(s.alert_id) + "/pin", {
            method: "POST",
            body: JSON.stringify({ pinned: !s.pinned }),
          });
          showToast(s.pinned ? "Snapshot unpinned" : "Snapshot pinned (protected from retention pruner)");
          await loadAlertsAndSnapshots();
        } catch (err) {
          reportErr(err);
        }
      };
      row.appendChild(pinBtn);

      const dismissBtn = el(
        "button",
        { type: "button", className: "btn btn-danger btn-sm", disabled: s.pinned },
        "Dismiss"
      );
      dismissBtn.onclick = async () => {
        try {
          await apiFetch("/api/v1/snapshots/" + encodeURIComponent(s.alert_id), { method: "DELETE" });
          showToast("Snapshot dismissed & encrypted file deleted");
          await Promise.all([loadAlertsAndSnapshots(), loadOverview(), loadAudit()]);
        } catch (err) {
          reportErr(err);
        }
      };
      row.appendChild(dismissBtn);

      card.appendChild(row);
      grid.appendChild(card);
    });
  }

  // -------------------------------------------------------------------------
  // VIEW 4: POLICIES & RULES + UNASSIGNED ACCOUNTS + BACKUP + AUDIT + PAIRING
  // -------------------------------------------------------------------------

  async function loadPolicyTab() {
    await Promise.all([
      loadPolicyAndRules(),
      loadAccounts(),
      loadAudit(),
      loadOfflineTotp(),
      loadSessions(),
    ]);
  }

  async function loadPolicyAndRules() {
    const [pData, rData, presetData] = await Promise.all([
      apiFetch("/api/v1/policy"),
      apiFetch("/api/v1/rules"),
      apiFetch("/api/v1/presets").catch(() => ({ presets: [] })),
    ]);
    state.policy = pData.policy;
    state.rulesToml = rData.rules_toml;
    state.agePresets = (presetData && presetData.presets) || [];
    $("policy-editor").value = JSON.stringify(pData.policy, null, 2);
    $("rules-editor").value = rData.rules_toml;
    populatePresetSelector();
    $("rules-count-badge").textContent = String(rData.rule_count || 0) + " rules";

    populateProfileSelector();
    if (state.pendingOverrideMachine) {
      const targetMid = state.pendingOverrideMachine;
      state.pendingOverrideMachine = null;
      const prof = currentEditedProfile();
      if (prof) {
        if (!prof.machine_overrides) prof.machine_overrides = {};
        if (!prof.machine_overrides[targetMid]) prof.machine_overrides[targetMid] = {};
      }
      renderVisualPolicyForSelectedProfile();
      syncRawPolicyTextarea();
      setTimeout(() => {
        const cardNode = document.querySelector('[data-override-machine="' + targetMid.replace(/"/g, '\\"') + '"]');
        if (cardNode) cardNode.scrollIntoView({ behavior: "smooth", block: "center" });
      }, 50);
    } else {
      renderVisualPolicyForSelectedProfile();
    }
    renderGlobalDefaults();
  }

  function populatePresetSelector() {
    const sel = $("policy-preset-select");
    if (sel) {
      sel.textContent = "";
      (state.agePresets || []).forEach((pr) => {
        sel.appendChild(el("option", { value: pr.id }, pr.label));
      });
    }
    const npSel = $("np-preset-select");
    if (npSel) {
      npSel.textContent = "";
      (state.agePresets || []).forEach((pr) => {
        npSel.appendChild(el("option", { value: pr.id }, pr.label));
      });
    }
  }

  function splitLinesList(raw) {
    return String(raw || "")
      .split(/[\n,]/)
      .map((s) => s.trim())
      .filter(Boolean);
  }

  function splitLinesOnly(raw) {
    return String(raw || "")
      .split(/\n/)
      .map((s) => s.trim())
      .filter(Boolean);
  }

  function parseNumberCsv(raw, fallback) {
    const arr = String(raw || "")
      .split(",")
      .map((s) => parseInt(s.trim(), 10))
      .filter((n) => Number.isFinite(n) && n >= 0);
    return arr.length > 0 ? arr : fallback.slice();
  }

  function slugifyProfileId(raw) {
    return String(raw || "")
      .trim()
      .toLowerCase()
      .replace(/[^a-z0-9_-]+/g, "_")
      .replace(/^_+|_+$/g, "")
      .slice(0, 64);
  }

  function openNewProfileModal() {
    const cloneSel = $("np-clone-select");
    if (cloneSel) {
      cloneSel.textContent = "";
      ((state.policy && state.policy.profiles) || []).forEach((p) => {
        cloneSel.appendChild(el("option", { value: p.profile_id }, p.display_name + " (" + p.profile_id + ")"));
      });
    }
    $("np-display-name").value = "";
    $("np-profile-id").value = "";
    $("np-profile-id").dataset.edited = "";
    $("np-usernames").value = "";
    $("np-source").value = (state.agePresets && state.agePresets.length > 0) ? "preset" : "blank";
    syncNewProfileSourceVisibility();
    $("new-profile-modal").classList.remove("hidden");
  }

  function syncNewProfileSourceVisibility() {
    const src = $("np-source").value;
    $("np-preset-wrap").classList.toggle("hidden", src !== "preset");
    $("np-clone-wrap").classList.toggle("hidden", src !== "clone");
  }

  function knownMachineIds() {
    const set = new Set();
    if (state.overview && Array.isArray(state.overview.machines)) {
      state.overview.machines.forEach((m) => { if (m.machine_id) set.add(m.machine_id); });
    }
    if (state.machinesData && Array.isArray(state.machinesData.machines)) {
      state.machinesData.machines.forEach((m) => { if (m.machine_id) set.add(m.machine_id); });
    }
    (state.accounts || []).forEach((a) => { if (a.machine_id) set.add(a.machine_id); });
    return Array.from(set).sort();
  }

  async function applySelectedAgePreset() {
    const sel = $("policy-preset-select");
    if (!sel || !sel.value || !state.selectedProfileId) return;
    try {
      const res = await apiFetch("/api/v1/presets/apply", {
        method: "POST",
        body: JSON.stringify({
          preset_id: sel.value,
          profile_id: state.selectedProfileId,
        }),
      });
      showToast("Applied preset '" + res.preset_id + "' to " + res.profile_id + " (" + res.revision_id + ")");
      await loadPolicyAndRules();
      await loadOverview();
    } catch (err) {
      showToast(err.message || "Failed to apply age preset", true);
    }
  }

  function populateProfileSelector() {
    const sel = $("policy-profile-select");
    sel.textContent = "";
    const profiles = (state.policy && state.policy.profiles) || [];
    if (profiles.length === 0) {
      state.selectedProfileId = null;
      return;
    }
    if (!state.selectedProfileId || !profiles.some((p) => p.profile_id === state.selectedProfileId)) {
      state.selectedProfileId = profiles[0].profile_id;
    }
    profiles.forEach((p) => {
      const opt = el("option", { value: p.profile_id }, p.display_name + " (" + p.profile_id + ")");
      if (p.profile_id === state.selectedProfileId) opt.selected = true;
      sel.appendChild(opt);
    });
  }

  function currentEditedProfile() {
    if (!state.policy || !Array.isArray(state.policy.profiles)) return null;
    return state.policy.profiles.find((p) => p.profile_id === state.selectedProfileId) || null;
  }

  function renderVisualPolicyForSelectedProfile() {
    const prof = currentEditedProfile();
    const bodyEl = $("visual-policy-body");
    const emptyEl = $("visual-policy-empty");
    const delBtn = $("btn-delete-profile");
    if (!prof) {
      if (bodyEl) bodyEl.classList.add("hidden");
      if (emptyEl) emptyEl.classList.remove("hidden");
      if (delBtn) delBtn.disabled = true;
      return;
    }
    if (bodyEl) bodyEl.classList.remove("hidden");
    if (emptyEl) emptyEl.classList.add("hidden");
    if (delBtn) delBtn.disabled = false;

    if ($("vp-display-name")) $("vp-display-name").value = prof.display_name || "";
    if ($("vp-auto-match-usernames")) {
      $("vp-auto-match-usernames").value = (prof.auto_match_usernames || []).join(", ");
    }

    const budgets = prof.budgets || {};
    const bank = budgets.time_bank || {};
    $("vp-weekday-mins").value = String(budgets.weekday_minutes || 0);
    $("vp-weekend-mins").value = String(budgets.weekend_minutes || 0);
    $("vp-bank-enabled").checked = Boolean(bank.enabled);
    $("vp-bank-pct").value = String(bank.rollover_percent || 0);
    $("vp-bank-max").value = String(bank.max_bank_minutes || 0);

    const curfews = prof.curfews || {};
    $("vp-curfew-wd-start").value = (curfews.weekday && curfews.weekday.allow_start) || "07:00";
    $("vp-curfew-wd-end").value = (curfews.weekday && curfews.weekday.allow_end) || "20:00";
    $("vp-curfew-we-start").value = (curfews.weekend && curfews.weekend.allow_start) || "07:30";
    $("vp-curfew-we-end").value = (curfews.weekend && curfews.weekend.allow_end) || "21:30";

    $("vp-trust-mode").checked = Boolean(prof.trust_mode);
    $("vp-holiday-active").checked = Boolean(prof.holiday_override_active);
    $("vp-homework-manual").checked = Boolean(prof.homework_mode && prof.homework_mode.enabled_manual);

    const hw = prof.hardware_controls || {};
    $("vp-hw-mic").checked = Boolean(hw.mic_curfew_disable);
    $("vp-hw-cam").checked = Boolean(hw.webcam_curfew_disable);
    $("vp-hw-mic-alert").checked = Boolean(hw.mic_alert_after_curfew);
    $("vp-hw-mute").checked = Boolean(hw.night_audio_mute);

    renderHolidayRows(prof);
    renderRecurrenceRows(prof);
    renderHomeworkScheduleRows(prof);
    renderHomeworkAllowlists(prof);
    renderAppRuleRows(prof);
    renderChoreRows(prof);
    renderWhitelistAndUsb(prof);
    renderDnsServices(prof);
    renderMachineOverrides(prof);

    const dns = prof.dns || {};
    $("vp-dns-safesearch").checked = Boolean(dns.safe_search_enforced);
    $("vp-dns-allow").value = (dns.custom_allow || []).join("\n");
    $("vp-dns-block").value = (dns.custom_block || []).join("\n");
  }

  function renderRecurrenceRows(prof) {
    const container = $("vp-recurrence-list");
    if (!container) return;
    container.textContent = "";
    const list = (prof.curfews && prof.curfews.recurrence_overrides) || [];
    if (list.length === 0) {
      container.appendChild(el("div", { className: "muted" }, "No recurring curfew overrides configured."));
      return;
    }
    list.forEach((ov, idx) => {
      const row = el("div", { className: "rule-row" });
      const grid = el("div", { className: "rule-row-grid" });
      const inpLabel = el("input", { type: "text", value: ov.label || "", placeholder: "Movie Night" });
      const inpRule = el("input", { type: "text", value: ov.rule || "first_friday", placeholder: "first_friday" });
      const inpStart = el("input", { type: "text", value: ov.allow_start || "07:00", placeholder: "07:00" });
      const inpEnd = el("input", { type: "text", value: ov.allow_end || "22:00", placeholder: "22:00" });
      const inpBonus = el("input", { type: "number", min: "0", max: "720", value: String(ov.bonus_minutes || 0) });
      inpLabel.oninput = () => { ov.label = inpLabel.value; syncRawPolicyTextarea(); };
      inpRule.oninput = () => { ov.rule = inpRule.value.trim(); syncRawPolicyTextarea(); };
      inpStart.oninput = () => { ov.allow_start = inpStart.value.trim(); syncRawPolicyTextarea(); };
      inpEnd.oninput = () => { ov.allow_end = inpEnd.value.trim(); syncRawPolicyTextarea(); };
      inpBonus.oninput = () => { ov.bonus_minutes = Math.max(0, Number(inpBonus.value) || 0); syncRawPolicyTextarea(); };
      const rmBtn = el("button", { type: "button", className: "btn btn-ghost btn-sm" }, "Remove");
      rmBtn.onclick = () => {
        prof.curfews.recurrence_overrides.splice(idx, 1);
        renderRecurrenceRows(prof);
        syncRawPolicyTextarea();
      };
      grid.appendChild(el("label", null, "Label"));
      grid.lastChild.appendChild(inpLabel);
      grid.appendChild(el("label", null, "Rule"));
      grid.lastChild.appendChild(inpRule);
      grid.appendChild(el("label", null, "Start"));
      grid.lastChild.appendChild(inpStart);
      grid.appendChild(el("label", null, "End"));
      grid.lastChild.appendChild(inpEnd);
      grid.appendChild(el("label", null, "Bonus Mins"));
      grid.lastChild.appendChild(inpBonus);
      grid.appendChild(rmBtn);
      row.appendChild(grid);
      container.appendChild(row);
    });
  }

  function renderHomeworkAllowlists(prof) {
    const hm = prof.homework_mode || {};
    if ($("vp-hw-allowed-apps")) $("vp-hw-allowed-apps").value = (hm.allowed_apps || []).join("\n");
    if ($("vp-hw-allowed-domains")) $("vp-hw-allowed-domains").value = (hm.allowed_domains || []).join("\n");
    const box = $("vp-hw-bundles");
    if (!box) return;
    box.textContent = "";
    const bundles = Object.keys((state.policy && state.policy.service_bundles) || {}).sort();
    const activeSet = new Set(hm.allowed_service_bundles || []);
    bundles.forEach((b) => {
      const lbl = el("label", { className: "service-pill" });
      const cb = el("input", { type: "checkbox", checked: activeSet.has(b) });
      cb.onchange = () => {
        if (!prof.homework_mode) prof.homework_mode = { enabled_manual: false, schedules: [], allowed_apps: [], allowed_service_bundles: [], allowed_domains: [] };
        const arr = new Set(prof.homework_mode.allowed_service_bundles || []);
        if (cb.checked) arr.add(b); else arr.delete(b);
        prof.homework_mode.allowed_service_bundles = Array.from(arr);
        syncRawPolicyTextarea();
      };
      lbl.appendChild(cb);
      lbl.appendChild(el("span", null, b));
      box.appendChild(lbl);
    });
  }

  function renderSimpleAppList(containerId, list, onChange) {
    const container = $(containerId);
    if (!container) return;
    container.textContent = "";
    if (!list || list.length === 0) {
      container.appendChild(el("div", { className: "muted" }, "None configured."));
      return;
    }
    list.forEach((app, idx) => {
      const row = el("div", { className: "rule-row" });
      const grid = el("div", { className: "rule-row-grid" });
      const inpName = el("input", { type: "text", value: app.name || "", placeholder: "App Name" });
      const inpGlob = el("input", { type: "text", value: app.path_glob || "", placeholder: "*\\app.exe" });
      const inpCmd = el("input", { type: "text", value: app.cmdline_glob || "", placeholder: "(optional cmdline glob)" });
      const inpParent = el("input", { type: "text", value: app.parent_path_glob || "", placeholder: "(optional parent glob)" });
      inpName.oninput = () => { app.name = inpName.value; syncRawPolicyTextarea(); };
      inpGlob.oninput = () => { app.path_glob = inpGlob.value.trim(); syncRawPolicyTextarea(); };
      inpCmd.oninput = () => { app.cmdline_glob = inpCmd.value.trim() || null; syncRawPolicyTextarea(); };
      inpParent.oninput = () => { app.parent_path_glob = inpParent.value.trim() || null; syncRawPolicyTextarea(); };
      const rmBtn = el("button", { type: "button", className: "btn btn-ghost btn-sm" }, "Remove");
      rmBtn.onclick = () => { list.splice(idx, 1); onChange(); syncRawPolicyTextarea(); };
      const wrapField = (lbl, input) => { const l = el("label", null, lbl); l.appendChild(input); return l; };
      grid.appendChild(wrapField("Name", inpName));
      grid.appendChild(wrapField("Path Glob", inpGlob));
      grid.appendChild(wrapField("Cmdline Glob", inpCmd));
      grid.appendChild(wrapField("Parent Path Glob", inpParent));
      grid.appendChild(rmBtn);
      row.appendChild(grid);
      container.appendChild(row);
    });
  }

  function renderAppRuleRows(prof) {
    if (!prof.app_rules) prof.app_rules = { always_allowed: [], budgeted: [], blocked: [] };
    renderSimpleAppList("vp-apps-allowed-list", prof.app_rules.always_allowed, () => renderAppRuleRows(prof));
    renderSimpleAppList("vp-apps-blocked-list", prof.app_rules.blocked, () => renderAppRuleRows(prof));

    const bContainer = $("vp-apps-budgeted-list");
    if (!bContainer) return;
    bContainer.textContent = "";
    const budgeted = prof.app_rules.budgeted || [];
    if (budgeted.length === 0) {
      bContainer.appendChild(el("div", { className: "muted" }, "No budgeted apps configured."));
      return;
    }
    budgeted.forEach((app, idx) => {
      const row = el("div", { className: "rule-row" });
      const grid = el("div", { className: "rule-row-grid" });
      const wrapField = (lbl, input) => { const l = el("label", null, lbl); l.appendChild(input); return l; };
      const inpName = el("input", { type: "text", value: app.name || "", placeholder: "Minecraft" });
      const inpGlob = el("input", { type: "text", value: app.path_glob || "", placeholder: "*\\javaw.exe" });
      const inpCmd = el("input", { type: "text", value: app.cmdline_glob || "", placeholder: "*minecraft*" });
      const inpParent = el("input", { type: "text", value: app.parent_path_glob || "", placeholder: "*\\launcher.exe" });
      const inpCap = el("input", { type: "number", min: "0", max: "1440", value: app.daily_cap_minutes != null ? String(app.daily_cap_minutes) : "", placeholder: "(no cap)" });
      const inpWinStart = el("input", { type: "text", value: (app.allowed_window && app.allowed_window.start) || "", placeholder: "16:00" });
      const inpWinEnd = el("input", { type: "text", value: (app.allowed_window && app.allowed_window.end) || "", placeholder: "19:30" });
      const cbBg = el("input", { type: "checkbox", checked: Boolean(app.count_in_background) });
      const syncWin = () => {
        const s = inpWinStart.value.trim();
        const e = inpWinEnd.value.trim();
        app.allowed_window = (s && e) ? { start: s, end: e } : null;
        syncRawPolicyTextarea();
      };
      inpName.oninput = () => { app.name = inpName.value; syncRawPolicyTextarea(); };
      inpGlob.oninput = () => { app.path_glob = inpGlob.value.trim(); syncRawPolicyTextarea(); };
      inpCmd.oninput = () => { app.cmdline_glob = inpCmd.value.trim() || null; syncRawPolicyTextarea(); };
      inpParent.oninput = () => { app.parent_path_glob = inpParent.value.trim() || null; syncRawPolicyTextarea(); };
      inpCap.oninput = () => {
        const v = inpCap.value.trim();
        app.daily_cap_minutes = v === "" ? null : Math.max(0, Number(v) || 0);
        syncRawPolicyTextarea();
      };
      inpWinStart.oninput = syncWin;
      inpWinEnd.oninput = syncWin;
      cbBg.onchange = () => { app.count_in_background = cbBg.checked; syncRawPolicyTextarea(); };

      grid.appendChild(wrapField("Name", inpName));
      grid.appendChild(wrapField("Path Glob", inpGlob));
      grid.appendChild(wrapField("Cmdline Glob", inpCmd));
      grid.appendChild(wrapField("Parent Path Glob", inpParent));
      grid.appendChild(wrapField("Daily Cap (min)", inpCap));
      grid.appendChild(wrapField("Window Start", inpWinStart));
      grid.appendChild(wrapField("Window End", inpWinEnd));
      row.appendChild(grid);

      const foot = el("div", { className: "row-between" });
      const bgLbl = el("label", { className: "checkbox-row compact" });
      bgLbl.appendChild(cbBg);
      bgLbl.appendChild(el("span", null, "Count time in background"));
      foot.appendChild(bgLbl);
      const rmBtn = el("button", { type: "button", className: "btn btn-ghost btn-sm" }, "Remove");
      rmBtn.onclick = () => { budgeted.splice(idx, 1); renderAppRuleRows(prof); syncRawPolicyTextarea(); };
      foot.appendChild(rmBtn);
      row.appendChild(foot);
      bContainer.appendChild(row);
    });
  }

  function renderChoreRows(prof) {
    const container = $("vp-chores-list");
    if (!container) return;
    container.textContent = "";
    const chores = prof.chores || [];
    if (chores.length === 0) {
      container.appendChild(el("div", { className: "muted" }, "No chores configured."));
      return;
    }
    chores.forEach((c, idx) => {
      const row = el("div", { className: "rule-row" });
      const grid = el("div", { className: "rule-row-grid" });
      const wrapField = (lbl, input) => { const l = el("label", null, lbl); l.appendChild(input); return l; };
      const inpId = el("input", { type: "text", value: c.id || "", placeholder: "clean_room" });
      const inpLabel = el("input", { type: "text", value: c.label || "", placeholder: "Clean Bedroom" });
      const inpReward = el("input", { type: "number", min: "1", max: "480", value: String(c.reward_minutes || 15) });
      const inpMax = el("input", { type: "number", min: "1", max: "20", value: String(c.max_per_day || 1) });
      inpId.oninput = () => { c.id = inpId.value.trim(); syncRawPolicyTextarea(); };
      inpLabel.oninput = () => { c.label = inpLabel.value; syncRawPolicyTextarea(); };
      inpReward.oninput = () => { c.reward_minutes = Math.max(0, Number(inpReward.value) || 0); syncRawPolicyTextarea(); };
      inpMax.oninput = () => { c.max_per_day = Math.max(1, Number(inpMax.value) || 1); syncRawPolicyTextarea(); };
      const rmBtn = el("button", { type: "button", className: "btn btn-ghost btn-sm" }, "Remove");
      rmBtn.onclick = () => { chores.splice(idx, 1); renderChoreRows(prof); syncRawPolicyTextarea(); };
      grid.appendChild(wrapField("ID", inpId));
      grid.appendChild(wrapField("Label", inpLabel));
      grid.appendChild(wrapField("Reward (min)", inpReward));
      grid.appendChild(wrapField("Max / Day", inpMax));
      grid.appendChild(rmBtn);
      row.appendChild(grid);
      container.appendChild(row);
    });
  }

  function renderWhitelistAndUsb(prof) {
    const wl = prof.install_whitelist || {};
    if ($("vp-wl-paths")) $("vp-wl-paths").value = (wl.path_globs || []).join("\n");
    if ($("vp-wl-hashes")) $("vp-wl-hashes").value = (wl.sha256_hashes || []).join("\n");
    if ($("vp-wl-publishers")) $("vp-wl-publishers").value = (wl.authenticode_publishers || []).join("\n");

    const container = $("vp-usb-list");
    if (!container) return;
    container.textContent = "";
    const list = prof.usb_whitelist || [];
    if (list.length === 0) {
      container.appendChild(el("div", { className: "muted" }, "No USB drives whitelisted for this profile."));
      return;
    }
    list.forEach((u, idx) => {
      const row = el("div", { className: "rule-row" });
      const grid = el("div", { className: "rule-row-grid" });
      const wrapField = (lbl, input) => { const l = el("label", null, lbl); l.appendChild(input); return l; };
      const inpLabel = el("input", { type: "text", value: u.label || "", placeholder: "School Flash Drive" });
      const inpHw = el("input", { type: "text", value: u.hardware_id || "", placeholder: "USBSTOR\\DISK&..." });
      const inpSer = el("input", { type: "text", value: u.serial_number || "", placeholder: "(optional serial)" });
      inpLabel.oninput = () => { u.label = inpLabel.value; syncRawPolicyTextarea(); };
      inpHw.oninput = () => { u.hardware_id = inpHw.value.trim(); syncRawPolicyTextarea(); };
      inpSer.oninput = () => { u.serial_number = inpSer.value.trim() || null; syncRawPolicyTextarea(); };
      const rmBtn = el("button", { type: "button", className: "btn btn-ghost btn-sm" }, "Remove");
      rmBtn.onclick = () => { list.splice(idx, 1); renderWhitelistAndUsb(prof); syncRawPolicyTextarea(); };
      grid.appendChild(wrapField("Label", inpLabel));
      grid.appendChild(wrapField("Hardware ID", inpHw));
      grid.appendChild(wrapField("Serial Number", inpSer));
      grid.appendChild(rmBtn);
      row.appendChild(grid);
      container.appendChild(row);
    });
  }

  function renderMachineOverrides(prof) {
    const pickSel = $("vp-override-machine-select");
    if (pickSel) {
      pickSel.textContent = "";
      pickSel.appendChild(el("option", { value: "" }, "-- Pick Machine --"));
      knownMachineIds().forEach((mid) => {
        pickSel.appendChild(el("option", { value: mid }, mid));
      });
    }

    const container = $("vp-machine-overrides-list");
    if (!container) return;
    container.textContent = "";
    if (!prof.machine_overrides) prof.machine_overrides = {};
    const keys = Object.keys(prof.machine_overrides).sort();
    if (keys.length === 0) {
      container.appendChild(
        el("div", { className: "muted" }, "No per-device overrides configured. All PCs bound to this profile inherit the settings above.")
      );
      return;
    }

    const bundles = Object.keys((state.policy && state.policy.service_bundles) || {}).sort();
    const wrapField = (lbl, input) => { const l = el("label", null, lbl); l.appendChild(input); return l; };

    keys.forEach((mid) => {
      const ov = prof.machine_overrides[mid] || {};
      const card = el("div", { className: "override-card" });
      card.dataset.overrideMachine = mid;

      const head = el("div", { className: "row-between" });
      const title = el("div", { className: "inline-cluster" });
      title.appendChild(el("span", { className: "badge info" }, "Device Override"));
      title.appendChild(el("strong", null, mid));
      head.appendChild(title);
      const rmBtn = el("button", { type: "button", className: "btn btn-danger btn-sm" }, "Remove Override");
      rmBtn.onclick = () => {
        delete prof.machine_overrides[mid];
        renderMachineOverrides(prof);
        syncRawPolicyTextarea();
      };
      head.appendChild(rmBtn);
      card.appendChild(head);

      const grid = el("div", { className: "rule-row-grid" });
      const selTrust = el("select");
      selTrust.appendChild(el("option", { value: "inherit" }, "Inherit Profile"));
      selTrust.appendChild(el("option", { value: "true" }, "Force ON (Soft)"));
      selTrust.appendChild(el("option", { value: "false" }, "Force OFF (Hard Lock)"));
      selTrust.value = ov.trust_mode === true ? "true" : (ov.trust_mode === false ? "false" : "inherit");
      selTrust.onchange = () => {
        if (selTrust.value === "inherit") delete ov.trust_mode;
        else ov.trust_mode = selTrust.value === "true";
        syncRawPolicyTextarea();
      };
      const inpWd = el("input", { type: "number", min: "0", max: "1440", value: ov.weekday_budget_minutes != null ? String(ov.weekday_budget_minutes) : "", placeholder: "Inherit" });
      const inpWe = el("input", { type: "number", min: "0", max: "1440", value: ov.weekend_budget_minutes != null ? String(ov.weekend_budget_minutes) : "", placeholder: "Inherit" });
      inpWd.oninput = () => {
        if (inpWd.value.trim() === "") delete ov.weekday_budget_minutes;
        else ov.weekday_budget_minutes = Math.max(0, Number(inpWd.value) || 0);
        syncRawPolicyTextarea();
      };
      inpWe.oninput = () => {
        if (inpWe.value.trim() === "") delete ov.weekend_budget_minutes;
        else ov.weekend_budget_minutes = Math.max(0, Number(inpWe.value) || 0);
        syncRawPolicyTextarea();
      };
      grid.appendChild(wrapField("Trust Mode", selTrust));
      grid.appendChild(wrapField("Weekday Budget (min)", inpWd));
      grid.appendChild(wrapField("Weekend Budget (min)", inpWe));
      card.appendChild(grid);

      // Optional curfew override
      const curfewRow = el("div", { className: "rule-row-grid" });
      const cbCurfew = el("input", { type: "checkbox", checked: Boolean(ov.curfews) });
      const cLbl = el("label", { className: "checkbox-row compact" });
      cLbl.appendChild(cbCurfew);
      cLbl.appendChild(el("span", null, "Override Curfews"));
      const inpCwdS = el("input", { type: "text", value: (ov.curfews && ov.curfews.weekday.allow_start) || (prof.curfews && prof.curfews.weekday.allow_start) || "07:00", disabled: !ov.curfews });
      const inpCwdE = el("input", { type: "text", value: (ov.curfews && ov.curfews.weekday.allow_end) || (prof.curfews && prof.curfews.weekday.allow_end) || "20:00", disabled: !ov.curfews });
      const inpCweS = el("input", { type: "text", value: (ov.curfews && ov.curfews.weekend.allow_start) || (prof.curfews && prof.curfews.weekend.allow_start) || "07:30", disabled: !ov.curfews });
      const inpCweE = el("input", { type: "text", value: (ov.curfews && ov.curfews.weekend.allow_end) || (prof.curfews && prof.curfews.weekend.allow_end) || "21:30", disabled: !ov.curfews });
      const syncCurfew = () => {
        if (!cbCurfew.checked) return;
        ov.curfews = {
          weekday: { allow_start: inpCwdS.value.trim(), allow_end: inpCwdE.value.trim() },
          weekend: { allow_start: inpCweS.value.trim(), allow_end: inpCweE.value.trim() },
          recurrence_overrides: (ov.curfews && ov.curfews.recurrence_overrides) || [],
        };
        syncRawPolicyTextarea();
      };
      cbCurfew.onchange = () => {
        if (cbCurfew.checked) {
          inpCwdS.disabled = inpCwdE.disabled = inpCweS.disabled = inpCweE.disabled = false;
          syncCurfew();
        } else {
          delete ov.curfews;
          inpCwdS.disabled = inpCwdE.disabled = inpCweS.disabled = inpCweE.disabled = true;
          syncRawPolicyTextarea();
        }
      };
      [inpCwdS, inpCwdE, inpCweS, inpCweE].forEach((i) => { i.oninput = syncCurfew; });
      curfewRow.appendChild(cLbl);
      curfewRow.appendChild(wrapField("WD Start", inpCwdS));
      curfewRow.appendChild(wrapField("WD End", inpCwdE));
      curfewRow.appendChild(wrapField("WE Start", inpCweS));
      curfewRow.appendChild(wrapField("WE End", inpCweE));
      card.appendChild(curfewRow);

      // DNS Service Overrides (tri-state per bundle)
      if (bundles.length > 0) {
        const svcGrid = el("div", { className: "rule-row-grid" });
        if (!ov.dns_service_overrides) ov.dns_service_overrides = {};
        bundles.forEach((b) => {
          const sel = el("select");
          sel.appendChild(el("option", { value: "inherit" }, "Inherit"));
          sel.appendChild(el("option", { value: "true" }, "Allow"));
          sel.appendChild(el("option", { value: "false" }, "Block"));
          const cur = ov.dns_service_overrides[b];
          sel.value = cur === true ? "true" : (cur === false ? "false" : "inherit");
          sel.onchange = () => {
            if (sel.value === "inherit") delete ov.dns_service_overrides[b];
            else ov.dns_service_overrides[b] = sel.value === "true";
            syncRawPolicyTextarea();
          };
          svcGrid.appendChild(wrapField("DNS: " + b, sel));
        });
        card.appendChild(svcGrid);
      }

      // Additive domains & app globs
      const extraGrid = el("div", { className: "two-col-tight" });
      const taBlkDom = el("textarea", { className: "code-editor small", spellcheck: "false", placeholder: "Extra blocked domains (one per line)" });
      taBlkDom.value = (ov.extra_blocked_domains || []).join("\n");
      taBlkDom.oninput = () => { ov.extra_blocked_domains = splitLinesList(taBlkDom.value); syncRawPolicyTextarea(); };
      const taAllDom = el("textarea", { className: "code-editor small", spellcheck: "false", placeholder: "Extra allowed domains (one per line)" });
      taAllDom.value = (ov.extra_allowed_domains || []).join("\n");
      taAllDom.oninput = () => { ov.extra_allowed_domains = splitLinesList(taAllDom.value); syncRawPolicyTextarea(); };
      extraGrid.appendChild(wrapField("Extra Blocked Domains", taBlkDom));
      extraGrid.appendChild(wrapField("Extra Allowed Domains", taAllDom));
      card.appendChild(extraGrid);

      const appExtraGrid = el("div", { className: "two-col-tight" });
      const taBlkApps = el("textarea", { className: "code-editor small", spellcheck: "false", placeholder: "Extra blocked app path globs (e.g. *\\steam.exe)" });
      taBlkApps.value = (ov.extra_blocked_apps || []).map((a) => a.path_glob).join("\n");
      taBlkApps.oninput = () => {
        ov.extra_blocked_apps = splitLinesOnly(taBlkApps.value).map((g) => ({
          name: g.split(/[\\/]/).pop() || g,
          path_glob: g,
        }));
        syncRawPolicyTextarea();
      };
      const taAllApps = el("textarea", { className: "code-editor small", spellcheck: "false", placeholder: "Extra allowed app path globs" });
      taAllApps.value = (ov.extra_allowed_apps || []).map((a) => a.path_glob).join("\n");
      taAllApps.oninput = () => {
        ov.extra_allowed_apps = splitLinesOnly(taAllApps.value).map((g) => ({
          name: g.split(/[\\/]/).pop() || g,
          path_glob: g,
        }));
        syncRawPolicyTextarea();
      };
      appExtraGrid.appendChild(wrapField("Extra Blocked Apps (path globs)", taBlkApps));
      appExtraGrid.appendChild(wrapField("Extra Allowed Apps (path globs)", taAllApps));
      card.appendChild(appExtraGrid);

      // Hardware controls override
      const hwRow = el("div", { className: "inline-cluster" });
      const cbHwOv = el("input", { type: "checkbox", checked: Boolean(ov.hardware_controls) });
      const hwOvLbl = el("label", { className: "checkbox-row compact" });
      hwOvLbl.appendChild(cbHwOv);
      hwOvLbl.appendChild(el("span", null, "Override Mic/Cam Controls:"));
      hwRow.appendChild(hwOvLbl);
      const mkHwCb = (lblText, field) => {
        const l = el("label", { className: "checkbox-row compact" });
        const cb = el("input", {
          type: "checkbox",
          checked: Boolean(ov.hardware_controls ? ov.hardware_controls[field] : (prof.hardware_controls && prof.hardware_controls[field])),
          disabled: !ov.hardware_controls,
        });
        cb.onchange = () => {
          if (ov.hardware_controls) {
            ov.hardware_controls[field] = cb.checked;
            syncRawPolicyTextarea();
          }
        };
        l.appendChild(cb);
        l.appendChild(el("span", null, lblText));
        hwRow.appendChild(l);
        return cb;
      };
      const hwCbs = [
        mkHwCb("Disable Mic", "mic_curfew_disable"),
        mkHwCb("Disable Cam", "webcam_curfew_disable"),
        mkHwCb("Mic Alert", "mic_alert_after_curfew"),
        mkHwCb("Night Mute", "night_audio_mute"),
      ];
      cbHwOv.onchange = () => {
        if (cbHwOv.checked) {
          const base = prof.hardware_controls || {};
          ov.hardware_controls = {
            mic_curfew_disable: Boolean(base.mic_curfew_disable),
            webcam_curfew_disable: Boolean(base.webcam_curfew_disable),
            mic_alert_after_curfew: Boolean(base.mic_alert_after_curfew),
            night_audio_mute: Boolean(base.night_audio_mute),
          };
          hwCbs.forEach((c) => { c.disabled = false; });
        } else {
          delete ov.hardware_controls;
          hwCbs.forEach((c) => { c.disabled = true; });
        }
        syncRawPolicyTextarea();
      };
      card.appendChild(hwRow);

      container.appendChild(card);
    });
  }

  function renderGlobalDefaults() {
    if (!state.policy || !state.policy.defaults) return;
    const d = state.policy.defaults;
    if ($("gd-unassigned-mode")) $("gd-unassigned-mode").value = d.unassigned_standard_account_mode || "notify_only";
    if ($("gd-idle-secs")) $("gd-idle-secs").value = String(d.idle_threshold_secs || 180);
    if ($("gd-dms-secs")) $("gd-dms-secs").value = String(d.dead_mans_switch_ack_secs || 60);
    if ($("gd-warn-mins")) $("gd-warn-mins").value = (d.warning_thresholds_mins || [15, 5, 1]).join(", ");
    if ($("gd-audio-active")) $("gd-audio-active").checked = Boolean(d.count_audio_playback_as_active);
    if ($("gd-banner")) $("gd-banner").checked = Boolean(d.first_login_transparency_banner);
    if ($("gd-allow-os-essential")) $("gd-allow-os-essential").checked = d.allow_os_essential_processes !== false;
    if ($("gd-global-allowed-apps")) $("gd-global-allowed-apps").value = (d.global_allowed_apps || []).join("\n");

    const sl = d.soft_landing || {};
    if ($("gd-sl-curfew-warns")) $("gd-sl-curfew-warns").value = (sl.curfew_warning_thresholds_mins || [15, 5, 1]).join(", ");
    if ($("gd-sl-grace")) $("gd-sl-grace").value = String(sl.graceful_close_secs != null ? sl.graceful_close_secs : 15);
    if ($("gd-sl-lock")) $("gd-sl-lock").checked = sl.lock_session_on_budget_exhausted !== false;
    if ($("gd-sl-snap-notify")) $("gd-sl-snap-notify").checked = sl.notify_on_parent_snapshot !== false;

    const td = d.tamper_detection || {};
    if ($("gd-td-gap-secs")) $("gd-td-gap-secs").value = String(td.heartbeat_gap_alert_secs || 900);
    if ($("gd-td-allowed-vpn")) $("gd-td-allowed-vpn").value = (td.allowed_vpn_interfaces || []).join(", ");
    if ($("gd-td-enabled")) $("gd-td-enabled").checked = td.enabled !== false;
    if ($("gd-td-vpn")) $("gd-td-vpn").checked = td.detect_vpn_interfaces !== false;
    if ($("gd-td-boot")) $("gd-td-boot").checked = td.detect_boot_and_sleep_gaps !== false;
    if ($("gd-td-vm")) $("gd-td-vm").checked = td.detect_vm_and_wsl_processes !== false;
    if ($("gd-td-block-vm")) $("gd-td-block-vm").checked = Boolean(td.block_unauthorized_vm_wsl);

    const uia = d.uia_probe || {};
    if ($("gd-uia-timeout")) $("gd-uia-timeout").value = String(uia.timeout_ms || 250);
    if ($("gd-uia-poll")) $("gd-uia-poll").value = String(uia.poll_interval_secs || 10);
    if ($("gd-uia-enabled")) $("gd-uia-enabled").checked = Boolean(uia.enabled);
    if ($("gd-uia-skip-pw")) $("gd-uia-skip-pw").checked = uia.skip_password_fields !== false;
    if ($("gd-uia-procs")) $("gd-uia-procs").value = (uia.allowlisted_processes || []).join("\n");
    if ($("gd-browsers-blocked")) $("gd-browsers-blocked").value = (d.unapproved_browsers_blocked || []).join("\n");

    const ib = d.install_blocker || {};
    const gwl = ib.global_whitelist || {};
    if ($("gd-ib-enabled")) $("gd-ib-enabled").checked = Boolean(ib.enabled);
    if ($("gd-ib-removable")) $("gd-ib-removable").checked = ib.deny_removable_drive_execution !== false;
    if ($("gd-ib-quarantine")) $("gd-ib-quarantine").checked = ib.watch_downloads_quarantine !== false;
    if ($("gd-ib-deny-paths")) $("gd-ib-deny-paths").value = (ib.deny_path_globs || []).join("\n");
    if ($("gd-ib-quarantine-exts")) $("gd-ib-quarantine-exts").value = (ib.quarantine_extensions || []).join(", ");
    if ($("gd-ib-wl-paths")) $("gd-ib-wl-paths").value = (gwl.path_globs || []).join("\n");
    if ($("gd-ib-wl-hashes")) $("gd-ib-wl-hashes").value = (gwl.sha256_hashes || []).join("\n");
    if ($("gd-ib-wl-pubs")) $("gd-ib-wl-pubs").value = (gwl.authenticode_publishers || []).join("\n");

    renderServiceBundlesEditor();
  }

  function renderServiceBundlesEditor() {
    const container = $("gd-service-bundles-list");
    if (!container || !state.policy) return;
    container.textContent = "";
    if (!state.policy.service_bundles) state.policy.service_bundles = {};
    const names = Object.keys(state.policy.service_bundles).sort();
    names.forEach((name) => {
      const row = el("div", { className: "rule-row" });
      const head = el("div", { className: "row-between" });
      head.appendChild(el("strong", null, name));
      const rmBtn = el("button", { type: "button", className: "btn btn-ghost btn-sm" }, "Delete Bundle");
      rmBtn.onclick = () => {
        delete state.policy.service_bundles[name];
        (state.policy.profiles || []).forEach((p) => {
          if (p.dns && p.dns.enabled_services) delete p.dns.enabled_services[name];
          if (p.homework_mode && Array.isArray(p.homework_mode.allowed_service_bundles)) {
            p.homework_mode.allowed_service_bundles = p.homework_mode.allowed_service_bundles.filter((b) => b !== name);
          }
          if (p.machine_overrides) {
            Object.values(p.machine_overrides).forEach((ov) => {
              if (ov.dns_service_overrides) delete ov.dns_service_overrides[name];
            });
          }
        });
        renderServiceBundlesEditor();
        renderVisualPolicyForSelectedProfile();
        syncRawPolicyTextarea();
      };
      head.appendChild(rmBtn);
      row.appendChild(head);
      const ta = el("textarea", { className: "code-editor small", spellcheck: "false", placeholder: "youtube.com\nyoutu.be" });
      ta.value = (state.policy.service_bundles[name] || []).join("\n");
      ta.oninput = () => {
        state.policy.service_bundles[name] = splitLinesList(ta.value);
        syncRawPolicyTextarea();
      };
      row.appendChild(ta);
      container.appendChild(row);
    });
  }

  function applyGlobalDefaultsInputs() {
    if (!state.policy || !state.policy.defaults) return;
    const d = state.policy.defaults;
    d.unassigned_standard_account_mode = $("gd-unassigned-mode").value;
    d.idle_threshold_secs = Math.max(10, Number($("gd-idle-secs").value) || 180);
    d.dead_mans_switch_ack_secs = Math.max(5, Number($("gd-dms-secs").value) || 60);
    d.warning_thresholds_mins = parseNumberCsv($("gd-warn-mins").value, [15, 5, 1]);
    d.count_audio_playback_as_active = $("gd-audio-active").checked;
    d.first_login_transparency_banner = $("gd-banner").checked;
    d.allow_os_essential_processes = $("gd-allow-os-essential") ? $("gd-allow-os-essential").checked : true;
    d.global_allowed_apps = $("gd-global-allowed-apps") ? splitLinesOnly($("gd-global-allowed-apps").value) : [];
    d.exempt_admin_accounts = true;

    d.soft_landing = {
      lock_session_on_budget_exhausted: $("gd-sl-lock").checked,
      curfew_warning_thresholds_mins: parseNumberCsv($("gd-sl-curfew-warns").value, [15, 5, 1]),
      graceful_close_secs: Math.max(0, Number($("gd-sl-grace").value) || 0),
      notify_on_parent_snapshot: $("gd-sl-snap-notify").checked,
    };

    d.tamper_detection = {
      enabled: $("gd-td-enabled").checked,
      detect_vpn_interfaces: $("gd-td-vpn").checked,
      allowed_vpn_interfaces: splitLinesList($("gd-td-allowed-vpn").value),
      detect_boot_and_sleep_gaps: $("gd-td-boot").checked,
      heartbeat_gap_alert_secs: Math.max(60, Number($("gd-td-gap-secs").value) || 900),
      detect_vm_and_wsl_processes: $("gd-td-vm").checked,
      block_unauthorized_vm_wsl: $("gd-td-block-vm").checked,
    };

    d.uia_probe = {
      enabled: $("gd-uia-enabled").checked,
      timeout_ms: Math.max(50, Number($("gd-uia-timeout").value) || 250),
      poll_interval_secs: Math.max(1, Number($("gd-uia-poll").value) || 10),
      skip_password_fields: $("gd-uia-skip-pw").checked,
      allowlisted_processes: splitLinesOnly($("gd-uia-procs").value),
    };

    d.unapproved_browsers_blocked = splitLinesOnly($("gd-browsers-blocked").value);

    d.install_blocker = {
      enabled: $("gd-ib-enabled").checked,
      deny_path_globs: splitLinesOnly($("gd-ib-deny-paths").value),
      deny_removable_drive_execution: $("gd-ib-removable").checked,
      watch_downloads_quarantine: $("gd-ib-quarantine").checked,
      quarantine_extensions: splitLinesList($("gd-ib-quarantine-exts").value),
      global_whitelist: {
        path_globs: splitLinesOnly($("gd-ib-wl-paths").value),
        sha256_hashes: splitLinesList($("gd-ib-wl-hashes").value),
        authenticode_publishers: splitLinesOnly($("gd-ib-wl-pubs").value),
      },
    };
    syncRawPolicyTextarea();
  }

  function renderHolidayRows(prof) {
    const container = $("vp-holidays-list");
    container.textContent = "";
    const list = prof.holiday_date_ranges || [];
    if (list.length === 0) {
      container.appendChild(el("div", { className: "muted" }, "No holiday date ranges configured."));
      return;
    }
    list.forEach((h, idx) => {
      const row = el("div", { className: "list-row" });
      const inpLabel = el("input", { type: "text", value: h.label || "", placeholder: "Label" });
      const inpStart = el("input", { type: "date", value: h.start_date || "" });
      const inpEnd = el("input", { type: "date", value: h.end_date || "" });
      inpLabel.oninput = () => { h.label = inpLabel.value; syncRawPolicyTextarea(); };
      inpStart.oninput = () => { h.start_date = inpStart.value; syncRawPolicyTextarea(); };
      inpEnd.oninput = () => { h.end_date = inpEnd.value; syncRawPolicyTextarea(); };
      const rmBtn = el("button", { type: "button", className: "btn btn-ghost btn-sm" }, "Remove");
      rmBtn.onclick = () => {
        prof.holiday_date_ranges.splice(idx, 1);
        renderHolidayRows(prof);
        syncRawPolicyTextarea();
      };
      row.appendChild(inpLabel);
      row.appendChild(inpStart);
      row.appendChild(inpEnd);
      row.appendChild(rmBtn);
      container.appendChild(row);
    });
  }

  function renderHomeworkScheduleRows(prof) {
    const container = $("vp-hw-schedules-list");
    container.textContent = "";
    const schedules = (prof.homework_mode && prof.homework_mode.schedules) || [];
    if (schedules.length === 0) {
      container.appendChild(el("div", { className: "muted" }, "No recurring homework windows configured."));
      return;
    }
    schedules.forEach((s, idx) => {
      const row = el("div", { className: "list-row" });
      const inpDays = el("input", {
        type: "text",
        value: (s.days || []).join(","),
        placeholder: "Mon,Tue,Wed,Thu",
      });
      const inpStart = el("input", { type: "text", value: s.start || "15:30", placeholder: "15:30" });
      const inpEnd = el("input", { type: "text", value: s.end || "17:00", placeholder: "17:00" });
      inpDays.oninput = () => {
        s.days = inpDays.value.split(",").map((x) => x.trim()).filter(Boolean);
        syncRawPolicyTextarea();
      };
      inpStart.oninput = () => { s.start = inpStart.value.trim(); syncRawPolicyTextarea(); };
      inpEnd.oninput = () => { s.end = inpEnd.value.trim(); syncRawPolicyTextarea(); };
      const rmBtn = el("button", { type: "button", className: "btn btn-ghost btn-sm" }, "Remove");
      rmBtn.onclick = () => {
        prof.homework_mode.schedules.splice(idx, 1);
        renderHomeworkScheduleRows(prof);
        syncRawPolicyTextarea();
      };
      row.appendChild(inpDays);
      row.appendChild(inpStart);
      row.appendChild(inpEnd);
      row.appendChild(rmBtn);
      container.appendChild(row);
    });
  }

  function renderDnsServices(prof) {
    const container = $("vp-dns-services");
    container.textContent = "";
    const bundles = (state.policy && state.policy.service_bundles) || {};
    const enabledMap = (prof.dns && prof.dns.enabled_services) || {};
    const names = Array.from(new Set(Object.keys(bundles).concat(Object.keys(enabledMap)))).sort();

    names.forEach((svc) => {
      const lbl = el("label", { className: "service-pill" });
      const cb = el("input", { type: "checkbox", checked: enabledMap[svc] !== false });
      cb.onchange = () => {
        if (!prof.dns) prof.dns = { safe_search_enforced: true, enabled_services: {}, custom_allow: [], custom_block: [] };
        if (!prof.dns.enabled_services) prof.dns.enabled_services = {};
        prof.dns.enabled_services[svc] = cb.checked;
        syncRawPolicyTextarea();
      };
      lbl.appendChild(cb);
      lbl.appendChild(el("span", null, svc));
      container.appendChild(lbl);
    });
  }

  function applyVisualInputsToProfile() {
    const prof = currentEditedProfile();
    if (!prof) return;
    if ($("vp-display-name") && $("vp-display-name").value.trim()) {
      prof.display_name = $("vp-display-name").value.trim();
    }
    if ($("vp-auto-match-usernames")) {
      prof.auto_match_usernames = splitLinesList($("vp-auto-match-usernames").value);
    }

    prof.budgets.weekday_minutes = Math.max(0, Number($("vp-weekday-mins").value) || 0);
    prof.budgets.weekend_minutes = Math.max(0, Number($("vp-weekend-mins").value) || 0);
    prof.budgets.time_bank.enabled = $("vp-bank-enabled").checked;
    prof.budgets.time_bank.rollover_percent = Math.min(100, Math.max(0, Number($("vp-bank-pct").value) || 0));
    prof.budgets.time_bank.max_bank_minutes = Math.max(0, Number($("vp-bank-max").value) || 0);

    prof.curfews.weekday.allow_start = $("vp-curfew-wd-start").value.trim();
    prof.curfews.weekday.allow_end = $("vp-curfew-wd-end").value.trim();
    prof.curfews.weekend.allow_start = $("vp-curfew-we-start").value.trim();
    prof.curfews.weekend.allow_end = $("vp-curfew-we-end").value.trim();

    prof.trust_mode = $("vp-trust-mode").checked;
    prof.holiday_override_active = $("vp-holiday-active").checked;
    if (!prof.homework_mode) prof.homework_mode = { enabled_manual: false, schedules: [], allowed_apps: [], allowed_service_bundles: [], allowed_domains: [] };
    prof.homework_mode.enabled_manual = $("vp-homework-manual").checked;
    if ($("vp-hw-allowed-apps")) prof.homework_mode.allowed_apps = splitLinesOnly($("vp-hw-allowed-apps").value);
    if ($("vp-hw-allowed-domains")) prof.homework_mode.allowed_domains = splitLinesList($("vp-hw-allowed-domains").value);

    if (!prof.install_whitelist) prof.install_whitelist = { path_globs: [], sha256_hashes: [], authenticode_publishers: [] };
    if ($("vp-wl-paths")) prof.install_whitelist.path_globs = splitLinesOnly($("vp-wl-paths").value);
    if ($("vp-wl-hashes")) prof.install_whitelist.sha256_hashes = splitLinesList($("vp-wl-hashes").value);
    if ($("vp-wl-publishers")) prof.install_whitelist.authenticode_publishers = splitLinesOnly($("vp-wl-publishers").value);

    prof.hardware_controls.mic_curfew_disable = $("vp-hw-mic").checked;
    prof.hardware_controls.webcam_curfew_disable = $("vp-hw-cam").checked;
    prof.hardware_controls.mic_alert_after_curfew = $("vp-hw-mic-alert").checked;
    prof.hardware_controls.night_audio_mute = $("vp-hw-mute").checked;

    prof.dns.safe_search_enforced = $("vp-dns-safesearch").checked;
    prof.dns.custom_allow = splitLinesList($("vp-dns-allow").value);
    prof.dns.custom_block = splitLinesList($("vp-dns-block").value);

    syncRawPolicyTextarea();
  }

  function syncRawPolicyTextarea() {
    if (state.policy) {
      $("policy-editor").value = JSON.stringify(state.policy, null, 2);
    }
  }

  async function savePolicyObject(policyObj) {
    const res = await apiFetch("/api/v1/policy", {
      method: "PUT",
      body: JSON.stringify({ policy: policyObj }),
    });
    showToast("Policy saved (" + res.revision_id + ") & pushed to " + res.pushed_machines.length + " agents");
    await Promise.all([loadOverview(), loadPolicyAndRules(), loadAudit()]);
  }

  async function loadAccounts() {
    const data = await apiFetch("/api/v1/accounts");
    state.accounts = data.accounts || [];
    renderAccountsBindingTable();
    renderAgentsList();
  }

  async function setAccountDisposition(acct, disposition) {
    try {
      await apiFetch("/api/v1/accounts/disposition", {
        method: "POST",
        body: JSON.stringify({
          machine_id: acct.machine_id,
          os_user_id: acct.os_user_id,
          disposition,
          username: acct.username,
        }),
      });
      const labelMap = {
        exempt_admin: "marked as Exempt Admin",
        ignored: "ignored",
        unassigned: "restored",
      };
      showToast(acct.username + " " + (labelMap[disposition] || disposition) + " & pushed policy");
      await Promise.all([loadAccounts(), loadOverview(), loadPolicyAndRules(), loadAudit()]);
    } catch (err) {
      reportErr(err);
    }
  }

  function renderAccountStatusBadge(acct) {
    if (acct.status === "exempt_admin") {
      return el(
        "span",
        { className: "badge ok" },
        acct.exempt_source === "manual" ? "Exempt Admin (Manual)" : "Exempt Admin (OS)"
      );
    }
    if (acct.status === "ignored") {
      return el("span", { className: "badge" }, "Ignored");
    }
    if (acct.status === "bound") {
      return el("span", { className: "badge info" }, "Bound -> " + acct.bound_profile_id);
    }
    return el("span", { className: "badge warn" }, "Unassigned");
  }

  function buildBindControlCell(acct) {
    const td = el("td");
    if (acct.status === "exempt_admin" && acct.exempt_source !== "manual") {
      td.appendChild(el("span", { className: "badge ok" }, "Protected (OS Admin)"));
      return td;
    }

    const wrap = el("div", { className: "inline-cluster" });
    if (acct.status === "exempt_admin" && acct.exempt_source === "manual") {
      const btnClear = el("button", { type: "button", className: "btn btn-secondary btn-sm" }, "Clear Override");
      btnClear.onclick = () => setAccountDisposition(acct, "unassigned");
      const btnIgnore = el("button", { type: "button", className: "btn btn-ghost btn-sm" }, "Ignore");
      btnIgnore.onclick = () => setAccountDisposition(acct, "ignored");
      wrap.appendChild(btnClear);
      wrap.appendChild(btnIgnore);
      td.appendChild(wrap);
      return td;
    }

    if (acct.status === "ignored") {
      const btnRestore = el("button", { type: "button", className: "btn btn-secondary btn-sm" }, "Restore");
      btnRestore.onclick = () => setAccountDisposition(acct, "unassigned");
      const btnExempt = el("button", { type: "button", className: "btn btn-ghost btn-sm" }, "Set Exempt Admin");
      btnExempt.onclick = () => setAccountDisposition(acct, "exempt_admin");
      wrap.appendChild(btnRestore);
      wrap.appendChild(btnExempt);
      td.appendChild(wrap);
      return td;
    }

    if (acct.bound_profile_id) {
      const btnUnbind = el("button", { type: "button", className: "btn btn-secondary btn-sm" }, "Unbind");
      btnUnbind.onclick = async () => {
        try {
          await apiFetch("/api/v1/accounts/unbind", {
            method: "POST",
            body: JSON.stringify({ machine_id: acct.machine_id, os_user_id: acct.os_user_id }),
          });
          showToast("Unbound " + acct.username + " (" + acct.os_user_id + ")");
          await Promise.all([loadAccounts(), loadOverview(), loadPolicyAndRules(), loadAudit()]);
        } catch (err) {
          reportErr(err);
        }
      };
      wrap.appendChild(btnUnbind);
    } else {
      const profiles = (state.policy && state.policy.profiles) || (state.overview && state.overview.profiles) || [];
      if (profiles.length === 0) {
        wrap.appendChild(el("span", { className: "muted" }, "Add a kid profile first"));
      } else {
        const sel = el("select");
        profiles.forEach((p) => {
          sel.appendChild(el("option", { value: p.profile_id }, p.display_name));
        });
        const btnBind = el("button", { type: "button", className: "btn btn-primary btn-sm" }, "1-Click Bind");
        btnBind.onclick = async () => {
          try {
            await apiFetch("/api/v1/accounts/bind", {
              method: "POST",
              body: JSON.stringify({
                machine_id: acct.machine_id,
                os_user_id: acct.os_user_id,
                profile_id: sel.value,
                username: acct.username,
              }),
            });
            showToast("Bound " + acct.username + " -> " + sel.value + " & pushed policy");
            await Promise.all([loadAccounts(), loadOverview(), loadPolicyAndRules(), loadAudit()]);
          } catch (err) {
            reportErr(err);
          }
        };
        wrap.appendChild(sel);
        wrap.appendChild(btnBind);
      }
    }

    const btnExempt = el("button", { type: "button", className: "btn btn-ghost btn-sm" }, "Set Exempt Admin");
    btnExempt.onclick = () => setAccountDisposition(acct, "exempt_admin");
    const btnIgnore = el("button", { type: "button", className: "btn btn-ghost btn-sm" }, "Ignore");
    btnIgnore.onclick = () => setAccountDisposition(acct, "ignored");
    wrap.appendChild(btnExempt);
    wrap.appendChild(btnIgnore);
    td.appendChild(wrap);
    return td;
  }

  function renderAccountsBindingTable() {
    const tbody = $("accounts-binding-tbody");
    tbody.textContent = "";

    const ignoredCount = state.accounts.filter((a) => a.status === "ignored").length;
    const ignoredLabel = $("ignored-accounts-label");
    if (ignoredLabel) {
      ignoredLabel.textContent = "Show ignored (" + ignoredCount + ")";
    }

    // Sort unassigned first, then bound, then exempt_admin, then ignored.
    const rank = { unassigned: 0, bound: 1, exempt_admin: 2, ignored: 3 };
    const visible = state.accounts
      .filter((a) => state.showIgnoredAccounts || a.status !== "ignored")
      .slice()
      .sort((a, b) => (rank[a.status] ?? 9) - (rank[b.status] ?? 9));

    if (visible.length === 0) {
      const tr = el("tr");
      const msg =
        state.accounts.length > 0 && ignoredCount > 0 && !state.showIgnoredAccounts
          ? "All reported accounts are ignored. Check \"Show ignored\" to view them."
          : "No accounts reported by agents yet.";
      const td = el("td", { colspan: "5", className: "muted" }, msg);
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }

    visible.forEach((a) => {
      const tr = el("tr");
      const tdPc = el("td");
      const pcCluster = el("div", { className: "inline-cluster" });
      pcCluster.appendChild(el("span", null, a.machine_id));
      if (a.os_family) {
        pcCluster.appendChild(createOsBadge(a.os_family, a.arch));
      }
      tdPc.appendChild(pcCluster);
      tr.appendChild(tdPc);
      tr.appendChild(el("td", null, a.username + (a.display_name && a.display_name !== a.username ? " (" + a.display_name + ")" : "")));
      tr.appendChild(el("td", { className: "mono-inline" }, a.os_user_id));

      const tdStatus = el("td");
      tdStatus.appendChild(renderAccountStatusBadge(a));
      tr.appendChild(tdStatus);
      tr.appendChild(buildBindControlCell(a));
      tbody.appendChild(tr);
    });
  }

  async function loadAudit() {
    const data = await apiFetch("/api/v1/audit?limit=120");
    $("audit-chain-pill").textContent = data.chain_valid ? "Chain: Verified" : "Chain: TAMPERED";
    const tbody = $("audit-tbody");
    tbody.textContent = "";
    (data.entries || []).forEach((e) => {
      const tr = el("tr");
      [
        String(e.seq),
        formatEpoch(e.ts_epoch),
        e.actor_name + " (" + e.actor_parent_id + ")",
        e.action,
        e.target,
        e.entry_hash.slice(0, 16) + "...",
      ].forEach((val, idx) => {
        tr.appendChild(el("td", idx === 5 ? { className: "mono-inline" } : null, val));
      });
      tbody.appendChild(tr);
    });
  }

  async function loadOfflineTotp() {
    const data = await apiFetch("/api/v1/offline-totp");
    renderSvgSafe($("offline-totp-qr"), data.qr_svg);
    $("offline-totp-secret").textContent = "Secret: " + data.secret_base32 + "\nURI: " + data.otpauth_uri;
  }

  async function loadSessions() {
    const data = await apiFetch("/api/v1/auth/sessions");
    state.sessions = data.sessions || [];
    const tbody = $("sessions-tbody");
    tbody.textContent = "";
    const active = state.sessions.filter((s) => !s.revoked);
    if (active.length === 0) {
      const tr = el("tr");
      tr.appendChild(el("td", { colspan: "4", className: "muted" }, "No active parent sessions."));
      tbody.appendChild(tr);
      return;
    }
    active.forEach((s) => {
      const tr = el("tr");
      tr.appendChild(el("td", null, s.parent_id));
      tr.appendChild(el("td", null, s.device_label));
      tr.appendChild(el("td", null, formatEpoch(s.expires_at)));
      const tdAct = el("td");
      const btn = el("button", { type: "button", className: "btn btn-danger btn-sm" }, "Revoke");
      btn.onclick = async () => {
        try {
          await apiFetch("/api/v1/auth/sessions/" + encodeURIComponent(s.token_sha256) + "/revoke", {
            method: "POST",
          });
          showToast("Revoked session on " + s.device_label);
          await Promise.all([loadSessions(), loadAudit()]);
        } catch (err) {
          reportErr(err);
        }
      };
      tdAct.appendChild(btn);
      tr.appendChild(tdAct);
      tbody.appendChild(tr);
    });
  }

  // -------------------------------------------------------------------------
  // VIEW 5: AGENTS, ACCOUNTS PER PC, TAMPER/OFFLINE HISTORY, SIGNED UPDATES
  // -------------------------------------------------------------------------

  async function loadAgentsTab() {
    const [machinesData, accountsData, updatesData] = await Promise.all([
      apiFetch("/api/v1/machines"),
      apiFetch("/api/v1/accounts"),
      apiFetch("/api/v1/updates"),
    ]);
    state.machinesData = machinesData;
    state.accounts = accountsData.accounts || [];
    state.updatesData = updatesData;
    state.agentUpdateStatuses = Object.assign(
      {},
      machinesData.agent_update_statuses || {},
      updatesData.agent_update_statuses || {}
    );
    const autoUpdCb = $("toggle-auto-update-agents");
    if (autoUpdCb) {
      autoUpdCb.checked = Boolean(machinesData.auto_update_on_connect);
    }
    renderAgentsList();
    renderTamperHistory();
    renderUpdates();
    renderAccountsBindingTable();
  }

  function compareSemver(a, b) {
    const parse = (raw) => {
      const clean = String(raw || "").trim().replace(/^[vV]/, "").split("+")[0];
      const [core, pre] = clean.split("-");
      const nums = core.split(".").map((n) => parseInt(n, 10) || 0);
      return { nums, pre: Boolean(pre) };
    };
    const pa = parse(a);
    const pb = parse(b);
    const len = Math.max(pa.nums.length, pb.nums.length);
    for (let i = 0; i < len; i++) {
      const va = pa.nums[i] || 0;
      const vb = pb.nums[i] || 0;
      if (va !== vb) return va > vb ? 1 : -1;
    }
    if (pa.pre !== pb.pre) return pa.pre ? -1 : 1;
    return 0;
  }

  function machineTargetId(machine) {
    if (!machine) return null;
    const os = normalizeOsFamily(machine.os_family);
    if (!os) return null;
    const rawArch = String(machine.arch || "").trim().toLowerCase();
    const arch =
      rawArch === "aarch64" || rawArch === "arm64"
        ? "arm64"
        : rawArch === "x86_64" || rawArch === "x64" || rawArch === "amd64"
        ? "x64"
        : os === "macos"
        ? "arm64"
        : "x64";
    return os + "-" + arch;
  }

  function hasBundledTemplateForTarget(targetId) {
    if (!targetId || !state.machinesData) return false;
    const list = state.machinesData.available_targets || [];
    return list.some((t) => t.id === targetId && t.available);
  }

  function latestAvailableUpdateForMachine(machine) {
    if (!machine || !machine.online) return null;
    const curVer = machine.agent_version || "0.0.0";
    const targetId = machineTargetId(machine);
    const serverVer = (state.machinesData && state.machinesData.server_version) || null;

    let best = null;
    if (serverVer && targetId && hasBundledTemplateForTarget(targetId)) {
      if (compareSemver(serverVer, curVer) > 0) {
        best = { source: "bundled", version: serverVer, target: targetId };
      }
    }

    const published = (state.updatesData && state.updatesData.updates) || [];
    published.forEach((u) => {
      if (targetId && u.target && u.target !== targetId) return;
      if (compareSemver(u.version, curVer) > 0) {
        if (!best || compareSemver(u.version, best.version) > 0) {
          best = { source: "published", version: u.version, target: u.target };
        }
      }
    });
    return best;
  }

  async function pushBundledUpdate(machineId) {
    try {
      const res = await apiFetch("/api/v1/updates/push-bundled", {
        method: "POST",
        body: JSON.stringify({ machine_id: machineId || null }),
      });
      const pushed = (res.pushed_machines || []).length;
      const skipped = (res.skipped_machines || []).length;
      if (pushed > 0) {
        showToast(
          "Pushed bundled v" +
            res.version +
            " to " +
            pushed +
            " agent(s)" +
            (skipped > 0 ? " (" + skipped + " skipped)" : "")
        );
      } else if (skipped > 0) {
        const firstReason = res.skipped_machines[0].reason || "skipped";
        showToast("No updates pushed: " + firstReason);
      } else {
        showToast("All online agents are already up to date (v" + res.version + ")");
      }
      await Promise.all([loadAgentsTab(), loadAudit()]);
    } catch (err) {
      reportErr(err);
    }
  }

  function formatRemainingDuration(totalSecs) {
    const secs = Math.max(0, Math.floor(totalSecs));
    if (secs < 60) return "<1m";
    const days = Math.floor(secs / 86400);
    const hours = Math.floor((secs % 86400) / 3600);
    const mins = Math.floor((secs % 3600) / 60);
    if (days > 0) return hours > 0 ? days + "d " + hours + "h" : days + "d";
    if (hours > 0) return mins > 0 ? hours + "h " + mins + "m" : hours + "h";
    return mins + "m";
  }

  let lastMintedProfile = null;

  function renderKeyGroups() {
    const list = $("key-groups-list");
    const select = $("enroll-group");
    if (!state.machinesData) return;
    const groups = state.machinesData.groups || [];

    if (select) {
      const prev = select.value;
      select.textContent = "";
      if (groups.length === 0) {
        select.appendChild(el("option", { value: "" }, "Create a Key Group first"));
      } else {
        groups.forEach((g) => {
          select.appendChild(el("option", { value: g.id }, g.name + " (" + g.id + ")"));
        });
        if (prev && groups.some((g) => g.id === prev)) select.value = prev;
      }
    }

    if (!list) return;
    list.textContent = "";
    if (groups.length === 0) {
      list.appendChild(
        el("div", { className: "muted" }, "No Key Groups created yet. Create a Key Group above to generate its Ed25519 CA keypair.")
      );
      return;
    }

    groups.forEach((g) => {
      const card = el("div", { className: "group-card" });
      const info = el("div", { className: "stack", style: "gap:0.25rem;" });
      const titleRow = el("div", { className: "inline-cluster" });
      titleRow.appendChild(el("strong", null, g.name));
      titleRow.appendChild(el("span", { className: "badge info" }, g.id));
      titleRow.appendChild(el("span", { className: "badge ok" }, (g.online_count || 0) + " Online"));
      info.appendChild(titleRow);
      if (g.description) {
        info.appendChild(el("div", { className: "muted" }, g.description));
      }
      info.appendChild(el("div", { className: "muted mono-inline" }, "CA SHA-256: " + (g.ca_fingerprint_sha256 || "—")));
      info.appendChild(
        el("div", { className: "muted" }, "Client Keys: " + (g.active_key_count || 0) + " active / " + (g.client_key_count || 0) + " total")
      );
      card.appendChild(info);

      if (state.parent && state.parent.role === "admin" && groups.length > 1) {
        const delBtn = el("button", { type: "button", className: "btn btn-danger btn-sm" }, "Delete Keypair");
        delBtn.onclick = async () => {
          try {
            const res = await apiFetch("/api/v1/machines/groups/" + encodeURIComponent(g.id), { method: "DELETE" });
            showToast(
              "Deleted Key Group " + g.id + " (removed " + res.removed_client_keys + " keys, disconnected " + (res.disconnected_machines || []).length + " live sessions)"
            );
            await Promise.all([loadAgentsTab(), loadOverview(), loadAudit()]);
          } catch (err) {
            reportErr(err);
          }
        };
        card.appendChild(delBtn);
      }
      list.appendChild(card);
    });
  }

  function parseEndpointHost(rawAddr) {
    const trimmed = String(rawAddr || "").trim();
    if (!trimmed) return "";
    if (trimmed.startsWith("[")) {
      const end = trimmed.indexOf("]");
      return end > 1 ? trimmed.slice(1, end).trim().toLowerCase() : "";
    }
    const idx = trimmed.lastIndexOf(":");
    const host = idx > 0 ? trimmed.slice(0, idx) : trimmed;
    return host.trim().replace(/\.$/, "").toLowerCase();
  }

  function classifyServerAddressHost(rawAddr) {
    const host = parseEndpointHost(rawAddr);
    if (!host) return null;
    const isIpv4 = /^(\d{1,3}\.){3}\d{1,3}$/.test(host);
    const isIpv6 = host.includes(":");
    if (host === "localhost" || host === "0.0.0.0" || host === "::" || host === "::1" || host.startsWith("127.")) {
      return { kind: "loopback", host };
    }
    if (isIpv4 || isIpv6) {
      return { kind: "ip", host };
    }
    const localSuffixes = [".local", ".lan", ".home", ".home.arpa", ".internal", ".localdomain", ".invalid"];
    if (!host.includes(".") || localSuffixes.some((sfx) => host.endsWith(sfx))) {
      return { kind: "local_dns", host };
    }
    return { kind: "public_dns", host };
  }

  function renderAddressWarnings() {
    const box = $("enroll-addr-warnings");
    if (!box) return;
    box.textContent = "";

    const notices = [];
    const md = state.machinesData || {};
    const behindProxy = Boolean(md.behind_reverse_proxy);
    const proxyProvider = md.reverse_proxy_provider || "Reverse Proxy";
    const httpsMismatch = !md.tls_enabled && window.location.protocol === "https:";

    if (behindProxy || httpsMismatch) {
      const who = behindProxy ? proxyProvider : "an HTTPS reverse proxy";
      notices.push({
        level: "warn",
        text:
          who +
          " detected: agents require a direct IP or DNS-only (grey-cloud / raw TCP passthrough) hostname, not an HTTPS proxy. " +
          "Do not use a proxied :443 hostname as the agent address.",
      });
    }

    const fields = [
      { label: "Primary", val: $("enroll-addr") ? $("enroll-addr").value : "" },
      { label: "Fallback", val: $("enroll-fallback-addr") ? $("enroll-fallback-addr").value : "" },
    ];
    let warnedPublicDns = false;
    fields.forEach((f) => {
      const cls = classifyServerAddressHost(f.val);
      if (!cls) return;
      if (cls.kind === "loopback") {
        notices.push({
          level: "warn",
          text:
            f.label +
            " address uses '" +
            cls.host +
            "'. Remote kids' devices cannot connect to loopback or wildcard addresses — enter a reachable LAN/public IP or DNS name.",
        });
      } else if (cls.kind === "local_dns") {
        notices.push({
          level: "warn",
          text:
            f.label +
            " address '" +
            cls.host +
            "' looks like a local-only DNS name. It cannot resolve via public DoH when the embedded DNS proxy is active — consider using your server's LAN IP as Primary or Fallback (agents also cache the last-known IP).",
        });
      } else if (cls.kind === "public_dns" && !warnedPublicDns) {
        warnedPublicDns = true;
        notices.push({
          level: "info",
          text:
            "Using DNS name '" +
            cls.host +
            "': ensure it points directly to guard-server (DNS-only / raw TCP, not Cloudflare orange-cloud or an HTTPS reverse proxy). Agents auto-exempt this domain from local DNS filtering and cache its last-known IP.",
        });
      }
    });

    if (notices.length === 0) {
      box.classList.add("hidden");
      return;
    }
    notices.forEach((n) => {
      box.appendChild(el("div", { className: "alert-banner " + n.level }, n.text));
    });
    box.classList.remove("hidden");
  }

  function renderBuilderAddressHints() {
    const addrInput = $("enroll-addr");
    const addrHint = $("enroll-addr-hint");
    if (!addrInput || !addrHint || !state.machinesData) return;

    const behindProxy = Boolean(state.machinesData.behind_reverse_proxy);
    const browserHost = window.location.hostname.includes(":")
      ? "[" + window.location.hostname + "]"
      : window.location.hostname;
    const browserPort = window.location.port || (window.location.protocol === "https:" ? "443" : "80");
    const singlePortAddr =
      !behindProxy && state.machinesData.tls_enabled && window.location.protocol === "https:" && browserHost
        ? browserHost + ":" + browserPort
        : "";
    const dedicatedRaw =
      state.machinesData.dedicated_tunnel_port && state.machinesData.tunnel_bind
        ? String(state.machinesData.tunnel_bind)
        : "";
    let dedicatedAddr = dedicatedRaw;
    let dedicatedIsWildcard = false;
    if (dedicatedRaw) {
      const idx = dedicatedRaw.lastIndexOf(":");
      const portOnly = idx >= 0 ? dedicatedRaw.slice(idx + 1) : "";
      if (dedicatedRaw.startsWith("0.0.0.0:") || dedicatedRaw.startsWith("[::]:")) {
        if (!behindProxy && browserHost && portOnly) {
          dedicatedAddr = browserHost + ":" + portOnly;
        } else {
          dedicatedIsWildcard = true;
        }
      }
    }

    if (!addrInput.value.trim()) {
      if (singlePortAddr) {
        addrInput.value = singlePortAddr;
      } else if (dedicatedAddr && !dedicatedIsWildcard) {
        addrInput.value = dedicatedAddr;
      } else if (!behindProxy && state.machinesData.tunnel_bind && !dedicatedIsWildcard) {
        addrInput.value = state.machinesData.tunnel_bind;
      }
    }

    addrHint.textContent = "";
    const chips = [];
    if (singlePortAddr) {
      chips.push({ label: "Single-port: " + singlePortAddr, addr: singlePortAddr, title: "Single-port SNI on HTTPS port" });
    }
    if (dedicatedAddr && !dedicatedIsWildcard && dedicatedAddr !== singlePortAddr) {
      chips.push({ label: "Dedicated port: " + dedicatedAddr, addr: dedicatedAddr, title: "Dedicated mTLS agent port" });
    }
    if (chips.length > 0) {
      addrHint.appendChild(el("span", null, "Use:"));
      chips.forEach((c) => {
        const btn = el("button", { type: "button", className: "addr-chip", title: c.title }, c.label);
        btn.onclick = () => {
          addrInput.value = c.addr;
          renderAddressWarnings();
        };
        addrHint.appendChild(btn);
      });
    }
    renderAddressWarnings();
  }

  function renderAgentsList() {
    const container = $("agents-list");
    if (!container || !state.machinesData) return;
    container.textContent = "";

    renderKeyGroups();
    renderBuilderAddressHints();

    const keys = state.machinesData.keys || [];
    const machines = state.machinesData.machines || [];
    const groups = state.machinesData.groups || [];
    const groupNames = {};
    groups.forEach((g) => {
      groupNames[g.id] = g.name;
    });
    const byCert = {};
    machines.forEach((m) => {
      byCert[m.cert_sha256] = m;
    });
    const serverNow = Number(state.machinesData.server_now_epoch || Math.floor(Date.now() / 1000));

    const targetSelect = $("enroll-target");
    if (targetSelect && Array.isArray(state.machinesData.available_targets) && state.machinesData.available_targets.length > 0) {
      const prevVal = targetSelect.value;
      targetSelect.textContent = "";
      const osGroups = [
        { os: "windows", label: "Windows" },
        { os: "linux", label: "Linux" },
        { os: "macos", label: "macOS" },
      ];
      osGroups.forEach((grp) => {
        const items = state.machinesData.available_targets.filter((t) => t.os === grp.os);
        if (items.length === 0) return;
        const optGroup = document.createElement("optgroup");
        optGroup.label = grp.label;
        items.forEach((t) => {
          const opt = document.createElement("option");
          opt.value = t.id;
          const sz = t.embedded_compressed_bytes
            ? " (" + (t.embedded_compressed_bytes / 1048576).toFixed(1) + " MB)"
            : "";
          opt.textContent =
            t.label +
            (t.available ? sz : " [not bundled — use multi-OS release or place in templates/]");
          opt.disabled = !t.available;
          optGroup.appendChild(opt);
        });
        targetSelect.appendChild(optGroup);
      });
      const list = state.machinesData.available_targets;
      if (prevVal && list.some((t) => t.id === prevVal && t.available)) {
        targetSelect.value = prevVal;
      } else {
        const firstAvail =
          list.find((t) => t.is_default && t.available) || list.find((t) => t.available);
        if (firstAvail) targetSelect.value = firstAvail.id;
      }
    }

    // Render 1-click Fleet Update Banner when 1+ online agents can be updated from the server.
    const fleetBar = $("fleet-update-bar");
    if (fleetBar) {
      const outdatedOnline = machines.filter((m) => Boolean(latestAvailableUpdateForMachine(m)));
      const serverVer = state.machinesData.server_version || "";
      if (outdatedOnline.length > 0 && state.parent && state.parent.role === "admin") {
        fleetBar.textContent = "";
        const info = el("div", { className: "stack", style: "gap:0.15rem;" });
        info.appendChild(
          el(
            "strong",
            null,
            outdatedOnline.length +
              " online agent" +
              (outdatedOnline.length === 1 ? "" : "s") +
              " can be updated" +
              (serverVer ? " to v" + serverVer : "")
          )
        );
        info.appendChild(
          el(
            "span",
            { className: "muted" },
            outdatedOnline.map((m) => m.machine_id + " (v" + (m.agent_version || "?") + ")").join(", ")
          )
        );
        fleetBar.appendChild(info);
        const btnAll = el(
          "button",
          { type: "button", className: "btn btn-primary btn-sm" },
          "Update All Outdated Agents"
        );
        btnAll.onclick = () => pushBundledUpdate(null);
        fleetBar.appendChild(btnAll);
        fleetBar.classList.remove("hidden");
      } else {
        fleetBar.classList.add("hidden");
      }
    }

    if (keys.length === 0 && machines.length === 0) {
      container.appendChild(
        el("div", { className: "muted" }, "No machines enrolled yet. Use the form above to build a server-signed client executable.")
      );
      return;
    }

    keys.forEach((k) => {
      const live = byCert[k.cert_sha256];
      const machineId = live ? live.machine_id : k.device_name;
      const isFleet = Boolean(k.is_enrollment_key);
      const expEpoch = k.enrollment_expires_at != null ? Number(k.enrollment_expires_at) : null;
      const isExpired = isFleet && !k.revoked && expEpoch !== null && serverNow >= expEpoch;
      const enrolledCount = Number(k.enrolled_count || 0);
      const maxEnrolls = k.max_enrollments != null ? Number(k.max_enrollments) : null;
      const capReached = isFleet && maxEnrolls !== null && enrolledCount >= maxEnrolls;
      const ageSecs = Math.max(0, serverNow - Number(k.created_at || serverNow));
      const noExpiryActive = isFleet && !k.revoked && !isExpired && expEpoch === null;
      const activeOver7d = isFleet && !k.revoked && !isExpired && ageSecs >= 7 * 86400;

      const card = el("div", { className: "agent-card" });

      const head = el("div", { className: "row-between" });
      const titleWrap = el("div", { className: "inline-cluster" });
      titleWrap.appendChild(el("strong", null, machineId));
      if (live && live.os_family) {
        titleWrap.appendChild(createOsBadge(live.os_family, live.arch));
      }
      titleWrap.appendChild(el("span", { className: "muted" }, k.label + " · Key " + k.id));
      titleWrap.appendChild(el("span", { className: "badge info" }, groupNames[k.group_id] || k.group_id));

      if (k.revoked) {
        titleWrap.appendChild(el("span", { className: "badge sev-critical" }, "Revoked"));
        if (isFleet) titleWrap.appendChild(el("span", { className: "badge" }, "Fleet Installer"));
      } else if (isExpired) {
        titleWrap.appendChild(el("span", { className: "badge sev-critical" }, "Expired"));
        titleWrap.appendChild(el("span", { className: "badge" }, "Fleet Installer"));
      } else if (isFleet) {
        titleWrap.appendChild(el("span", { className: "badge purple" }, "Fleet Installer (Auto-Hostname)"));
      } else if (live && live.online) {
        titleWrap.appendChild(el("span", { className: "status-pill online" }, "Online"));
      } else {
        titleWrap.appendChild(el("span", { className: "status-pill offline" }, "Offline"));
      }

      if (isFleet) {
        const countText =
          maxEnrolls !== null
            ? enrolledCount + "/" + maxEnrolls + " enrolled" + (capReached ? " — Cap Reached" : "")
            : enrolledCount + " enrolled";
        titleWrap.appendChild(el("span", { className: capReached ? "badge warn" : "badge info" }, countText));
        if (!k.revoked && !isExpired) {
          if (expEpoch !== null) {
            titleWrap.appendChild(el("span", { className: "badge" }, "Expires in " + formatRemainingDuration(expEpoch - serverNow)));
          } else {
            titleWrap.appendChild(el("span", { className: "badge warn" }, "No Expiry"));
          }
        }
      }
      if (k.enrolled_via_key_id) {
        titleWrap.appendChild(el("span", { className: "badge purple" }, "Auto-Enrolled"));
      }
      if (k.auto_persist) {
        titleWrap.appendChild(el("span", { className: "badge" }, "Auto-Persist"));
      }
      head.appendChild(titleWrap);

      const right = el("div", { className: "inline-cluster" });
      if (!isFleet) {
        right.appendChild(el("span", { className: "badge" }, "v" + ((live && live.agent_version) || "—")));
        right.appendChild(el("span", { className: "badge" }, "rev: " + ((live && live.active_revision_id) || "—")));
      }
      right.appendChild(el("span", { className: "muted" }, "Seen: " + formatEpoch(live ? live.last_seen_epoch : k.last_seen_epoch)));
      if (state.parent && state.parent.role === "admin") {
        if (!isFleet && live && live.online) {
          const availUpd = latestAvailableUpdateForMachine(live);
          if (availUpd) {
            const updBtn = el(
              "button",
              { type: "button", className: "btn btn-success btn-sm" },
              "Update to v" + availUpd.version
            );
            updBtn.onclick = async () => {
              updBtn.disabled = true;
              try {
                if (availUpd.source === "bundled") {
                  await pushBundledUpdate(machineId);
                } else {
                  await apiFetch("/api/v1/updates/" + encodeURIComponent(availUpd.version) + "/push", {
                    method: "POST",
                    body: JSON.stringify({
                      machine_id: machineId,
                      target: availUpd.target,
                      inline_payload: true,
                    }),
                  });
                  showToast("Pushed v" + availUpd.version + " to " + machineId);
                  await Promise.all([loadAgentsTab(), loadAudit()]);
                }
              } catch (err) {
                updBtn.disabled = false;
                reportErr(err);
              }
            };
            right.appendChild(updBtn);
          }

          const rcBtn = el(
            "button",
            { type: "button", className: "btn btn-primary btn-sm" },
            "Remote Control"
          );
          rcBtn.onclick = () => openRemoteControlForMachine(machineId);
          right.appendChild(rcBtn);
        }
        if (!k.revoked) {
          const revBtn = el("button", { type: "button", className: "btn btn-warn btn-sm" }, "Revoke Key");
          revBtn.onclick = async () => {
            try {
              await apiFetch("/api/v1/machines/" + encodeURIComponent(k.id) + "/revoke", { method: "POST" });
              showToast("Revoked key " + k.id);
              await Promise.all([loadAgentsTab(), loadOverview(), loadAudit()]);
            } catch (err) {
              reportErr(err);
            }
          };
          right.appendChild(revBtn);
        }
        const delBtn = el("button", { type: "button", className: "btn btn-danger btn-sm" }, "Delete");
        delBtn.onclick = async () => {
          try {
            await apiFetch("/api/v1/machines/" + encodeURIComponent(k.id), { method: "DELETE" });
            showToast("Deleted key " + k.id);
            await Promise.all([loadAgentsTab(), loadOverview(), loadAudit()]);
          } catch (err) {
            reportErr(err);
          }
        };
        right.appendChild(delBtn);
      }
      head.appendChild(right);
      card.appendChild(head);

      let metaLine = "Server: " + (k.server_addr || "—");
      if (k.fallback_server_addr) metaLine += " | Fallback: " + k.fallback_server_addr;
      if (k.last_hostname) metaLine += " | Host: " + k.last_hostname;
      if (isFleet && expEpoch !== null) metaLine += " | Expires: " + formatEpoch(expEpoch);
      card.appendChild(el("div", { className: "muted mono-inline" }, metaLine));

      const updStatus = !isFleet ? state.agentUpdateStatuses[machineId] : null;
      if (updStatus) {
        const bannerKind =
          updStatus.stage === "failed"
            ? "error"
            : updStatus.stage === "completed"
            ? "info"
            : "warn";
        card.appendChild(
          el(
            "div",
            { className: "alert-banner " + bannerKind, style: "font-size:0.8rem;" },
            "Update (" +
              updStatus.stage +
              (updStatus.version ? " · v" + updStatus.version : "") +
              "): " +
              (updStatus.detail || "") +
              (updStatus.updated_at ? " · " + formatEpoch(updStatus.updated_at) : "")
          )
        );
      }

      if (isFleet) {
        if (noExpiryActive || activeOver7d) {
          const why =
            noExpiryActive && activeOver7d
              ? "This fleet enrollment key has no expiration and has been active for over 7 days."
              : noExpiryActive
              ? "This fleet enrollment key has no expiration set."
              : "This fleet enrollment key has been active for over 7 days.";
          card.appendChild(
            el(
              "div",
              { className: "fleet-warn-banner" },
              "Security warning: " + why + " Revoke it once your rollout finishes. Revoking or expiring this enrollment key never disconnects already-enrolled computers."
            )
          );
        } else if (!k.revoked && !isExpired) {
          card.appendChild(
            el("div", { className: "muted" }, "Revoking or letting this enrollment key expire stops new enrollments but never disconnects already-enrolled computers.")
          );
        }
      }

      if (!isFleet) {
        // Live sessions & Per-Client Command Bar
        const liveSessions = ((state.machinesData.live_kid_statuses || {})[machineId]) || [];
        if (liveSessions.length > 0) {
          const sessRow = el("div", { className: "inline-cluster" });
          liveSessions.forEach((s) => {
            const parts = [s.profile_id + ": " + s.remaining_minutes + "m left"];
            if (s.active_app) parts.push(s.active_app);
            if (s.is_locked) parts.push("LOCKED");
            if (s.homework_mode_active) parts.push("HW");
            if (s.mic_active) parts.push("MIC");
            sessRow.appendChild(el("span", { className: "badge info" }, parts.join(" · ")));
          });
          card.appendChild(sessRow);
        }

        const allProfiles = (state.policy && state.policy.profiles) || (state.overview && state.overview.profiles) || [];
        const pcAccounts = state.accounts.filter((a) => a.machine_id === machineId);
        if (allProfiles.length > 0) {
          const ctrlBar = el("div", { className: "client-controls-bar" });
          const targetSel = el("select", { "aria-label": "Target profile for per-client command" });
          allProfiles.forEach((p) => {
            targetSel.appendChild(el("option", { value: p.profile_id }, p.display_name));
          });
          const defaultPid =
            (liveSessions[0] && liveSessions[0].profile_id) ||
            (pcAccounts.find((a) => a.bound_profile_id) && pcAccounts.find((a) => a.bound_profile_id).bound_profile_id) ||
            allProfiles[0].profile_id;
          if (allProfiles.some((p) => p.profile_id === defaultPid)) targetSel.value = defaultPid;

          const getTargetProf = () => allProfiles.find((p) => p.profile_id === targetSel.value) || allProfiles[0];
          ctrlBar.appendChild(el("span", { className: "muted" }, "PC Controls:"));
          ctrlBar.appendChild(targetSel);

          const btnLock = el("button", { type: "button", className: "btn btn-danger btn-sm" }, "Lock PC");
          btnLock.onclick = () => runKidAction(targetSel.value, { action: "lock", machine_id: machineId, reason: "Parent per-PC lock" });
          ctrlBar.appendChild(btnLock);

          const btnBonus = el("button", { type: "button", className: "btn btn-success btn-sm" }, "+30m");
          btnBonus.onclick = () => runKidAction(targetSel.value, { action: "grant_bonus", minutes: 30, machine_id: machineId });
          ctrlBar.appendChild(btnBonus);

          const btnHwOn = el("button", { type: "button", className: "btn btn-warn btn-sm" }, "Homework ON");
          btnHwOn.onclick = () => runKidAction(targetSel.value, { action: "toggle_homework", enabled: true, machine_id: machineId });
          ctrlBar.appendChild(btnHwOn);

          const btnHwOff = el("button", { type: "button", className: "btn btn-ghost btn-sm" }, "HW OFF");
          btnHwOff.onclick = () => runKidAction(targetSel.value, { action: "toggle_homework", enabled: false, machine_id: machineId });
          ctrlBar.appendChild(btnHwOff);

          const btnSnap = el("button", { type: "button", className: "btn btn-secondary btn-sm" }, "Snapshot");
          btnSnap.onclick = () => runKidAction(targetSel.value, { action: "request_snapshot", machine_id: machineId, reason: "Parent per-PC safety check" });
          ctrlBar.appendChild(btnSnap);

          const btnInst = el("button", { type: "button", className: "btn btn-secondary btn-sm" }, "Install Mode");
          btnInst.onclick = () => {
            const tp = getTargetProf();
            openInstallModal(tp.profile_id, tp.display_name, machineId);
          };
          ctrlBar.appendChild(btnInst);

          const btnOv = el("button", { type: "button", className: "btn btn-ghost btn-sm" }, "Device Override");
          btnOv.onclick = () => {
            state.selectedProfileId = targetSel.value;
            state.pendingOverrideMachine = machineId;
            switchTab("policy");
          };
          ctrlBar.appendChild(btnOv);
          card.appendChild(ctrlBar);
        }

        // OS Lockdown remote 1-click Verify / Apply / Revert bar
        const ld = (state.machinesData.lockdown_statuses || {})[machineId] || null;
        const isOnline = Boolean(live && live.online);
        const ldBar = el("div", { className: "lockdown-bar" });
        const ldRow = el("div", { className: "row-between" });
        const ldLeft = el("div", { className: "inline-cluster" });
        ldLeft.appendChild(el("strong", { style: "font-size:0.86rem;" }, "OS Lockdown"));
        if (!ld) {
          ldLeft.appendChild(el("span", { className: "badge" }, "Not Checked"));
        } else if (!ld.ok) {
          ldLeft.appendChild(el("span", { className: "badge sev-critical" }, "Failed"));
        } else if (ld.action === "revert" && ld.compliant === false) {
          ldLeft.appendChild(el("span", { className: "badge" }, "Reverted"));
        } else if (ld.compliant === true) {
          ldLeft.appendChild(el("span", { className: "badge ok" }, "Hardened"));
        } else if (ld.compliant === false) {
          ldLeft.appendChild(el("span", { className: "badge warn" }, "Needs Attention"));
        } else {
          ldLeft.appendChild(el("span", { className: "badge info" }, "Done"));
        }
        if (ld) {
          ldLeft.appendChild(
            el("span", { className: "muted", style: "font-size:0.82rem;" }, ld.summary + " · " + formatEpoch(ld.executed_at_epoch))
          );
        }
        ldRow.appendChild(ldLeft);

        if (state.parent && state.parent.role === "admin") {
          const ldBtns = el("div", { className: "inline-cluster" });
          const triggerLockdown = async (action, label) => {
            if (action === "apply" && !window.confirm("Apply OS lockdown (firewall DNS blocks, browser DoH/SafeSearch policies, UAC/MSI hardening) on '" + machineId + "'?")) {
              return;
            }
            if (action === "revert" && !window.confirm("Revert OS lockdown settings on '" + machineId + "'?")) {
              return;
            }
            try {
              await apiFetch("/api/v1/machines/" + encodeURIComponent(machineId) + "/lockdown", {
                method: "POST",
                body: JSON.stringify({ action }),
              });
              showToast("Sent lockdown " + label + " to " + machineId + "...");
            } catch (err) {
              reportErr(err);
            }
          };

          const mkLdBtn = (cls, text, action, label) => {
            const attrs = { type: "button", className: cls, disabled: !isOnline };
            if (!isOnline) attrs.title = "Agent must be online to run remote lockdown";
            const btn = el("button", attrs, text);
            btn.onclick = () => triggerLockdown(action, label);
            return btn;
          };
          ldBtns.appendChild(mkLdBtn("btn btn-secondary btn-sm", "Verify", "verify", "verify"));
          ldBtns.appendChild(mkLdBtn("btn btn-warn btn-sm", "Apply Lockdown", "apply", "apply"));
          ldBtns.appendChild(mkLdBtn("btn btn-ghost btn-sm", "Revert Lockdown", "revert", "revert"));
          ldRow.appendChild(ldBtns);
        }
        ldBar.appendChild(ldRow);

        if (ld && ld.manual_steps_note) {
          ldBar.appendChild(el("div", { className: "alert-banner info", style: "font-size:0.8rem;" }, ld.manual_steps_note));
        }
        if (ld && ld.output_excerpt) {
          const det = document.createElement("details");
          const sum = document.createElement("summary");
          sum.className = "muted";
          sum.style.cursor = "pointer";
          sum.style.fontSize = "0.8rem";
          sum.textContent = "Show script output";
          det.appendChild(sum);
          det.appendChild(el("pre", { className: "lockdown-output" }, ld.output_excerpt));
          ldBar.appendChild(det);
        }
        card.appendChild(ldBar);

        // Nested discovered accounts for this PC — collapsed by default when no new assignments are needed.
        if (pcAccounts.length === 0) {
          card.appendChild(el("div", { className: "muted" }, "No local accounts reported by this agent yet."));
        } else {
          const unassignedCount = pcAccounts.filter((a) => a.status === "unassigned").length;
          const boundCount = pcAccounts.filter((a) => a.status === "bound").length;
          const exemptCount = pcAccounts.filter((a) => a.status === "exempt_admin").length;
          const ignoredCount = pcAccounts.filter((a) => a.status === "ignored").length;

          const hasPref = Object.prototype.hasOwnProperty.call(state.agentAccountsOpen, machineId);
          const shouldOpen = hasPref ? Boolean(state.agentAccountsOpen[machineId]) : unassignedCount > 0;

          const det = el("details", { className: "agent-accounts-details" });
          if (shouldOpen) det.open = true;
          det.addEventListener("toggle", () => {
            state.agentAccountsOpen[machineId] = det.open;
          });

          const summary = el("summary");
          const sumLeft = el("div", { className: "inline-cluster" });
          sumLeft.appendChild(el("span", { className: "agent-accounts-chevron", "aria-hidden": "true" }, "▸"));
          sumLeft.appendChild(el("span", null, "User Accounts (" + pcAccounts.length + ")"));
          if (unassignedCount > 0) {
            sumLeft.appendChild(
              el("span", { className: "badge warn" }, unassignedCount + " unassigned — action needed")
            );
          } else {
            sumLeft.appendChild(el("span", { className: "badge ok" }, "All assigned"));
          }
          summary.appendChild(sumLeft);

          const sumRight = el("div", { className: "inline-cluster" });
          if (boundCount > 0) sumRight.appendChild(el("span", { className: "badge info" }, boundCount + " bound"));
          if (exemptCount > 0) sumRight.appendChild(el("span", { className: "badge" }, exemptCount + " exempt admin"));
          if (ignoredCount > 0) sumRight.appendChild(el("span", { className: "badge" }, ignoredCount + " ignored"));
          summary.appendChild(sumRight);
          det.appendChild(summary);

          const wrap = el("div", { className: "table-wrap" });
          const tbl = el("table");
          const thead = el("thead");
          const htr = el("tr");
          ["Account", "OS User ID", "Status", "Action"].forEach((h) => htr.appendChild(el("th", null, h)));
          thead.appendChild(htr);
          tbl.appendChild(thead);

          const rank = { unassigned: 0, bound: 1, exempt_admin: 2, ignored: 3 };
          const sortedPcAccts = pcAccounts.slice().sort((a, b) => (rank[a.status] ?? 9) - (rank[b.status] ?? 9));

          const tb = el("tbody");
          sortedPcAccts.forEach((acct) => {
            const tr = el("tr");
            tr.appendChild(el("td", null, acct.username));
            tr.appendChild(el("td", { className: "mono-inline" }, acct.os_user_id));
            const tdS = el("td");
            tdS.appendChild(renderAccountStatusBadge(acct));
            tr.appendChild(tdS);
            tr.appendChild(buildBindControlCell(acct));
            tb.appendChild(tr);
          });
          tbl.appendChild(tb);
          wrap.appendChild(tbl);
          det.appendChild(wrap);
          card.appendChild(det);
        }
      }

      container.appendChild(card);
    });
  }

  function renderTamperHistory() {
    const tbody = $("tamper-tbody");
    if (!tbody) return;
    tbody.textContent = "";

    const rows = state.alerts.filter(
      (a) => a.event_kind === "TamperDetected" || a.event_kind === "ClientOffline"
    );
    if (rows.length === 0) {
      const tr = el("tr");
      tr.appendChild(el("td", { colspan: "6", className: "muted" }, "No tamper or offline events recorded."));
      tbody.appendChild(tr);
      return;
    }

    rows.forEach((a) => {
      const p = a.payload_json || {};
      const tr = el("tr");
      tr.appendChild(el("td", null, formatEpoch(a.created_at)));
      tr.appendChild(el("td", null, a.machine_id));
      tr.appendChild(el("td", null, a.event_kind));
      const tdSev = el("td");
      tdSev.appendChild(el("span", { className: "badge sev-" + String(a.severity).toLowerCase() }, a.severity));
      tr.appendChild(tdSev);
      tr.appendChild(el("td", null, p.summary || p.reason || JSON.stringify(p)));

      const tdAct = el("td");
      if (!a.acknowledged) {
        const btn = el("button", { type: "button", className: "btn btn-secondary btn-sm" }, "Acknowledge");
        btn.onclick = async () => {
          try {
            await apiFetch("/api/v1/alerts/" + a.id + "/ack", { method: "POST" });
            showToast("Event #" + a.id + " acknowledged");
            await Promise.all([loadAlertsAndSnapshots(), loadOverview()]);
          } catch (err) {
            reportErr(err);
          }
        };
        tdAct.appendChild(btn);
      } else {
        tdAct.textContent = a.acked_by || "Acked";
      }
      tr.appendChild(tdAct);
      tbody.appendChild(tr);
    });
  }

  function renderUpdates() {
    if (!state.updatesData) return;
    const pk = state.updatesData.signing_pubkey_hex || "";
    const serverVer = state.updatesData.server_version || "—";
    if ($("updates-server-ver-badge")) {
      $("updates-server-ver-badge").textContent = "Server Bundled: v" + serverVer;
    }
    $("updates-pubkey-badge").textContent = "Ed25519 PubKey: " + (pk ? pk.slice(0, 16) + "..." : "—");

    const targetsBox = $("bundled-targets-badges");
    if (targetsBox) {
      targetsBox.textContent = "";
      const targets = state.updatesData.bundled_targets || (state.machinesData && state.machinesData.available_targets) || [];
      const avail = targets.filter((t) => t.available);
      if (avail.length === 0) {
        targetsBox.appendChild(
          el("span", { className: "muted" }, "No bundled guard-agent templates found — place binaries in <data_dir>/templates/ or upload manually below.")
        );
      } else {
        avail.forEach((t) => {
          targetsBox.appendChild(
            el("span", { className: "badge ok" }, t.id + " (" + formatBytes(t.embedded_compressed_bytes) + " gz)")
          );
        });
      }
    }

    const tbody = $("updates-tbody");
    tbody.textContent = "";
    const updates = state.updatesData.updates || [];
    if (updates.length === 0) {
      const tr = el("tr");
      tr.appendChild(el("td", { colspan: "6", className: "muted" }, "No signed agent updates published yet."));
      tbody.appendChild(tr);
      return;
    }

    const machines = (state.machinesData && state.machinesData.machines) || [];
    updates.forEach((u) => {
      const tr = el("tr");
      tr.appendChild(el("td", null, u.version));
      const updOs = normalizeOsFamily(u.os_family) || targetToOsFamily(u.target);
      const tdTarget = el("td");
      const targetWrap = el("div", { className: "inline-cluster" });
      targetWrap.appendChild(createOsBadge(updOs, u.arch));
      targetWrap.appendChild(el("span", { className: "mono-inline" }, u.target));
      tdTarget.appendChild(targetWrap);
      tr.appendChild(tdTarget);
      tr.appendChild(el("td", { className: "mono-inline" }, u.sha256_hex.slice(0, 16) + "..."));
      tr.appendChild(el("td", null, formatBytes(u.size_bytes)));
      tr.appendChild(el("td", null, u.release_notes || "—"));

      const tdPush = el("td");
      const wrap = el("div", { className: "inline-cluster" });
      const targetSel = el("select");
      targetSel.appendChild(
        el("option", { value: "" }, "All Matching Online Agents (" + u.target + ")")
      );
      machines.forEach((m) => {
        const mOs = normalizeOsFamily(m.os_family);
        const osMismatch = Boolean(updOs && mOs && mOs !== updOs);
        const osTag = mOs ? " · " + formatOsShortLabel(mOs) : "";
        const opt = el(
          "option",
          { value: m.machine_id, disabled: osMismatch },
          m.machine_id + osTag + (m.online ? " (online)" : " (offline)") + (osMismatch ? " [OS mismatch]" : "")
        );
        targetSel.appendChild(opt);
      });
      const pushBtn = el("button", { type: "button", className: "btn btn-primary btn-sm" }, "Push Signed Update");
      pushBtn.onclick = async () => {
        try {
          const res = await apiFetch("/api/v1/updates/" + encodeURIComponent(u.version) + "/push", {
            method: "POST",
            body: JSON.stringify({
              machine_id: targetSel.value || null,
              target: u.target,
              inline_payload: true,
            }),
          });
          showToast(
            "Pushed signed update v" + u.version + " (" + u.target + ") to " + res.delivered_machines.length + " online agent(s)"
          );
          await loadAudit();
        } catch (err) {
          reportErr(err);
        }
      };
      wrap.appendChild(targetSel);
      wrap.appendChild(pushBtn);
      tdPush.appendChild(wrap);
      tr.appendChild(tdPush);
      tbody.appendChild(tr);
    });
  }

  // -------------------------------------------------------------------------
  // VIEW 5B: REMOTE CONTROL LIVE VIEW (SINGLE CONTROL + LIVE WALL)
  // -------------------------------------------------------------------------

  function openRemoteControlForMachine(machineId) {
    state.remoteMode = "single";
    state.remoteSelectedMachine = machineId;
    switchTab("remote");
  }

  function teardownRemoteStreams() {
    const frame = $("remote-live-frame");
    if (frame) {
      frame.removeAttribute("src");
      delete frame.dataset.machine;
      frame.classList.add("hidden");
    }
    const wall = $("remote-wall-grid");
    if (wall) {
      wall.textContent = "";
    }
    const empty = $("remote-empty-state");
    if (empty) empty.classList.remove("hidden");
    const pop = $("btn-remote-popout");
    if (pop) pop.classList.add("hidden");
    const disc = $("btn-remote-disconnect");
    if (disc) disc.classList.add("hidden");
  }

  async function loadRemoteTab() {
    const machinesData = await apiFetch("/api/v1/machines");
    state.machinesData = machinesData;
    renderRemoteTab();
  }

  function renderRemoteTab() {
    if (state.activeTab !== "remote" || !state.machinesData) return;
    const machines = (state.machinesData.machines || []).slice();
    const liveStatuses = state.machinesData.live_kid_statuses || {};

    // Online machines first, then alphabetically.
    machines.sort((a, b) => {
      if (Boolean(a.online) !== Boolean(b.online)) return a.online ? -1 : 1;
      return String(a.machine_id).localeCompare(String(b.machine_id));
    });
    const onlineMachines = machines.filter((m) => m.online);
    setNavBadge("nav-remote-badge", onlineMachines.length);

    if ($("remote-online-summary")) {
      $("remote-online-summary").textContent = onlineMachines.length + " online";
    }

    document.querySelectorAll("[data-remote-mode]").forEach((chip) => {
      chip.classList.toggle("active", chip.dataset.remoteMode === state.remoteMode);
    });

    const singleLayout = $("remote-single-layout");
    const wallGrid = $("remote-wall-grid");
    const frame = $("remote-live-frame");
    const empty = $("remote-empty-state");
    const popBtn = $("btn-remote-popout");
    const discBtn = $("btn-remote-disconnect");

    if (state.remoteMode === "wall") {
      // Unmount single-control iframe before opening wall streams so machines aren't double-claimed.
      if (frame && frame.getAttribute("src")) {
        frame.removeAttribute("src");
        delete frame.dataset.machine;
        frame.classList.add("hidden");
      }
      singleLayout.classList.add("hidden");
      wallGrid.classList.remove("hidden");
      popBtn.classList.add("hidden");
      discBtn.classList.add("hidden");

      if (onlineMachines.length === 0) {
        wallGrid.textContent = "";
        wallGrid.appendChild(
          el("div", { className: "muted", style: "padding:1.5rem;" }, "No online agents available for Live Wall.")
        );
        return;
      }

      // Preserve existing wall tiles for already-online machines so live streams don't flicker on refresh.
      const onlineIds = new Set(onlineMachines.map((m) => m.machine_id));
      Array.from(wallGrid.children).forEach((child) => {
        if (!child.dataset || !onlineIds.has(child.dataset.wallMachine)) {
          child.remove();
        }
      });

      onlineMachines.forEach((m) => {
        const existing = wallGrid.querySelector('[data-wall-machine="' + m.machine_id.replace(/"/g, '\\"') + '"]');
        if (existing) return;

        const tile = el("div", { className: "rc-wall-tile" });
        tile.dataset.wallMachine = m.machine_id;

        const head = el("div", { className: "rc-wall-tile-head" });
        const left = el("div", { className: "inline-cluster" });
        left.appendChild(el("span", { className: "status-pill online" }, "Live"));
        left.appendChild(el("strong", null, m.machine_id));
        if (m.os_family) left.appendChild(createOsBadge(m.os_family, m.arch));
        const kids = liveStatuses[m.machine_id] || [];
        if (kids.length > 0 && kids[0].active_app) {
          left.appendChild(el("span", { className: "badge info" }, kids[0].profile_id + " · " + kids[0].active_app));
        }
        head.appendChild(left);

        const acts = el("div", { className: "inline-cluster" });
        const takeBtn = el("button", { type: "button", className: "btn btn-primary btn-sm" }, "Take Control");
        takeBtn.onclick = () => {
          wallGrid.textContent = "";
          state.remoteMode = "single";
          state.remoteSelectedMachine = m.machine_id;
          renderRemoteTab();
        };
        acts.appendChild(takeBtn);
        const popLink = el(
          "a",
          {
            className: "btn btn-secondary btn-sm",
            href: "/remote.html?machine=" + encodeURIComponent(m.machine_id) + "&autostart=1",
            target: "_blank",
            rel: "noopener",
          },
          "Pop Out"
        );
        acts.appendChild(popLink);
        head.appendChild(acts);
        tile.appendChild(head);

        const tileFrame = el("iframe", {
          className: "rc-wall-frame",
          title: "Live preview of " + m.machine_id,
          src:
            "/remote.html?machine=" +
            encodeURIComponent(m.machine_id) +
            "&embed=1&autostart=1&viewonly=1&fps=5&quality=55&scale=1280",
        });
        tile.appendChild(tileFrame);
        wallGrid.appendChild(tile);
      });
      return;
    }

    // Single Live Control mode
    if (wallGrid.children.length > 0) {
      wallGrid.textContent = "";
    }
    wallGrid.classList.add("hidden");
    singleLayout.classList.remove("hidden");

    // Auto-select first online machine if none selected yet.
    if (
      state.remoteSelectedMachine &&
      !onlineMachines.some((m) => m.machine_id === state.remoteSelectedMachine)
    ) {
      // Keep selection if user explicitly disconnected or machine went offline, otherwise clear frame.
      if (frame && frame.dataset.machine === state.remoteSelectedMachine) {
        frame.removeAttribute("src");
        delete frame.dataset.machine;
        frame.classList.add("hidden");
      }
      state.remoteSelectedMachine = null;
    }
    if (!state.remoteSelectedMachine && onlineMachines.length > 0) {
      state.remoteSelectedMachine = onlineMachines[0].machine_id;
    }

    const devList = $("remote-device-list");
    devList.textContent = "";
    if (machines.length === 0) {
      devList.appendChild(el("div", { className: "muted" }, "No enrolled machines yet."));
    } else {
      machines.forEach((m) => {
        const isSelected = m.machine_id === state.remoteSelectedMachine;
        const btn = el("button", {
          type: "button",
          className: "rc-device-item" + (isSelected ? " active" : ""),
          disabled: !m.online,
        });
        const top = el("div", { className: "row-between" });
        top.appendChild(el("strong", null, m.machine_id));
        top.appendChild(
          el("span", { className: "status-pill " + (m.online ? "online" : "offline") }, m.online ? "Online" : "Offline")
        );
        btn.appendChild(top);

        const meta = el("div", { className: "inline-cluster" });
        if (m.os_family) meta.appendChild(createOsBadge(m.os_family, m.arch));
        meta.appendChild(el("span", { className: "muted" }, "v" + (m.agent_version || "—")));
        btn.appendChild(meta);

        const kids = liveStatuses[m.machine_id] || [];
        if (kids.length > 0) {
          const kLine = kids
            .map((k) => k.profile_id + (k.active_app ? " · " + k.active_app : ""))
            .join(", ");
          btn.appendChild(el("div", { className: "muted", style: "font-size:0.78rem;" }, kLine));
        }

        if (m.online) {
          btn.onclick = () => {
            state.remoteSelectedMachine = m.machine_id;
            renderRemoteTab();
          };
        }
        devList.appendChild(btn);
      });
    }

    if (state.remoteSelectedMachine) {
      const mid = state.remoteSelectedMachine;
      empty.classList.add("hidden");
      frame.classList.remove("hidden");
      popBtn.href = "/remote.html?machine=" + encodeURIComponent(mid) + "&autostart=1";
      popBtn.classList.remove("hidden");
      discBtn.classList.remove("hidden");
      if (frame.dataset.machine !== mid) {
        frame.dataset.machine = mid;
        frame.src =
          "/remote.html?machine=" + encodeURIComponent(mid) + "&embed=1&autostart=1";
      }
    } else {
      frame.removeAttribute("src");
      delete frame.dataset.machine;
      frame.classList.add("hidden");
      empty.classList.remove("hidden");
      popBtn.classList.add("hidden");
      discBtn.classList.add("hidden");
    }
  }

  // -------------------------------------------------------------------------
  // VIEW 6: SETTINGS (SERVER PERSISTENCE & RUNTIME)
  // -------------------------------------------------------------------------

  async function loadSettingsTab() {
    const [data, tlsData] = await Promise.all([
      apiFetch("/api/v1/server/persistence"),
      apiFetch("/api/v1/server/tls").catch(() => null),
    ]);
    state.serverPersistence = data.status || null;
    state.serverRuntime = data.runtime || null;
    state.serverTls = tlsData || null;
    renderSettingsTab();
  }

  function renderSettingsTab() {
    const st = state.serverPersistence;
    const rt = state.serverRuntime;
    const tls = state.serverTls;
    const pill = $("srv-persist-pill");
    const btn = $("btn-toggle-server-persistence");
    if (!pill || !btn) return;

    if (st) {
      const installed = Boolean(st.installed);
      pill.textContent = installed ? "Auto-Start Enabled" : "Not Persistent";
      pill.classList.toggle("online", installed);
      pill.classList.toggle("offline", !installed);

      $("srv-persist-mechanism").textContent = st.mechanism || "—";
      $("srv-persist-name").textContent = st.service_or_task_name || "—";
      $("srv-persist-running").textContent = st.running_as_service ? "Yes (Service)" : "No (Interactive / Foreground)";
      $("srv-persist-priv").textContent = st.can_install_system_service
        ? "Elevated (Boot-Time Service Available)"
        : "Standard User (Logon / User Service)";
      $("srv-persist-exe").textContent = st.executable_path || "—";
      $("srv-persist-data-dir").textContent = st.data_dir || "—";
      $("srv-persist-note").textContent = st.note || "";

      btn.textContent = installed ? "Disable Server Persistence" : "Enable Server Persistence";
      btn.className = "btn " + (installed ? "btn-danger" : "btn-primary");
      btn.disabled = false;
    }

    if (tls && $("srv-tls-pill")) {
      const tlsEnabled = Boolean(tls.enabled);
      const acme = tls.acme || null;
      const tlsPill = $("srv-tls-pill");
      tlsPill.textContent = !tlsEnabled
        ? "Plain HTTP (--no-tls)"
        : tls.mode === "acme"
          ? "HTTPS (Let's Encrypt)"
          : tls.mode === "uploaded" || tls.mode === "custom"
            ? "HTTPS (Custom Cert)"
            : "HTTPS (Self-Signed)";
      tlsPill.classList.toggle("online", tlsEnabled);
      tlsPill.classList.toggle("offline", !tlsEnabled);

      $("srv-tls-mode").textContent = tls.mode || "—";
      $("srv-tls-source").textContent = tls.source || "—";
      $("srv-tls-fp").textContent = tls.fingerprint_sha256 || "—";
      $("srv-tls-validity").textContent = tls.not_after_epoch
        ? new Date(tls.not_after_epoch * 1000).toLocaleString()
        : "—";

      $("srv-acme-state").textContent = acme ? acme.state || "—" : "Unavailable";
      $("srv-acme-method").textContent = acme
        ? acme.tls_alpn01_ready
          ? "TLS-ALPN-01 (Port 443)"
          : "HTTP-01 Fallback (Port " + (acme.http_port || 80) + ")"
        : "—";
      $("srv-acme-detail").textContent = (acme && acme.detail) || "";
      const errEl = $("srv-acme-error");
      if (acme && acme.last_error) {
        errEl.textContent = acme.last_error;
        errEl.classList.remove("hidden");
      } else {
        errEl.textContent = "";
        errEl.classList.add("hidden");
      }

      const acmeEnabledEl = $("acme-enabled");
      const acmeDomainEl = $("acme-domain");
      const acmeEmailEl = $("acme-email");
      const acmePortEl = $("acme-http-port");
      const acmeStagingEl = $("acme-staging");
      if (acme && acmeEnabledEl) {
        acmeEnabledEl.checked = Boolean(acme.enabled);
        if (document.activeElement !== acmeDomainEl) acmeDomainEl.value = acme.domain || "";
        if (document.activeElement !== acmeEmailEl) acmeEmailEl.value = acme.email || "";
        if (document.activeElement !== acmePortEl) acmePortEl.value = String(acme.http_port || 80);
        acmeStagingEl.checked = Boolean(acme.staging);
      }
      const disableAcmeInputs = !tlsEnabled || Boolean(acme && acme.custom_cli_tls);
      if ($("btn-save-acme")) $("btn-save-acme").disabled = disableAcmeInputs;
      if ($("btn-acme-provision")) $("btn-acme-provision").disabled = disableAcmeInputs;
      if ($("btn-upload-tls")) $("btn-upload-tls").disabled = !tlsEnabled;
    }

    if (rt) {
      const scheme = rt.tls_enabled ? "https://" : "http://";
      $("srv-runtime-http").textContent = rt.http_bind ? scheme + rt.http_bind : "—";
      $("srv-runtime-tunnel").textContent = rt.tunnel_bind || "—";
      $("srv-runtime-pubkey").textContent = rt.signing_pubkey_hex || "—";
    }
  }

  // -------------------------------------------------------------------------
  // Event Wiring
  // -------------------------------------------------------------------------

  function readFileAsBase64(file) {
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => {
        const res = String(reader.result || "");
        const idx = res.indexOf(",");
        resolve(idx >= 0 ? res.slice(idx + 1) : res);
      };
      reader.onerror = () => reject(new Error("Failed to read file"));
      reader.readAsDataURL(file);
    });
  }

  function wireEvents() {
    // Sidebar tabs
    document.querySelectorAll(".nav-item").forEach((btn) => {
      btn.addEventListener("click", () => switchTab(btn.dataset.tab));
    });

    // Approval queue filter chips
    document.querySelectorAll("[data-approval-filter]").forEach((chip) => {
      chip.addEventListener("click", () => {
        state.approvalFilter = chip.dataset.approvalFilter;
        document.querySelectorAll("[data-approval-filter]").forEach((c) => c.classList.toggle("active", c === chip));
        renderApprovals();
      });
    });

    // Severity filter chips
    document.querySelectorAll("[data-sev-filter]").forEach((chip) => {
      chip.addEventListener("click", () => {
        state.severityFilter = chip.dataset.sevFilter;
        document.querySelectorAll("[data-sev-filter]").forEach((c) => c.classList.toggle("active", c === chip));
        renderAlerts();
      });
    });

    $("alert-kind-filter").addEventListener("change", (ev) => {
      state.kindFilter = ev.target.value;
      renderAlerts();
    });

    if ($("alert-group-similar")) {
      $("alert-group-similar").addEventListener("change", (ev) => {
        state.groupSimilarAlerts = ev.target.checked;
        renderAlerts();
      });
    }

    $("alert-unacked-only").addEventListener("change", (ev) => {
      state.unackedOnly = ev.target.checked;
      renderAlerts();
    });

    if ($("btn-export-alerts-csv")) {
      $("btn-export-alerts-csv").addEventListener("click", () => exportAlertsLog("csv"));
    }
    if ($("btn-export-alerts-json")) {
      $("btn-export-alerts-json").addEventListener("click", () => exportAlertsLog("json"));
    }

    // Permanently Approve Exe modal wiring
    const closeApproveExeModal = () => $("approve-exe-modal").classList.add("hidden");
    if ($("btn-close-approve-exe-modal")) {
      $("btn-close-approve-exe-modal").addEventListener("click", closeApproveExeModal);
    }
    if ($("btn-cancel-approve-exe")) {
      $("btn-cancel-approve-exe").addEventListener("click", closeApproveExeModal);
    }
    if ($("approve-exe-form")) {
      $("approve-exe-form").addEventListener("submit", async (ev) => {
        ev.preventDefault();
        const alertId = $("approve-exe-alert-id").value;
        try {
          const res = await apiFetch("/api/v1/alerts/" + encodeURIComponent(alertId) + "/approve-exe", {
            method: "POST",
            body: JSON.stringify({
              scope: $("approve-exe-scope").value,
              match_mode: $("approve-exe-match").value,
              include_homework: $("approve-exe-homework").checked,
              acknowledge_matching: $("approve-exe-ack-all").checked,
            }),
          });
          closeApproveExeModal();
          showToast(
            "Approved " +
              res.pattern +
              " (" +
              res.scope +
              ", pushed to " +
              (res.pushed_machines || []).length +
              " agent(s), dismissed " +
              (res.acknowledged_count || 0) +
              " alert(s))"
          );
          await Promise.all([loadAlertsAndSnapshots(), loadPolicyAndRules(), loadOverview(), loadAudit()]);
        } catch (err) {
          reportErr(err);
        }
      });
    }

    // Agents: Auto-update on connect toggle & 1-click Bundled Update All
    if ($("toggle-auto-update-agents")) {
      $("toggle-auto-update-agents").addEventListener("change", async (ev) => {
        const enabled = ev.target.checked;
        try {
          await apiFetch("/api/v1/updates/auto-update", {
            method: "POST",
            body: JSON.stringify({ enabled }),
          });
          showToast(
            enabled
              ? "Auto-update outdated agents on connect enabled"
              : "Auto-update on connect disabled"
          );
          await loadAudit();
        } catch (err) {
          ev.target.checked = !enabled;
          reportErr(err);
        }
      });
    }
    if ($("btn-push-bundled-all")) {
      $("btn-push-bundled-all").addEventListener("click", () => pushBundledUpdate(null));
    }

    // Remote Control Live View mode switcher & disconnect button
    document.querySelectorAll("[data-remote-mode]").forEach((chip) => {
      chip.addEventListener("click", () => {
        const nextMode = chip.dataset.remoteMode;
        if (nextMode === state.remoteMode) return;
        state.remoteMode = nextMode;
        renderRemoteTab();
      });
    });
    if ($("btn-remote-disconnect")) {
      $("btn-remote-disconnect").addEventListener("click", () => {
        state.remoteSelectedMachine = null;
        teardownRemoteStreams();
        renderRemoteTab();
      });
    }

    $("btn-refresh").addEventListener("click", () => {
      refreshAll().then(() => showToast("Refreshed")).catch(reportErr);
    });

    $("btn-logout").addEventListener("click", async () => {
      closeWebSocket(true);
      await apiFetch("/api/v1/auth/logout", { method: "POST" }).catch(() => {});
      showAuthGate(false);
    });

    // Setup & login forms
    $("setup-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      $("setup-error").classList.add("hidden");
      try {
        const setupPayload = {
          id: $("setup-id").value.trim(),
          display_name: $("setup-name").value.trim(),
          password: $("setup-password").value,
          enable_mfa: $("setup-mfa").checked,
        };
        const setupTokInput = $("setup-token");
        if (setupTokInput && setupTokInput.value.trim()) {
          setupPayload.setup_token = setupTokInput.value.trim();
        }
        const res = await apiFetch("/api/v1/auth/setup", {
          method: "POST",
          body: JSON.stringify(setupPayload),
        });
        if (res.qr_svg) {
          $("setup-form").classList.add("hidden");
          renderSvgSafe($("setup-qr-box"), res.qr_svg);
          $("setup-otpauth").textContent = res.otpauth_uri || "";
          $("setup-mfa-result").classList.remove("hidden");
        } else {
          await enterDashboard();
        }
      } catch (err) {
        $("setup-error").textContent = err.message;
        $("setup-error").classList.remove("hidden");
      }
    });

    $("btn-continue-after-setup").addEventListener("click", () => {
      enterDashboard().catch(reportErr);
    });

    $("login-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      $("login-error").classList.add("hidden");
      try {
        await apiFetch("/api/v1/auth/login", {
          method: "POST",
          body: JSON.stringify({
            id: $("login-id").value.trim(),
            password: $("login-password").value,
            totp_code: $("login-totp").value.trim() || null,
            device_label: "Web Dashboard",
          }),
        });
        await enterDashboard();
      } catch (err) {
        $("login-error").textContent = err.message;
        $("login-error").classList.remove("hidden");
      }
    });

    // Install Mode modal
    $("btn-close-install-modal").addEventListener("click", () => {
      $("install-modal").classList.add("hidden");
    });

    $("allow-installs-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      try {
        const pid = $("allow-profile").value;
        const res = await apiFetch("/api/v1/kids/" + encodeURIComponent(pid) + "/actions", {
          method: "POST",
          body: JSON.stringify({
            action: "allow_installs",
            machine_id: $("allow-machine").value.trim(),
            duration_minutes: Number($("allow-duration").value) || 30,
            reason: $("allow-reason").value.trim(),
            allowed_sha256: $("allow-sha256").value.trim() || null,
          }),
        });
        const out = $("allow-token-output");
        out.textContent = JSON.stringify(res, null, 2);
        out.classList.remove("hidden");
        showToast("Signed Install Mode token issued" + (res.delivered ? " & pushed live" : ""));
        await loadAudit();
      } catch (err) {
        reportErr(err);
      }
    });

    // Visual Policy Editor controls
    $("policy-profile-select").addEventListener("change", (ev) => {
      applyVisualInputsToProfile();
      state.selectedProfileId = ev.target.value;
      renderVisualPolicyForSelectedProfile();
    });
    if ($("btn-open-new-profile")) {
      $("btn-open-new-profile").addEventListener("click", openNewProfileModal);
    }
    if ($("btn-close-new-profile")) {
      $("btn-close-new-profile").addEventListener("click", () => {
        $("new-profile-modal").classList.add("hidden");
      });
    }
    if ($("np-source")) {
      $("np-source").addEventListener("change", syncNewProfileSourceVisibility);
    }
    if ($("np-display-name")) {
      $("np-display-name").addEventListener("input", () => {
        const idInp = $("np-profile-id");
        if (idInp && !idInp.dataset.edited) {
          idInp.value = slugifyProfileId($("np-display-name").value);
        }
      });
    }
    if ($("np-profile-id")) {
      $("np-profile-id").addEventListener("input", () => {
        $("np-profile-id").dataset.edited = "1";
      });
    }
    if ($("new-profile-form")) {
      $("new-profile-form").addEventListener("submit", async (ev) => {
        ev.preventDefault();
        try {
          const src = $("np-source").value;
          const payload = {
            profile_id: $("np-profile-id").value.trim(),
            display_name: $("np-display-name").value.trim(),
            auto_match_usernames: splitLinesList($("np-usernames").value),
            preset_id: src === "preset" ? $("np-preset-select").value : null,
            clone_from_profile_id: src === "clone" ? $("np-clone-select").value : null,
          };
          const res = await apiFetch("/api/v1/profiles", {
            method: "POST",
            body: JSON.stringify(payload),
          });
          $("new-profile-modal").classList.add("hidden");
          state.selectedProfileId = payload.profile_id;
          showToast("Created profile '" + payload.display_name + "' (" + res.revision_id + ")");
          await Promise.all([loadPolicyAndRules(), loadOverview(), loadAudit()]);
        } catch (err) {
          reportErr(err);
        }
      });
    }
    if ($("btn-delete-profile")) {
      $("btn-delete-profile").addEventListener("click", async () => {
        const prof = currentEditedProfile();
        if (!prof) return;
        try {
          const res = await apiFetch("/api/v1/profiles/" + encodeURIComponent(prof.profile_id), {
            method: "DELETE",
          });
          showToast("Deleted profile '" + prof.profile_id + "' (unbound " + res.unbound_accounts + " account(s))");
          state.selectedProfileId = null;
          await Promise.all([loadPolicyAndRules(), loadAccounts(), loadOverview(), loadAudit()]);
        } catch (err) {
          reportErr(err);
        }
      });
    }

    if ($("btn-apply-preset")) {
      $("btn-apply-preset").addEventListener("click", applySelectedAgePreset);
    }
    if ($("btn-dispatch-digest")) {
      $("btn-dispatch-digest").addEventListener("click", dispatchWeeklyDigestNow);
    }

    [
      "vp-display-name", "vp-auto-match-usernames",
      "vp-weekday-mins", "vp-weekend-mins", "vp-bank-enabled", "vp-bank-pct", "vp-bank-max",
      "vp-curfew-wd-start", "vp-curfew-wd-end", "vp-curfew-we-start", "vp-curfew-we-end",
      "vp-trust-mode", "vp-holiday-active", "vp-homework-manual",
      "vp-hw-allowed-apps", "vp-hw-allowed-domains",
      "vp-wl-paths", "vp-wl-hashes", "vp-wl-publishers",
      "vp-hw-mic", "vp-hw-cam", "vp-hw-mic-alert", "vp-hw-mute",
      "vp-dns-safesearch", "vp-dns-allow", "vp-dns-block",
    ].forEach((id) => {
      const node = $(id);
      if (node) {
        node.addEventListener("change", applyVisualInputsToProfile);
      }
    });

    $("btn-add-holiday").addEventListener("click", () => {
      const prof = currentEditedProfile();
      if (!prof) return;
      if (!Array.isArray(prof.holiday_date_ranges)) prof.holiday_date_ranges = [];
      prof.holiday_date_ranges.push({ label: "School Break", start_date: "2026-12-24", end_date: "2026-12-31" });
      renderHolidayRows(prof);
      syncRawPolicyTextarea();
    });

    if ($("btn-add-recurrence")) {
      $("btn-add-recurrence").addEventListener("click", () => {
        const prof = currentEditedProfile();
        if (!prof) return;
        if (!prof.curfews) prof.curfews = { weekday: { allow_start: "07:00", allow_end: "20:00" }, weekend: { allow_start: "07:30", allow_end: "21:30" }, recurrence_overrides: [] };
        if (!Array.isArray(prof.curfews.recurrence_overrides)) prof.curfews.recurrence_overrides = [];
        prof.curfews.recurrence_overrides.push({ label: "First Friday Movie Night", rule: "first_friday", allow_start: "07:00", allow_end: "22:00", bonus_minutes: 30 });
        renderRecurrenceRows(prof);
        syncRawPolicyTextarea();
      });
    }

    $("btn-add-hw-sched").addEventListener("click", () => {
      const prof = currentEditedProfile();
      if (!prof) return;
      if (!prof.homework_mode) prof.homework_mode = { enabled_manual: false, schedules: [], allowed_apps: [], allowed_service_bundles: [], allowed_domains: [] };
      if (!Array.isArray(prof.homework_mode.schedules)) prof.homework_mode.schedules = [];
      prof.homework_mode.schedules.push({ days: ["Mon", "Tue", "Wed", "Thu"], start: "15:30", end: "17:00" });
      renderHomeworkScheduleRows(prof);
      syncRawPolicyTextarea();
    });

    if ($("btn-add-app-allowed")) {
      $("btn-add-app-allowed").addEventListener("click", () => {
        const prof = currentEditedProfile();
        if (!prof) return;
        if (!prof.app_rules) prof.app_rules = { always_allowed: [], budgeted: [], blocked: [] };
        prof.app_rules.always_allowed.push({ name: "App Name", path_glob: "*\\app.exe" });
        renderAppRuleRows(prof);
        syncRawPolicyTextarea();
      });
    }
    if ($("btn-add-app-budgeted")) {
      $("btn-add-app-budgeted").addEventListener("click", () => {
        const prof = currentEditedProfile();
        if (!prof) return;
        if (!prof.app_rules) prof.app_rules = { always_allowed: [], budgeted: [], blocked: [] };
        prof.app_rules.budgeted.push({ name: "Game", path_glob: "*\\game.exe", count_in_background: false, daily_cap_minutes: 60, allowed_window: null });
        renderAppRuleRows(prof);
        syncRawPolicyTextarea();
      });
    }
    if ($("btn-add-app-blocked")) {
      $("btn-add-app-blocked").addEventListener("click", () => {
        const prof = currentEditedProfile();
        if (!prof) return;
        if (!prof.app_rules) prof.app_rules = { always_allowed: [], budgeted: [], blocked: [] };
        prof.app_rules.blocked.push({ name: "Blocked App", path_glob: "*\\blocked.exe" });
        renderAppRuleRows(prof);
        syncRawPolicyTextarea();
      });
    }
    if ($("btn-add-chore")) {
      $("btn-add-chore").addEventListener("click", () => {
        const prof = currentEditedProfile();
        if (!prof) return;
        if (!Array.isArray(prof.chores)) prof.chores = [];
        prof.chores.push({ id: "chore_" + (prof.chores.length + 1), label: "New Chore", reward_minutes: 15, max_per_day: 1 });
        renderChoreRows(prof);
        syncRawPolicyTextarea();
      });
    }
    if ($("btn-add-usb")) {
      $("btn-add-usb").addEventListener("click", () => {
        const prof = currentEditedProfile();
        if (!prof) return;
        if (!Array.isArray(prof.usb_whitelist)) prof.usb_whitelist = [];
        prof.usb_whitelist.push({ label: "USB Drive", hardware_id: "", serial_number: null });
        renderWhitelistAndUsb(prof);
        syncRawPolicyTextarea();
      });
    }
    if ($("btn-add-machine-override")) {
      $("btn-add-machine-override").addEventListener("click", () => {
        const prof = currentEditedProfile();
        if (!prof) return;
        const custom = ($("vp-override-machine-custom") && $("vp-override-machine-custom").value.trim()) || "";
        const picked = ($("vp-override-machine-select") && $("vp-override-machine-select").value.trim()) || "";
        const mid = custom || picked;
        if (!mid) {
          showToast("Select a machine or type a machine_id first");
          return;
        }
        if (!prof.machine_overrides) prof.machine_overrides = {};
        if (!prof.machine_overrides[mid]) prof.machine_overrides[mid] = {};
        if ($("vp-override-machine-custom")) $("vp-override-machine-custom").value = "";
        renderMachineOverrides(prof);
        syncRawPolicyTextarea();
      });
    }
    if ($("btn-add-service-bundle")) {
      $("btn-add-service-bundle").addEventListener("click", () => {
        if (!state.policy) return;
        const name = slugifyProfileId($("gd-new-bundle-name").value);
        if (!name) {
          showToast("Enter a service bundle name (e.g. social_media)");
          return;
        }
        if (!state.policy.service_bundles) state.policy.service_bundles = {};
        if (!state.policy.service_bundles[name]) state.policy.service_bundles[name] = [];
        $("gd-new-bundle-name").value = "";
        renderServiceBundlesEditor();
        renderVisualPolicyForSelectedProfile();
        syncRawPolicyTextarea();
      });
    }
    if ($("btn-save-global-defaults")) {
      $("btn-save-global-defaults").addEventListener("click", async () => {
        try {
          applyVisualInputsToProfile();
          applyGlobalDefaultsInputs();
          await savePolicyObject(state.policy);
        } catch (err) {
          showToast("Global defaults save failed: " + err.message);
        }
      });
    }

    $("btn-save-visual-policy").addEventListener("click", async () => {
      try {
        applyVisualInputsToProfile();
        applyGlobalDefaultsInputs();
        await savePolicyObject(state.policy);
      } catch (err) {
        showToast("Policy validation failed: " + err.message);
      }
    });

    $("btn-save-raw-policy").addEventListener("click", async () => {
      try {
        const parsed = JSON.parse($("policy-editor").value);
        await savePolicyObject(parsed);
      } catch (err) {
        showToast("Policy validation failed: " + err.message);
      }
    });

    // Rules hot-reload
    $("btn-save-rules").addEventListener("click", async () => {
      try {
        const res = await apiFetch("/api/v1/rules", {
          method: "PUT",
          body: JSON.stringify({ rules_toml: $("rules-editor").value }),
        });
        $("rules-count-badge").textContent = String(res.rule_count || 0) + " rules";
        showToast("Rules hot-reloaded (" + res.rule_count + " rules) & pushed to " + res.pushed_machines.length + " agents");
        await loadAudit();
      } catch (err) {
        showToast("Rules validation failed: " + err.message);
      }
    });

    // Backup Export & Import
    $("btn-backup-export").addEventListener("click", async () => {
      try {
        const pass = $("backup-export-pass").value;
        const res = await apiFetch("/api/v1/backup/export", {
          method: "POST",
          body: JSON.stringify({ passphrase: pass ? pass : null }),
        });
        const blob = new Blob([JSON.stringify(res.backup, null, 2)], { type: "application/json" });
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = "tetherguard-backup-" + new Date().toISOString().replace(/[:.]/g, "-") + ".json";
        document.body.appendChild(a);
        a.click();
        a.remove();
        URL.revokeObjectURL(url);
        showToast("Encrypted backup exported (" + res.backup.kdf + ")");
        await loadAudit();
      } catch (err) {
        reportErr(err);
      }
    });

    $("btn-backup-import").addEventListener("click", async () => {
      try {
        const fileInput = $("backup-import-file");
        const file = fileInput.files && fileInput.files[0];
        if (!file) {
          showToast("Select a TetherGuard backup .json file first");
          return;
        }
        const text = await file.text();
        const bundle = JSON.parse(text);
        const pass = $("backup-import-pass").value;
        const res = await apiFetch("/api/v1/backup/import", {
          method: "POST",
          body: JSON.stringify({ backup: bundle, passphrase: pass ? pass : null }),
        });
        fileInput.value = "";
        showToast("Backup restored (" + res.policy_revision_id + ", " + res.restored_accounts + " accounts)");
        await refreshAll();
      } catch (err) {
        showToast("Backup restore failed: " + err.message);
      }
    });

    // Offline TOTP & Mobile Pairing (/api/v1/auth/pair) & Add Parent
    $("btn-rotate-totp").addEventListener("click", async () => {
      try {
        const res = await apiFetch("/api/v1/offline-totp/rotate", { method: "POST" });
        renderSvgSafe($("offline-totp-qr"), res.qr_svg);
        $("offline-totp-secret").textContent = "Secret: " + res.secret_base32 + "\nURI: " + res.otpauth_uri;
        showToast("Offline TOTP rotated & pushed to " + res.pushed_machines.length + " agents");
        await loadAudit();
      } catch (err) {
        reportErr(err);
      }
    });

    $("btn-start-pairing").addEventListener("click", async () => {
      try {
        const res = await apiFetch("/api/v1/auth/pair", { method: "POST", body: JSON.stringify({}) });
        renderSvgSafe($("pairing-qr"), res.qr_svg);
        $("pairing-uri").textContent = res.pairing_uri;
        showToast("Generated single-use mobile pairing QR");
        await loadAudit();
      } catch (err) {
        reportErr(err);
      }
    });

    $("add-parent-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      try {
        await apiFetch("/api/v1/auth/parents", {
          method: "POST",
          body: JSON.stringify({
            id: $("new-parent-id").value.trim(),
            display_name: $("new-parent-name").value.trim(),
            password: $("new-parent-pass").value,
          }),
        });
        $("new-parent-id").value = "";
        $("new-parent-name").value = "";
        $("new-parent-pass").value = "";
        showToast("Added secondary parent account");
        await loadAudit();
      } catch (err) {
        reportErr(err);
      }
    });

    // Create Key Group
    const createGroupForm = $("create-group-form");
    if (createGroupForm) {
      createGroupForm.addEventListener("submit", async (ev) => {
        ev.preventDefault();
        try {
          const name = $("group-name-input").value.trim();
          const description = $("group-desc-input").value.trim();
          if (!name) return;
          const res = await apiFetch("/api/v1/machines/groups", {
            method: "POST",
            body: JSON.stringify({ name, description }),
          });
          $("group-name-input").value = "";
          $("group-desc-input").value = "";
          showToast("Created Key Group " + res.group.name + " (" + res.group.id + ")");
          await Promise.all([loadAgentsTab(), loadAudit()]);
        } catch (err) {
          reportErr(err);
        }
      });
    }

    // Fleet auto-hostname toggle & TTL warning
    const useHostCb = $("enroll-use-hostname");
    const ttlSel = $("enroll-ttl");
    if ($("enroll-addr")) {
      $("enroll-addr").addEventListener("input", renderAddressWarnings);
    }
    if ($("enroll-fallback-addr")) {
      $("enroll-fallback-addr").addEventListener("input", renderAddressWarnings);
    }
    const updateFleetWarn = () => {
      const warn = $("fleet-ttl-never-warn");
      if (!warn || !ttlSel) return;
      warn.classList.toggle("hidden", ttlSel.value !== "0");
    };
    if (ttlSel) ttlSel.addEventListener("change", updateFleetWarn);
    if (useHostCb) {
      useHostCb.addEventListener("change", () => {
        const devInput = $("enroll-device");
        const fleetBox = $("fleet-enroll-options");
        const checked = Boolean(useHostCb.checked);
        if (devInput) {
          devInput.disabled = checked;
          if (checked) {
            devInput.dataset.prevValue = devInput.value;
            devInput.value = "";
            devInput.placeholder = "Auto-detected from each computer's hostname";
          } else {
            devInput.placeholder = "KIDS-DESKTOP-01";
            if (devInput.dataset.prevValue) devInput.value = devInput.dataset.prevValue;
          }
        }
        if (fleetBox) fleetBox.classList.toggle("hidden", !checked);
        updateFleetWarn();
      });
    }

    function collectEnrollPayload() {
      const useHostname = Boolean($("enroll-use-hostname") && $("enroll-use-hostname").checked);
      const deviceName = useHostname ? "" : $("enroll-device").value.trim();
      const groupId = $("enroll-group") && $("enroll-group").value ? $("enroll-group").value : null;
      const fallbackAddr = $("enroll-fallback-addr") ? $("enroll-fallback-addr").value.trim() : "";
      const autoPersist = $("enroll-auto-persist") ? Boolean($("enroll-auto-persist").checked) : true;
      if (!useHostname && !deviceName) {
        throw new Error('Enter a Device Name or check "Use computer name".');
      }
      const payload = {
        group_id: groupId || null,
        device_name: deviceName,
        use_hostname: useHostname,
        label: $("enroll-label").value.trim(),
        server_addr: $("enroll-addr").value.trim() || null,
        fallback_server_addr: fallbackAddr || null,
        target: ($("enroll-target") && $("enroll-target").value) || "windows-x64",
        auto_persist: autoPersist,
      };
      if (useHostname) {
        const rawTtl = ttlSel ? parseInt(ttlSel.value, 10) : 24;
        payload.enrollment_ttl_hours = Number.isFinite(rawTtl) && rawTtl >= 0 ? rawTtl : 24;
        const rawMax = $("enroll-max-enrollments") ? $("enroll-max-enrollments").value.trim() : "";
        if (rawMax !== "") {
          const parsedMax = parseInt(rawMax, 10);
          if (!Number.isFinite(parsedMax) || parsedMax < 1 || parsedMax > 100000) {
            throw new Error("Max Enrollments must be a whole number between 1 and 100000 (or blank for unlimited).");
          }
          payload.max_enrollments = parsedMax;
        }
      }
      return payload;
    }

    // Build & download server-signed single-file client executable
    $("enroll-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      try {
        const payload = collectEnrollPayload();
        const headers = {
          "Content-Type": "application/json",
          "X-Requested-With": "TetherGuard",
        };
        if (state.csrfToken) headers["X-CSRF-Token"] = state.csrfToken;
        const resp = await fetch("/api/v1/machines/generate-client", {
          method: "POST",
          credentials: "same-origin",
          headers,
          body: JSON.stringify(payload),
        });
        if (!resp.ok) {
          let msg = "Failed to generate signed client (" + resp.status + ")";
          try {
            const errJson = await resp.json();
            if (errJson && errJson.error) msg = errJson.error;
          } catch (_) {}
          throw new Error(msg);
        }
        const blob = await resp.blob();
        const fallbackExt = String(payload.target || "").startsWith("windows") ? ".exe" : "";
        const filename =
          resp.headers.get("X-TetherGuard-Filename") ||
          "guard-agent-" + (payload.use_hostname ? "fleet" : payload.device_name) + "-" + payload.target + fallbackExt;
        const keyId = resp.headers.get("X-TetherGuard-Key-Id") || "";
        const sha256 = resp.headers.get("X-TetherGuard-Sha256") || "";
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = filename;
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 5000);
        const metaEl = $("enroll-client-meta");
        if (metaEl) {
          metaEl.textContent = "Downloaded " + filename + " · Key " + keyId + " · SHA-256: " + sha256;
          metaEl.classList.remove("hidden");
        }
        showToast("Built & signed " + filename);
        await Promise.all([loadAgentsTab(), loadOverview(), loadAudit()]);
      } catch (err) {
        reportErr(err);
      }
    });

    // Optional portable .tethercfg profile / QR minting
    const mintProfileBtn = $("btn-mint-profile");
    if (mintProfileBtn) {
      mintProfileBtn.addEventListener("click", async () => {
        try {
          const payload = collectEnrollPayload();
          const res = await apiFetch("/api/v1/machines/enroll", {
            method: "POST",
            body: JSON.stringify(payload),
          });
          lastMintedProfile = res;
          const titleEl = $("enroll-profile-title");
          if (titleEl) {
            titleEl.textContent =
              "Signed Profile — " + res.key_record.device_name + " (" + res.key_record.id + ")";
          }
          const qrBox = $("enroll-qr-box");
          if (qrBox) renderSvgSafe(qrBox, res.qr_svg || "");
          $("enroll-uri-out").value = res.profile_uri;
          $("enroll-result").classList.remove("hidden");
          showToast("Minted mTLS profile for " + res.key_record.device_name);
          await Promise.all([loadAgentsTab(), loadOverview(), loadAudit()]);
        } catch (err) {
          reportErr(err);
        }
      });
    }

    const dlProfileBtn = $("btn-download-enroll");
    if (dlProfileBtn) {
      dlProfileBtn.addEventListener("click", () => {
        if (!lastMintedProfile) return;
        const blob = new Blob([lastMintedProfile.profile_json], { type: "application/json" });
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = lastMintedProfile.filename || "tetherguard-profile.tethercfg";
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 5000);
      });
    }

    $("btn-copy-enroll").addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText($("enroll-uri-out").value);
        showToast("Copied .tethercfg URI to clipboard");
      } catch (_) {
        $("enroll-uri-out").select();
        showToast("Selected URI for copying");
      }
    });

    // Publish signed agent update
    $("publish-update-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      try {
        const fileInput = $("upd-file");
        const file = fileInput.files && fileInput.files[0];
        if (!file) {
          showToast("Select an agent binary file first");
          return;
        }
        const b64 = await readFileAsBase64(file);
        const res = await apiFetch("/api/v1/updates/publish", {
          method: "POST",
          body: JSON.stringify({
            version: $("upd-version").value.trim(),
            target: $("upd-target").value.trim(),
            release_notes: $("upd-notes").value.trim(),
            binary_base64: b64,
          }),
        });
        $("upd-version").value = "";
        $("upd-notes").value = "";
        fileInput.value = "";
        showToast(
          "Signed & published update v" +
            res.update.version +
            " (" +
            res.update.target +
            ", " +
            formatBytes(res.update.size_bytes) +
            ")"
        );
        await Promise.all([loadAgentsTab(), loadAudit()]);
      } catch (err) {
        reportErr(err);
      }
    });

    // Settings: Server Persistence toggle & refresh
    const btnTogglePersist = $("btn-toggle-server-persistence");
    if (btnTogglePersist) {
      btnTogglePersist.addEventListener("click", async () => {
        const currentlyInstalled = Boolean(state.serverPersistence && state.serverPersistence.installed);
        const nextEnabled = !currentlyInstalled;
        btnTogglePersist.disabled = true;
        try {
          const res = await apiFetch("/api/v1/server/persistence", {
            method: "POST",
            body: JSON.stringify({ enabled: nextEnabled }),
          });
          if (res && res.status) {
            state.serverPersistence = res.status;
            renderSettingsTab();
          } else {
            await loadSettingsTab();
          }
          showToast(
            (res && res.message) ||
              (nextEnabled ? "Server persistence enabled" : "Server persistence disabled")
          );
          await loadAudit();
        } catch (err) {
          btnTogglePersist.disabled = false;
          reportErr(err);
        }
      });
    }

    const btnRefreshPersist = $("btn-refresh-server-persistence");
    if (btnRefreshPersist) {
      btnRefreshPersist.addEventListener("click", () => {
        loadSettingsTab()
          .then(() => showToast("Server settings refreshed"))
          .catch(reportErr);
      });
    }

    const acmeForm = $("acme-config-form");
    if (acmeForm) {
      acmeForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        try {
          const res = await apiFetch("/api/v1/server/tls/acme/config", {
            method: "POST",
            body: JSON.stringify({
              enabled: Boolean($("acme-enabled").checked),
              domain: $("acme-domain").value.trim(),
              email: $("acme-email").value.trim(),
              staging: Boolean($("acme-staging").checked),
              http_port: Number($("acme-http-port").value) || 80,
            }),
          });
          if (res && res.tls) {
            state.serverTls = Object.assign({}, res.tls, { acme: res.acme || null });
            renderSettingsTab();
          } else {
            await loadSettingsTab();
          }
          showToast("Let's Encrypt settings saved");
          await loadAudit();
        } catch (err) {
          reportErr(err);
        }
      });
    }

    const btnAcmeProvision = $("btn-acme-provision");
    if (btnAcmeProvision) {
      btnAcmeProvision.addEventListener("click", async () => {
        btnAcmeProvision.disabled = true;
        try {
          const res = await apiFetch("/api/v1/server/tls/acme/provision", {
            method: "POST",
            body: JSON.stringify({}),
          });
          await loadSettingsTab();
          showToast(
            res && res.renewed
              ? "Let's Encrypt certificate provisioned & hot-reloaded!"
              : "Let's Encrypt check completed"
          );
          await loadAudit();
        } catch (err) {
          reportErr(err);
          await loadSettingsTab().catch(() => {});
        } finally {
          btnAcmeProvision.disabled = false;
        }
      });
    }

    const btnRefreshTls = $("btn-refresh-server-tls");
    if (btnRefreshTls) {
      btnRefreshTls.addEventListener("click", () => {
        loadSettingsTab()
          .then(() => showToast("TLS & ACME status refreshed"))
          .catch(reportErr);
      });
    }

    const tlsUploadForm = $("tls-upload-form");
    if (tlsUploadForm) {
      tlsUploadForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        const certPem = $("tls-cert-pem").value.trim();
        const keyPem = $("tls-key-pem").value.trim();
        if (!certPem || !keyPem) {
          showToast("Both Certificate PEM and Private Key PEM are required", true);
          return;
        }
        try {
          await apiFetch("/api/v1/server/tls/upload", {
            method: "POST",
            body: JSON.stringify({ cert_pem: certPem, key_pem: keyPem }),
          });
          $("tls-cert-pem").value = "";
          $("tls-key-pem").value = "";
          await loadSettingsTab();
          showToast("Custom TLS certificate hot-reloaded");
          await loadAudit();
        } catch (err) {
          reportErr(err);
        }
      });
    }

    // Snapshot lightbox
    $("btn-close-lightbox").addEventListener("click", () => {
      $("lightbox").classList.add("hidden");
      $("lightbox-img").removeAttribute("src");
    });

    // Settings shortcut -> Config Editor tab
    const btnOpenCfg = $("btn-open-config-editor");
    if (btnOpenCfg) {
      btnOpenCfg.addEventListener("click", () => switchTab("config-editor"));
    }

    // Config & JSON Editor wiring
    wireConfigEditorEvents();
  }

  // -------------------------------------------------------------------------
  // VIEW 7: DIRECT CONFIG & JSON FILE EDITOR (ZERO-DEPENDENCY HIGHLIGHTER)
  // -------------------------------------------------------------------------

  function getActiveConfigFile() {
    return (
      state.configFiles.find((f) => f.id === state.activeConfigFileId) ||
      state.configFiles[0] ||
      null
    );
  }

  function getActiveConfigText() {
    const f = getActiveConfigFile();
    if (!f) return "";
    if (Object.prototype.hasOwnProperty.call(state.configDrafts, f.id)) {
      return state.configDrafts[f.id];
    }
    return f.content || "";
  }

  function isConfigFileDirty(fileId) {
    if (!Object.prototype.hasOwnProperty.call(state.configDrafts, fileId)) return false;
    const saved = Object.prototype.hasOwnProperty.call(state.configSavedSnapshots, fileId)
      ? state.configSavedSnapshots[fileId]
      : "";
    return state.configDrafts[fileId] !== saved;
  }

  function showCfgValidation(msg, isError) {
    const box = $("cfg-validation-msg");
    if (!box) return;
    if (!msg) {
      box.classList.add("hidden");
      box.textContent = "";
      box.classList.remove("ok", "err");
      return;
    }
    box.textContent = msg;
    box.classList.remove("hidden", "ok", "err");
    box.classList.add(isError ? "err" : "ok");
  }

  function setCfgControlsDisabled(disabled) {
    [
      "btn-cfg-reload",
      "btn-cfg-validate",
      "btn-cfg-format",
      "btn-cfg-save",
      "btn-cfg-save-restart",
      "btn-cfg-restart-only",
      "cfg-textarea",
    ].forEach((id) => {
      const node = $(id);
      if (node) node.disabled = disabled;
    });
  }

  function appendTok(parent, className, text) {
    if (!text) return;
    if (!className) {
      parent.appendChild(document.createTextNode(text));
    } else {
      const s = document.createElement("span");
      s.className = className;
      s.textContent = text;
      parent.appendChild(s);
    }
  }

  function appendValueTokens(parent, valueText, format) {
    let i = 0;
    const n = valueText.length;
    while (i < n) {
      const ch = valueText[i];

      // TOML trailing comment
      if (format === "toml" && ch === "#") {
        appendTok(parent, "tok-comment", valueText.slice(i));
        break;
      }

      // Quoted string (double or single in TOML)
      if (ch === '"' || (format === "toml" && ch === "'")) {
        const quote = ch;
        let j = i + 1;
        while (j < n) {
          if (quote === '"' && valueText[j] === "\\") {
            j += 2;
            continue;
          }
          if (valueText[j] === quote) {
            j += 1;
            break;
          }
          j += 1;
        }
        appendTok(parent, "tok-string", valueText.slice(i, j));
        i = j;
        continue;
      }

      // Whitespace
      if (/\s/.test(ch)) {
        let j = i + 1;
        while (j < n && /\s/.test(valueText[j])) j += 1;
        appendTok(parent, null, valueText.slice(i, j));
        i = j;
        continue;
      }

      // Punctuation
      if ("[]{},=".includes(ch)) {
        appendTok(parent, "tok-punct", ch);
        i += 1;
        continue;
      }

      // Bare word / number / boolean / null
      let j = i;
      while (j < n && !/[\s\[\]{},="#']/.test(valueText[j])) j += 1;
      const word = valueText.slice(i, j);
      if (!word) {
        appendTok(parent, null, ch);
        i += 1;
        continue;
      }
      if (word === "true" || word === "false" || word === "null") {
        appendTok(parent, "tok-bool", word);
      } else if (/^-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?$/.test(word)) {
        appendTok(parent, "tok-number", word);
      } else {
        appendTok(parent, null, word);
      }
      i = j;
    }
  }

  function renderHighlightedEditor(text, format, keyMetaList) {
    const codeEl = $("cfg-highlight-code");
    const gutterEl = $("cfg-gutter");
    if (!codeEl || !gutterEl) return { foundMap: {}, keyLineCount: 0, totalLines: 0 };

    const keySet = new Set((keyMetaList || []).map((k) => k.key));
    const lines = String(text || "").split("\n");
    const codeFrag = document.createDocumentFragment();
    const gutterFrag = document.createDocumentFragment();
    const foundMap = {};
    let keyLineCount = 0;
    let charOffset = 0;

    for (let idx = 0; idx < lines.length; idx += 1) {
      const lineNum = idx + 1;
      const line = lines[idx];
      const lineLen = line.length;
      const lineEl = document.createElement("span");
      let isKeyLine = false;

      if (format === "toml") {
        const trimmed = line.trim();
        if (trimmed.startsWith("#")) {
          appendTok(lineEl, "tok-comment", line);
        } else if (/^\s*\[\[?[^\]]+\]?\]\s*(#.*)?$/.test(line)) {
          const hashIdx = line.indexOf("#");
          if (hashIdx >= 0) {
            appendTok(lineEl, "tok-section", line.slice(0, hashIdx));
            appendTok(lineEl, "tok-comment", line.slice(hashIdx));
          } else {
            appendTok(lineEl, "tok-section", line);
          }
        } else {
          const m = line.match(/^(\s*)([A-Za-z0-9_.-]+)(\s*=\s*)(.*)$/);
          if (m) {
            const [, indent, rawKey, eqPart, valPart] = m;
            isKeyLine = keySet.has(rawKey);
            appendTok(lineEl, null, indent);
            appendTok(lineEl, isKeyLine ? "tok-key-important" : "tok-key", rawKey);
            appendTok(lineEl, "tok-punct", eqPart);
            appendValueTokens(lineEl, valPart, "toml");
            if (isKeyLine) {
              keyLineCount += 1;
              if (!foundMap[rawKey]) foundMap[rawKey] = [];
              foundMap[rawKey].push({
                lineNumber: lineNum,
                valuePreview: valPart.replace(/\s+#.*$/, "").trim().slice(0, 64),
                charStart: charOffset + indent.length + rawKey.length + eqPart.length,
                charEnd: charOffset + lineLen,
              });
            }
          } else {
            appendValueTokens(lineEl, line, "toml");
          }
        }
      } else {
        // JSON line highlighting
        const m = line.match(/^(\s*)"([^"\\]+)"(\s*:\s*)(.*)$/);
        if (m) {
          const [, indent, rawKey, colonPart, valPart] = m;
          isKeyLine = keySet.has(rawKey);
          appendTok(lineEl, null, indent);
          appendTok(
            lineEl,
            isKeyLine ? "tok-key-important" : "tok-key",
            '"' + rawKey + '"'
          );
          appendTok(lineEl, "tok-punct", colonPart);
          appendValueTokens(lineEl, valPart, "json");
          if (isKeyLine) {
            keyLineCount += 1;
            if (!foundMap[rawKey]) foundMap[rawKey] = [];
            foundMap[rawKey].push({
              lineNumber: lineNum,
              valuePreview: valPart.trim().replace(/,$/, "").slice(0, 64),
              charStart: charOffset + indent.length + rawKey.length + 2 + colonPart.length,
              charEnd: charOffset + lineLen,
            });
          }
        } else {
          appendValueTokens(lineEl, line, "json");
        }
      }

      if (line.length === 0) {
        lineEl.appendChild(document.createTextNode(" "));
      }

      const cls = ["cfg-line"];
      if (isKeyLine) cls.push("cfg-line-key");
      if (state.configJumpLine === lineNum) cls.push("cfg-line-flash");
      lineEl.className = cls.join(" ");
      codeFrag.appendChild(lineEl);

      const gLine = document.createElement("div");
      gLine.className = isKeyLine ? "cfg-gutter-line is-key" : "cfg-gutter-line";
      gLine.textContent = String(lineNum);
      gutterFrag.appendChild(gLine);

      charOffset += lineLen + 1;
    }

    codeEl.textContent = "";
    codeEl.appendChild(codeFrag);
    gutterEl.textContent = "";
    gutterEl.appendChild(gutterFrag);

    const statusLines = $("cfg-status-lines");
    if (statusLines) statusLines.textContent = lines.length + " lines";
    const statusKeys = $("cfg-status-keys");
    if (statusKeys) {
      statusKeys.textContent = keyLineCount + " highlighted key setting" + (keyLineCount === 1 ? "" : "s");
    }

    return { foundMap, keyLineCount, totalLines: lines.length };
  }

  function renderKeySettingsSidebar(file, foundMap) {
    const listEl = $("cfg-key-list");
    const countEl = $("cfg-key-count");
    const filterEl = $("cfg-key-filter");
    if (!listEl || !file) return;

    const filterText = (filterEl ? filterEl.value : "").trim().toLowerCase();
    const metaList = file.key_settings || [];
    const present = [];
    const missing = [];

    metaList.forEach((meta) => {
      const occs = foundMap[meta.key] || [];
      if (filterText) {
        const hay = (meta.key + " " + meta.label + " " + meta.section + " " + meta.description + " " + meta.category).toLowerCase();
        if (!hay.includes(filterText)) return;
      }
      if (occs.length > 0) {
        present.push({ meta, occs });
      } else {
        missing.push({ meta, occs: [] });
      }
    });

    if (countEl) {
      countEl.textContent = String(present.length) + " / " + String(metaList.length);
    }

    listEl.textContent = "";
    if (present.length === 0 && missing.length === 0) {
      listEl.appendChild(el("div", { className: "muted" }, "No matching key settings."));
      return;
    }

    present.forEach(({ meta, occs }) => {
      const first = occs[0];
      const btn = el("button", { type: "button", className: "cfg-key-item" });
      const top = el("div", { className: "cfg-key-item-top" });
      top.appendChild(el("span", { className: "cfg-key-name" }, meta.key));
      const pillLabel = occs.length > 1 ? "L" + first.lineNumber + " (+" + (occs.length - 1) + ")" : "L" + first.lineNumber;
      top.appendChild(el("span", { className: "cfg-key-line-pill" }, pillLabel));
      btn.appendChild(top);
      if (first.valuePreview) {
        btn.appendChild(el("div", { className: "cfg-key-val" }, first.valuePreview));
      }
      btn.appendChild(el("div", { className: "cfg-key-desc" }, meta.section + " — " + meta.description));
      btn.addEventListener("click", () => {
        jumpToConfigLine(first.lineNumber, first.charStart, first.charEnd);
      });
      listEl.appendChild(btn);
    });

    missing.forEach(({ meta }) => {
      const box = el("div", { className: "cfg-key-item missing" });
      const top = el("div", { className: "cfg-key-item-top" });
      top.appendChild(el("span", { className: "cfg-key-name" }, meta.key));
      top.appendChild(el("span", { className: "badge" }, "Not set"));
      box.appendChild(top);
      box.appendChild(el("div", { className: "cfg-key-desc" }, meta.section + " — " + meta.description));
      listEl.appendChild(box);
    });
  }

  function updateCfgCursorStatus() {
    const ta = $("cfg-textarea");
    const out = $("cfg-status-cursor");
    if (!ta || !out) return;
    const pos = ta.selectionStart || 0;
    const before = ta.value.slice(0, pos);
    const lines = before.split("\n");
    out.textContent = "Ln " + lines.length + ", Col " + (lines[lines.length - 1].length + 1);
  }

  function syncCfgScroll() {
    const ta = $("cfg-textarea");
    const pre = $("cfg-highlight");
    const gutter = $("cfg-gutter");
    if (!ta || !pre || !gutter) return;
    pre.scrollTop = ta.scrollTop;
    pre.scrollLeft = ta.scrollLeft;
    gutter.scrollTop = ta.scrollTop;
  }

  function jumpToConfigLine(lineNumber, charStart, charEnd) {
    const ta = $("cfg-textarea");
    if (!ta) return;
    const lineHeight = 20;
    ta.scrollTop = Math.max(0, (lineNumber - 4) * lineHeight);
    ta.focus();
    if (typeof charStart === "number" && typeof charEnd === "number") {
      try {
        ta.setSelectionRange(charStart, charEnd);
      } catch (_) {}
    }
    syncCfgScroll();
    updateCfgCursorStatus();

    state.configJumpLine = lineNumber;
    const f = getActiveConfigFile();
    if (f) {
      const res = renderHighlightedEditor(ta.value, f.format, f.key_settings);
      renderKeySettingsSidebar(f, res.foundMap);
    }
    clearTimeout(state.configJumpTimer);
    state.configJumpTimer = setTimeout(() => {
      state.configJumpLine = null;
      const cur = getActiveConfigFile();
      if (cur && $("cfg-textarea")) {
        renderHighlightedEditor($("cfg-textarea").value, cur.format, cur.key_settings);
      }
    }, 1500);
  }

  function renderConfigEditorTabs() {
    const bar = $("cfg-file-tabs");
    if (!bar) return;
    bar.textContent = "";
    state.configFiles.forEach((f) => {
      const active = f.id === state.activeConfigFileId;
      const dirty = isConfigFileDirty(f.id);
      const chip = el(
        "button",
        {
          type: "button",
          className: active ? "chip active" : "chip",
          role: "tab",
          "aria-selected": active ? "true" : "false",
        },
        f.filename + (dirty ? " *" : "")
      );
      chip.addEventListener("click", () => {
        state.activeConfigFileId = f.id;
        showCfgValidation("", false);
        renderConfigEditor();
      });
      bar.appendChild(chip);
    });
  }

  function renderConfigEditor() {
    const f = getActiveConfigFile();
    if (!f) return;
    renderConfigEditorTabs();

    $("cfg-file-desc").textContent = f.description || "";
    $("cfg-file-path").textContent = f.disk_path || f.filename;
    const fmtBadge = $("cfg-file-format");
    fmtBadge.textContent = String(f.format || "text").toUpperCase();
    const modeBadge = $("cfg-file-mode");
    if (f.requires_restart) {
      modeBadge.textContent = "Restart Required";
      modeBadge.className = "badge warn";
    } else {
      modeBadge.textContent = "Hot-Reloads Live";
      modeBadge.className = "badge ok";
    }
    $("cfg-dirty-badge").classList.toggle("hidden", !isConfigFileDirty(f.id));
    $("btn-cfg-format").classList.toggle("hidden", f.format !== "json");

    const text = getActiveConfigText();
    const ta = $("cfg-textarea");
    if (ta && ta.value !== text) {
      ta.value = text;
    }
    const res = renderHighlightedEditor(text, f.format, f.key_settings);
    renderKeySettingsSidebar(f, res.foundMap);
    syncCfgScroll();
    updateCfgCursorStatus();
  }

  async function loadConfigEditorTab(forceReload) {
    if (forceReload || state.configFiles.length === 0) {
      let data;
      try {
        data = await apiFetch("/api/v1/server/config-files");
      } catch (err) {
        showCfgValidation(
          "Failed to load config files: " + (err && err.message ? err.message : String(err)),
          true
        );
        throw err;
      }
      state.configFiles = data.files || [];
      state.configFiles.forEach((f) => {
        state.configSavedSnapshots[f.id] = f.content || "";
        if (forceReload || !Object.prototype.hasOwnProperty.call(state.configDrafts, f.id)) {
          state.configDrafts[f.id] = f.content || "";
        }
      });
      if (!state.configFiles.some((f) => f.id === state.activeConfigFileId) && state.configFiles[0]) {
        state.activeConfigFileId = state.configFiles[0].id;
      }
    }
    renderConfigEditor();
  }

  async function waitForServerAfterRestart() {
    const banner = $("cfg-restart-banner");
    const title = $("cfg-restart-title");
    const detail = $("cfg-restart-detail");
    state.configRestarting = true;
    setCfgControlsDisabled(true);
    closeWebSocket(true);
    if (banner) banner.classList.remove("hidden");
    if (title) title.textContent = "Server is restarting…";
    if (detail) {
      detail.textContent =
        "Waiting for TetherGuard to come back online. If you changed http_bind or tls.enabled, navigate to the new URL.";
    }

    await new Promise((r) => setTimeout(r, 900));

    const maxAttempts = 40;
    let online = false;
    for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
      try {
        const resp = await fetch("/api/v1/health", {
          cache: "no-store",
          credentials: "same-origin",
        });
        if (resp.ok) {
          online = true;
          break;
        }
      } catch (_) {}
      if (detail) {
        detail.textContent =
          "Waiting for TetherGuard to come back online… (check " + attempt + "/" + maxAttempts + ")";
      }
      await new Promise((r) => setTimeout(r, 1200));
    }

    state.configRestarting = false;
    setCfgControlsDisabled(false);
    if (online) {
      if (banner) banner.classList.add("hidden");
      state.wsClosedByLogout = false;
      connectWebSocket();
      try {
        await refreshAll();
        await loadConfigEditorTab(true);
      } catch (_) {}
      showCfgValidation("Server restarted and is back online.", false);
      showToast("Server restarted and back online!");
    } else {
      if (title) title.textContent = "Still waiting for server…";
      if (detail) {
        detail.textContent =
          "The server has not answered on this address yet. If you changed the listen port or TLS setting in config.toml, open the new URL.";
      }
    }
  }

  async function saveOrValidateConfigFile(options) {
    const f = getActiveConfigFile();
    if (!f || state.configRestarting) return;
    const content = $("cfg-textarea").value;
    state.configDrafts[f.id] = content;

    if (options.restart) {
      const ok = window.confirm(
        "Save " + f.filename + " and restart TetherGuard server?\n\nConnected browsers and agents will briefly reconnect."
      );
      if (!ok) return;
    }

    setCfgControlsDisabled(true);
    try {
      const res = await apiFetch(
        "/api/v1/server/config-files/" + encodeURIComponent(f.id),
        {
          method: "PUT",
          body: JSON.stringify({
            content,
            validate_only: Boolean(options.validateOnly),
            restart: Boolean(options.restart),
          }),
        }
      );
      showCfgValidation(res.message || (options.validateOnly ? "Valid!" : "Saved!"), false);
      if (!options.validateOnly) {
        state.configSavedSnapshots[f.id] = content;
        f.content = content;
        renderConfigEditorTabs();
        $("cfg-dirty-badge").classList.add("hidden");
        showToast(res.message || "Saved " + f.filename);
      }
      if (res.restarting) {
        await waitForServerAfterRestart();
        return;
      }
      if (!options.validateOnly && (f.id === "policy.json" || f.id === "rules.toml" || f.id === "dns_config.json")) {
        await Promise.all([loadPolicyTab(), loadOverview(), loadAudit()]).catch(() => {});
      }
    } catch (err) {
      showCfgValidation(err && err.message ? err.message : String(err), true);
      reportErr(err);
    } finally {
      if (!state.configRestarting) setCfgControlsDisabled(false);
    }
  }

  async function restartServerOnly() {
    if (state.configRestarting) return;
    const ok = window.confirm(
      "Restart TetherGuard server now?\n\nUnsaved edits in the editor will NOT be saved first."
    );
    if (!ok) return;
    setCfgControlsDisabled(true);
    try {
      await apiFetch("/api/v1/server/restart", {
        method: "POST",
        body: JSON.stringify({}),
      });
      await waitForServerAfterRestart();
    } catch (err) {
      showCfgValidation(err && err.message ? err.message : String(err), true);
      reportErr(err);
      setCfgControlsDisabled(false);
    }
  }

  function wireConfigEditorEvents() {
    const ta = $("cfg-textarea");
    if (!ta) return;

    ta.addEventListener("input", () => {
      const f = getActiveConfigFile();
      if (!f) return;
      state.configDrafts[f.id] = ta.value;
      const res = renderHighlightedEditor(ta.value, f.format, f.key_settings);
      renderKeySettingsSidebar(f, res.foundMap);
      $("cfg-dirty-badge").classList.toggle("hidden", !isConfigFileDirty(f.id));
      renderConfigEditorTabs();
      updateCfgCursorStatus();
    });

    ta.addEventListener("scroll", syncCfgScroll);
    ta.addEventListener("click", updateCfgCursorStatus);
    ta.addEventListener("keyup", updateCfgCursorStatus);

    ta.addEventListener("keydown", (e) => {
      if (e.key === "Tab") {
        e.preventDefault();
        const start = ta.selectionStart;
        const end = ta.selectionEnd;
        ta.value = ta.value.slice(0, start) + "  " + ta.value.slice(end);
        ta.selectionStart = ta.selectionEnd = start + 2;
        ta.dispatchEvent(new Event("input"));
      } else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "s") {
        e.preventDefault();
        saveOrValidateConfigFile({ validateOnly: false, restart: false });
      }
    });

    const filterEl = $("cfg-key-filter");
    if (filterEl) {
      filterEl.addEventListener("input", () => {
        const f = getActiveConfigFile();
        if (!f) return;
        const res = renderHighlightedEditor(ta.value, f.format, f.key_settings);
        renderKeySettingsSidebar(f, res.foundMap);
      });
    }

    $("btn-cfg-reload").addEventListener("click", () => {
      showCfgValidation("", false);
      loadConfigEditorTab(true)
        .then(() => showToast("Reloaded config files from server"))
        .catch(reportErr);
    });

    $("btn-cfg-validate").addEventListener("click", () => {
      saveOrValidateConfigFile({ validateOnly: true, restart: false });
    });

    $("btn-cfg-format").addEventListener("click", () => {
      const f = getActiveConfigFile();
      if (!f || f.format !== "json") return;
      try {
        const parsed = JSON.parse(ta.value);
        ta.value = JSON.stringify(parsed, null, 2);
        ta.dispatchEvent(new Event("input"));
        showCfgValidation("Formatted JSON cleanly.", false);
      } catch (err) {
        showCfgValidation("Invalid JSON: " + err.message, true);
      }
    });

    $("btn-cfg-save").addEventListener("click", () => {
      saveOrValidateConfigFile({ validateOnly: false, restart: false });
    });

    $("btn-cfg-save-restart").addEventListener("click", () => {
      saveOrValidateConfigFile({ validateOnly: false, restart: true });
    });

    $("btn-cfg-restart-only").addEventListener("click", () => {
      restartServerOnly();
    });

    const showIgnoredToggle = $("toggle-show-ignored-accounts");
    if (showIgnoredToggle) {
      showIgnoredToggle.addEventListener("change", () => {
        state.showIgnoredAccounts = Boolean(showIgnoredToggle.checked);
        renderAccountsBindingTable();
      });
    }
  }

  async function boot() {
    wireEvents();
    try {
      const health = await apiFetch("/api/v1/health");
      if (health.setup_required) {
        showAuthGate(true, Boolean(health.setup_token_required));
        return;
      }
      try {
        await enterDashboard();
      } catch (_) {
        showAuthGate(false);
      }
    } catch (err) {
      showToast("Server unreachable: " + err.message);
    }
  }

  document.addEventListener("DOMContentLoaded", boot);
})();

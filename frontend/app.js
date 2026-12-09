/* Клієнтська логіка вебінтерфейсу системи OSecureAudit */

const state = {
  currentUser: { username: "admin", full_name: "Адміністратор безпеки ОС", role: "admin", clearance_level: 3 },
  currentScan: null,
  scanFilter: "ALL",
  presets: [],
  dashboardCache: null,
};

async function apiFetch(path, options = {}) {
  const res = await fetch(path, {
    headers: { "Content-Type": "application/json" },
    ...options,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.detail || `Помилка запиту (${res.status})`);
  }
  return data;
}

function statusBadgeHtml(status) {
  if (status === "PASS" || status === "INTACT") {
    return `<span class="badge badge-pass">${status}</span>`;
  }
  if (status === "WARN" || status === "PERM_CHANGED") {
    return `<span class="badge badge-warn">${status}</span>`;
  }
  return `<span class="badge badge-fail">${status}</span>`;
}

function switchTab(tabName) {
  document.querySelectorAll(".nav-btn").forEach((b) => {
    b.classList.toggle("active", b.dataset.tab === tabName);
  });
  document.querySelectorAll(".tab-panel").forEach((p) => {
    p.classList.toggle("active", p.id === `tab-${tabName}`);
  });

  if (tabName === "dashboard") loadDashboard();
  if (tabName === "compare") loadComparison();
  if (tabName === "fim") loadFimStatus();
  if (tabName === "auth") loadUsersAndEvents();
}

async function loadDashboard() {
  const data = await apiFetch("/api/dashboard");
  state.dashboardCache = data;

  if (data.latest_scan) {
    state.currentScan = data.latest_scan;
    document.getElementById("kpiScore").textContent = `${data.latest_scan.security_score}%`;
    document.getElementById("kpiTargetOs").textContent = data.latest_scan.target_os;
    document.getElementById("kpiChecksRatio").textContent =
      `${data.latest_scan.passed_checks} / ${data.latest_scan.total_checks} PASS`;
    document.getElementById("kpiRiskLevel").textContent = data.latest_scan.risk_level;
    renderCurrentScan();
  }

  const fim = data.fim_summary;
  const fimEl = document.getElementById("kpiFimStatus");
  fimEl.textContent = fim.overall_status === "SECURE" ? "ЦІЛІСНІСТЬ OK" : "КОМПРОМЕТАЦІЯ!";
  fimEl.style.color = fim.overall_status === "SECURE" ? "#15803d" : "#dc2626";
  document.getElementById("kpiFimFiles").textContent =
    `Незмінних файлів: ${fim.intact_files} із ${fim.total_files}`;

  const comp = data.comparison_overview;
  document.getElementById("kpiCompareBalance").textContent =
    `${comp.linux_score} : ${comp.windows_score}`;

  // Смуги доменів
  const barsContainer = document.getElementById("dashboardDomainBars");
  barsContainer.innerHTML = comp.domains
    .map(
      (d) => `
      <div class="domain-row">
        <div class="domain-row-top">
          <span>${d.domain}</span>
          <span>Linux: <b>${d.linux_score}</b> | Win: <b>${d.windows_score}</b></span>
        </div>
        <div class="dual-bar-track">
          <div class="bar-wrap"><div class="bar-fill-linux" style="width:${d.linux_score * 10}%"></div></div>
          <div class="bar-wrap"><div class="bar-fill-win" style="width:${d.windows_score * 10}%"></div></div>
        </div>
      </div>`
    )
    .join("");

  // Події
  const evList = document.getElementById("dashboardEventsList");
  evList.innerHTML = data.recent_events
    .map(
      (ev) => `
      <div class="event-item ${ev.severity}">
        <div class="event-meta">
          <span><b>${ev.module}</b> · ${ev.event_type}</span>
          <span>${ev.created_at}</span>
        </div>
        <div>${ev.description}</div>
      </div>`
    )
    .join("");

  // Таблиця сканувань
  const scansBody = document.getElementById("recentScansTableBody");
  scansBody.innerHTML = data.recent_scans
    .map(
      (s) => `
      <tr>
        <td>#${s.id}</td>
        <td><b>${s.target_os}</b></td>
        <td><span class="code-mono">${s.hostname}</span></td>
        <td>
          <span class="badge badge-pass">${s.passed_checks}</span>
          <span class="badge badge-warn">${s.warn_checks}</span>
          <span class="badge badge-fail">${s.failed_checks}</span>
        </td>
        <td><b>${s.security_score}%</b></td>
        <td>${s.risk_level}</td>
        <td>${s.created_at}</td>
      </tr>`
    )
    .join("");
}

function renderCurrentScan() {
  const s = state.currentScan;
  if (!s) return;

  const score = s.security_score;
  const circle = document.getElementById("scanScoreCircle");
  circle.textContent = `${score}%`;
  circle.style.borderColor = score >= 85 ? "#16a34a" : score >= 65 ? "#d97706" : "#dc2626";

  document.getElementById("scanTargetTitle").textContent =
    `${s.target_os} — Ризик: ${s.risk_level}`;
  document.getElementById("scanKernelSubtitle").textContent =
    `Хост: ${s.hostname} | Ядро: ${s.kernel_version} | Час: ${s.timestamp || s.created_at}`;

  const findings = s.findings || [];
  const norm = findings.map((f) => ({
    code: f.code || f.check_code,
    category: f.category,
    title: f.title,
    status: f.status,
    severity: f.severity,
    actual: f.actual || f.actual_value,
    expected: f.expected || f.expected_value,
    remediation: f.remediation,
  }));

  document.getElementById("cntAll").textContent = norm.length;
  document.getElementById("cntPass").textContent = norm.filter((x) => x.status === "PASS").length;
  document.getElementById("cntWarn").textContent = norm.filter((x) => x.status === "WARN").length;
  document.getElementById("cntFail").textContent = norm.filter((x) => x.status === "FAIL").length;

  const filtered =
    state.scanFilter === "ALL" ? norm : norm.filter((x) => x.status === state.scanFilter);

  document.getElementById("scanFindingsBody").innerHTML = filtered
    .map(
      (f) => `
      <tr>
        <td><span class="code-mono">${f.code}</span></td>
        <td>${f.category}</td>
        <td><b>${f.title}</b></td>
        <td><span class="badge badge-neutral">${f.severity}</span></td>
        <td>${statusBadgeHtml(f.status)}</td>
        <td><span class="code-mono">${f.actual}</span></td>
        <td>
          <div><b>Еталон:</b> ${f.expected}</div>
          <div style="margin-top:4px;color:#1e40af;"><b>Команда:</b> <span class="code-mono">${f.remediation}</span></div>
        </td>
      </tr>`
    )
    .join("");
}

async function triggerScan(mode) {
  const res = await apiFetch("/api/scan", {
    method: "POST",
    body: JSON.stringify({ mode, actor: state.currentUser.username }),
  });
  state.currentScan = res;
  state.scanFilter = "ALL";
  document.querySelectorAll("#scanFilterPills .pill").forEach((p) => {
    p.classList.toggle("active", p.dataset.filter === "ALL");
  });
  renderCurrentScan();
}

async function loadComparison() {
  const scenario = document.getElementById("compareScenarioSelect").value;
  const data = await apiFetch(`/api/compare?scenario=${encodeURIComponent(scenario)}`);

  document.getElementById("compLinuxTotal").textContent = `${data.linux_total_score} / 100`;
  document.getElementById("compWindowsTotal").textContent = `${data.windows_total_score} / 100`;
  document.getElementById("compRecommendation").textContent = data.recommendation;

  document.getElementById("compareMatrixBody").innerHTML = data.domains
    .map(
      (d) => `
      <tr>
        <td><b>${d.domain}</b><br><span class="badge badge-neutral">Вага: ${(d.weight * 100).toFixed(1)}%</span></td>
        <td>${d.linux_tech}</td>
        <td>${d.windows_tech}</td>
        <td>
          <span class="badge badge-pass">Linux: ${d.linux_score}</span><br>
          <span class="badge badge-info" style="margin-top:4px;">Win: ${d.windows_score}</span>
        </td>
        <td>${d.key_difference}</td>
      </tr>`
    )
    .join("");
}

async function loadAccessPresets() {
  const presets = await apiFetch("/api/access/presets");
  state.presets = presets;
  const bar = document.getElementById("accessPresetsBar");
  bar.innerHTML = presets
    .map(
      (p, idx) => `
      <button type="button" class="preset-btn" data-idx="${idx}">
        <strong>${idx + 1}. ${p.title}</strong>
        <span>${p.description}</span>
      </button>`
    )
    .join("");

  bar.querySelectorAll(".preset-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const p = state.presets[Number(btn.dataset.idx)].payload;
      document.getElementById("simSubjectName").value = p.subject_name;
      document.getElementById("simSubjectRole").value = p.subject_role;
      document.getElementById("simSubjectClearance").value = p.subject_clearance;
      document.getElementById("simSubjectIntegrity").value = p.subject_integrity;
      document.getElementById("simObjectPath").value = p.object_path;
      document.getElementById("simOwnerUser").value = p.owner_user;
      document.getElementById("simOwnerGroup").value = p.owner_group;
      document.getElementById("simPosixMode").value = p.posix_mode;
      document.getElementById("simObjectClass").value = p.object_classification;
      document.getElementById("simObjectIntegrity").value = p.object_integrity;
      document.getElementById("simNtfsAllow").value = p.ntfs_allow_roles.join(", ");
      document.getElementById("simNtfsDeny").value = p.ntfs_deny_roles.join(", ");
      document.getElementById("simOperation").value = p.operation;
      document.getElementById("simSelinuxEnforcing").checked = p.selinux_enforcing;
      runAccessSimulation();
    });
  });
}

async function runAccessSimulation() {
  const splitList = (val) =>
    val.split(",").map((s) => s.trim()).filter(Boolean);

  const payload = {
    subject_name: document.getElementById("simSubjectName").value.trim(),
    subject_role: document.getElementById("simSubjectRole").value.trim(),
    subject_clearance: document.getElementById("simSubjectClearance").value,
    subject_integrity: document.getElementById("simSubjectIntegrity").value,
    object_path: document.getElementById("simObjectPath").value.trim(),
    owner_user: document.getElementById("simOwnerUser").value.trim(),
    owner_group: document.getElementById("simOwnerGroup").value.trim(),
    posix_mode: document.getElementById("simPosixMode").value.trim(),
    object_classification: document.getElementById("simObjectClass").value,
    object_integrity: document.getElementById("simObjectIntegrity").value,
    ntfs_allow_roles: splitList(document.getElementById("simNtfsAllow").value),
    ntfs_deny_roles: splitList(document.getElementById("simNtfsDeny").value),
    operation: document.getElementById("simOperation").value,
    selinux_enforcing: document.getElementById("simSelinuxEnforcing").checked,
    actor: state.currentUser.username,
  };

  const res = await apiFetch("/api/access/simulate", {
    method: "POST",
    body: JSON.stringify(payload),
  });

  const lBadge = document.getElementById("linuxDecisionBadge");
  lBadge.textContent = res.linux_result.decision === "ALLOW" ? "ALLOW (ДОЗВОЛЕНО)" : "DENY (БЛОКОВАНО)";
  lBadge.className = `decision-badge decision-${res.linux_result.decision}`;
  document.getElementById("linuxTraceList").innerHTML = res.linux_result.trace
    .map((t) => `<li>${t}</li>`)
    .join("");

  const wBadge = document.getElementById("windowsDecisionBadge");
  wBadge.textContent = res.windows_result.decision === "ALLOW" ? "ALLOW (ДОЗВОЛЕНО)" : "DENY (БЛОКОВАНО)";
  wBadge.className = `decision-badge decision-${res.windows_result.decision}`;
  document.getElementById("windowsTraceList").innerHTML = res.windows_result.trace
    .map((t) => `<li>${t}</li>`)
    .join("");
}

function renderFim(data) {
  const banner = document.getElementById("fimAlertBanner");
  const isOk = data.overall_status === "SECURE";
  banner.classList.toggle("compromised", !isOk);

  document.getElementById("fimBannerTitle").textContent = isOk
    ? "Криптографічна цілісність підтверджена (Усі дайджести SHA-256 та HMAC валідні)"
    : "УВАГА! ВИЯВЛЕНО ПОРУШЕННЯ ЦІЛІСНОСТІ КОНФІГУРАЦІЙНИХ ФАЙЛІВ ОС!";
  document.getElementById("fimBannerDesc").textContent =
    `Час останньої перевірки: ${data.checked_at}`;
  document.getElementById("fimBannerStats").textContent =
    `Незмінних: ${data.intact_files} / ${data.total_files}`;

  document.getElementById("fimTableBody").innerHTML = data.files
    .map(
      (f) => `
      <tr>
        <td><b>${f.relative_name}</b></td>
        <td>${f.os_subsystem}</td>
        <td>${statusBadgeHtml(f.status)}</td>
        <td><span class="code-mono">${f.baseline_mode}</span> -> <span class="code-mono">${f.current_mode}</span></td>
        <td>
          <div>Еталон: <span class="code-mono">${f.baseline_sha256.slice(0, 24)}...</span></div>
          <div style="margin-top:3px;">Поточн.: <span class="code-mono">${f.current_sha256.slice(0, 24)}...</span></div>
        </td>
        <td>${f.details}</td>
      </tr>`
    )
    .join("");
}

async function loadFimStatus() {
  const data = await apiFetch("/api/fim/status");
  renderFim(data);
}

async function loadUsersAndEvents() {
  const [users, events] = await Promise.all([apiFetch("/api/users"), apiFetch("/api/events")]);

  document.getElementById("usersTableBody").innerHTML = users
    .map(
      (u) => `
      <tr>
        <td>#${u.id}</td>
        <td><span class="code-mono">${u.username}</span></td>
        <td><b>${u.full_name}</b></td>
        <td><span class="badge badge-info">${u.role}</span></td>
        <td>Рівень ${u.clearance_level}</td>
        <td>${u.created_at}</td>
      </tr>`
    )
    .join("");

  document.getElementById("fullEventsTableBody").innerHTML = events
    .map(
      (e) => `
      <tr>
        <td>#${e.id}</td>
        <td>${e.created_at}</td>
        <td><span class="badge ${e.severity === "CRITICAL" ? "badge-fail" : e.severity === "INFO" ? "badge-pass" : "badge-warn"}">${e.severity}</span></td>
        <td>${e.module}</td>
        <td><span class="code-mono">${e.actor}</span></td>
        <td><span class="code-mono">${e.event_type}</span></td>
        <td>${e.description}</td>
      </tr>`
    )
    .join("");
}

document.addEventListener("DOMContentLoaded", async () => {
  document.querySelectorAll(".nav-btn").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  });

  document.getElementById("quickLiveScanBtn").addEventListener("click", async () => {
    await triggerScan("linux_live");
    switchTab("scanner");
  });

  document.getElementById("exportReportBtn").addEventListener("click", () => {
    const blob = new Blob([JSON.stringify(state.dashboardCache || {}, null, 2)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "osecure_audit_report.json";
    a.click();
    URL.revokeObjectURL(url);
  });

  document.getElementById("runScanBtn").addEventListener("click", () => {
    const mode = document.getElementById("scanModeSelect").value;
    triggerScan(mode);
  });

  document.querySelectorAll("#scanFilterPills .pill").forEach((pill) => {
    pill.addEventListener("click", () => {
      state.scanFilter = pill.dataset.filter;
      document.querySelectorAll("#scanFilterPills .pill").forEach((p) => {
        p.classList.toggle("active", p === pill);
      });
      renderCurrentScan();
    });
  });

  document.getElementById("recalcCompareBtn").addEventListener("click", loadComparison);
  document.getElementById("compareScenarioSelect").addEventListener("change", loadComparison);

  document.getElementById("accessSimForm").addEventListener("submit", (e) => {
    e.preventDefault();
    runAccessSimulation();
  });

  document.getElementById("fimVerifyBtn").addEventListener("click", async () => {
    renderFim(await apiFetch("/api/fim/verify", { method: "POST" }));
  });
  document.getElementById("fimAttackBtn").addEventListener("click", async () => {
    renderFim(await apiFetch("/api/fim/simulate-attack", { method: "POST" }));
  });
  document.getElementById("fimRestoreBtn").addEventListener("click", async () => {
    renderFim(await apiFetch("/api/fim/restore", { method: "POST" }));
  });

  document.getElementById("loginForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const fb = document.getElementById("loginFeedback");
    try {
      const user = await apiFetch("/api/auth/login", {
        method: "POST",
        body: JSON.stringify({
          username: document.getElementById("loginUsername").value,
          password: document.getElementById("loginPassword").value,
        }),
      });
      state.currentUser = user;
      document.getElementById("currentUserLabel").textContent =
        `${user.username} (Рівень ${user.clearance_level})`;
      fb.style.color = "#15803d";
      fb.textContent = `Вхід успішний: ${user.full_name} (роль: ${user.role})`;
      loadUsersAndEvents();
    } catch (err) {
      fb.style.color = "#dc2626";
      fb.textContent = err.message;
    }
  });

  document.getElementById("registerForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const fb = document.getElementById("registerFeedback");
    try {
      const user = await apiFetch("/api/auth/register", {
        method: "POST",
        body: JSON.stringify({
          username: document.getElementById("regUsername").value,
          full_name: document.getElementById("regFullName").value,
          role: document.getElementById("regRole").value,
          password: document.getElementById("regPassword").value,
        }),
      });
      fb.style.color = "#15803d";
      fb.textContent = `Користувача «${user.username}» успішно зареєстровано з гешем PBKDF2-HMAC-SHA256!`;
      e.target.reset();
      loadUsersAndEvents();
    } catch (err) {
      fb.style.color = "#dc2626";
      fb.textContent = err.message;
    }
  });

  await loadDashboard();
  await loadComparison();
  await loadAccessPresets();
  await runAccessSimulation();
  await loadFimStatus();
});

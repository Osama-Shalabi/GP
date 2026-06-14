const API_BASE = "http://127.0.0.1:8000/api";
const token = localStorage.getItem("token");

if (!token) {
  window.location.href = "./index.html";
}

const dashboardShell = document.getElementById("dashboardShell");
const sidebarToggleButton = document.getElementById("sidebarToggleButton");
const logoutButton = document.getElementById("logoutButton");
const runDetectionBtn = document.getElementById("runDetectionBtn");
const metricTotalAlerts = document.getElementById("metricTotalAlerts");
const metricOpenAlerts = document.getElementById("metricOpenAlerts");
const metricHighRiskUsers = document.getElementById("metricHighRiskUsers");
const metricCriticalAlerts = document.getElementById("metricCriticalAlerts");
const metricAvgRiskScore = document.getElementById("metricAvgRiskScore");
const metricRiskResults = document.getElementById("metricRiskResults");
const metricNewAlerts = document.getElementById("metricNewAlerts");
const metricRecentUploads = document.getElementById("metricRecentUploads");
const detectionStatusInline = document.getElementById("detectionStatusInline");
const lastRunValue = document.getElementById("lastRunValue");
const profilesValue = document.getElementById("profilesValue");
const anomaliesValue = document.getElementById("anomaliesValue");
const modelsReadyValue = document.getElementById("modelsReadyValue");
const overviewMessage = document.getElementById("overviewMessage");
const recentAlertsBody = document.getElementById("recentAlertsBody");
const recentUploadsBody = document.getElementById("recentUploadsBody");
const topUsersList = document.getElementById("topUsersList");
const riskWatchlist = document.getElementById("riskWatchlist");
const coverageNormalized = document.getElementById("coverageNormalized");
const coverageDetections = document.getElementById("coverageDetections");
const coverageRiskResults = document.getElementById("coverageRiskResults");
const coverageForwarded = document.getElementById("coverageForwarded");

function setSidebarCollapsed(collapsed) {
  dashboardShell.classList.toggle("sidebar-collapsed", collapsed);
}

function initializeSidebarState() {
  const isSmallScreen = window.matchMedia("(max-width: 1000px)").matches;
  setSidebarCollapsed(isSmallScreen);
}

function formatDateTime(value) {
  if (!value) return "-";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "-";
  return date.toLocaleString("en-US", {
    month: "short",
    day: "numeric",
    year: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

function getTodayIsoDate() {
  const now = new Date();
  const offset = now.getTimezoneOffset();
  return new Date(now.getTime() - offset * 60000).toISOString().slice(0, 10);
}

function severityLabel(severity) {
  const map = {
    critical: "High",
    high: "High",
    medium: "Medium",
    low: "Low",
  };
  return map[severity] || severity || "-";
}

function severityClass(severity) {
  const map = {
    critical: "high",
    high: "high",
    medium: "medium",
    low: "low",
  };
  return map[severity] || "low";
}

function statusLabel(status) {
  const map = {
    open: "Open",
    investigating: "Investigating",
    resolved: "Resolved",
    false_positive: "False Positive",
  };
  return map[status] || status || "-";
}

function sourceLabel(sourceType) {
  const map = {
    logon: "User Activity",
    file: "File Access",
    email: "Email Activity",
    web: "Web Activity",
    device: "Removable Device",
  };
  return map[sourceType] || sourceType || "-";
}

function prettifyStatus(status) {
  const map = {
    complete: "Complete",
    error: "Error",
    processing: "Processing",
    pending: "Pending",
  };
  return map[status] || statusLabel(status);
}

function setOverviewMessage(text, type = "") {
  overviewMessage.textContent = text;
  overviewMessage.className = "overview-message";
  if (type) {
    overviewMessage.classList.add(`is-${type}`);
  }
}

function setDetectionStatus(label, state = "") {
  detectionStatusInline.textContent = label;
  detectionStatusInline.className = "status-inline";
  if (state) {
    detectionStatusInline.classList.add(`is-${state}`);
  }
}

async function fetchJson(url, options = {}) {
  const response = await fetch(url, {
    ...options,
    headers: {
      Authorization: `Token ${token}`,
      ...(options.headers || {}),
    },
  });

  if (response.status === 401) {
    localStorage.removeItem("token");
    localStorage.removeItem("uebaUser");
    window.location.href = "./index.html";
    return null;
  }

  const data = await response.json();
  if (!response.ok) {
    throw new Error(data.detail || "Request failed.");
  }
  return data;
}

async function handleLogout() {
  logoutButton.disabled = true;
  try {
    await fetch(`${API_BASE}/auth/logout/`, {
      method: "POST",
      headers: {
        Authorization: `Token ${token}`,
      },
    });
  } catch (error) {
    // Clear local session even if the backend call fails.
  } finally {
    localStorage.removeItem("token");
    localStorage.removeItem("uebaUser");
    window.location.href = "./index.html";
  }
}

function sortedByDate(rows, key) {
  return [...rows].sort((a, b) => new Date(b[key] || 0) - new Date(a[key] || 0));
}

function renderRecentAlerts(rows) {
  if (!rows.length) {
    recentAlertsBody.innerHTML = '<tr><td colspan="5" class="empty-row">No alerts available.</td></tr>';
    return;
  }

  recentAlertsBody.innerHTML = rows.slice(0, 5).map((row) => `
    <tr>
      <td><a class="table-link" href="./alert-detail.html?id=${row.id}">ALT-${String(row.id).padStart(4, "0")}</a></td>
      <td>${row.user_id}</td>
      <td><span class="risk-chip ${severityClass(row.severity)}">${severityLabel(row.severity)}</span></td>
      <td>${Math.round(Number(row.risk_score || 0))}</td>
      <td><span class="status-badge ${row.status}">${statusLabel(row.status)}</span></td>
    </tr>
  `).join("");
}

function renderRecentUploads(rows) {
  if (!rows.length) {
    recentUploadsBody.innerHTML = '<tr><td colspan="4" class="empty-row">No uploads available.</td></tr>';
    return;
  }

  recentUploadsBody.innerHTML = rows.slice(0, 5).map((row) => `
    <tr>
      <td>${row.filename}</td>
      <td>${sourceLabel(row.source_type)}</td>
      <td>${row.uploaded_by_name || "-"}</td>
      <td><span class="status-badge ${row.status || "pending"}">${prettifyStatus(row.status || "pending")}</span></td>
    </tr>
  `).join("");
}

function renderTopUsers(rows) {
  if (!rows.length) {
    topUsersList.innerHTML = '<div class="stack-empty">No user impact data available.</div>';
    return;
  }

  topUsersList.innerHTML = rows.map((row) => `
    <div class="stack-item">
      <div class="stack-item-top">
        <span class="stack-item-title">${row.user_id}</span>
        <span class="stack-item-value">${row.count}</span>
      </div>
      <div class="stack-item-meta">Alerts tied to this user</div>
    </div>
  `).join("");
}

function renderRiskWatchlist(rows) {
  if (!rows.length) {
    riskWatchlist.innerHTML = '<div class="stack-empty">No risk windows available.</div>';
    return;
  }

  riskWatchlist.innerHTML = rows.slice(0, 5).map((row) => `
    <div class="stack-item">
      <div class="stack-item-top">
        <span class="stack-item-title">${row.user_id}</span>
        <span class="stack-item-value">${Math.round(Number(row.risk_score || 0))}</span>
      </div>
      <div class="stack-item-meta">${severityLabel(row.severity)} risk | ${row.anomaly_count || 0} anomalies</div>
    </div>
  `).join("");
}

async function loadOverview() {
  try {
    const today = getTodayIsoDate();
    const [
      stats,
      summary,
      alerts,
      todayAlerts,
      uploads,
      riskAll,
      outputs,
      modelStatus,
    ] = await Promise.all([
      fetchJson(`${API_BASE}/stats/`),
      fetchJson(`${API_BASE}/alerts/summary/`),
      fetchJson(`${API_BASE}/alerts/`),
      fetchJson(`${API_BASE}/alerts/?date_from=${today}&date_to=${today}`),
      fetchJson(`${API_BASE}/logs/`),
      fetchJson(`${API_BASE}/detection/risk/`),
      fetchJson(`${API_BASE}/detection/outputs/`),
      fetchJson(`${API_BASE}/detection/models/status/`),
    ]);

    metricTotalAlerts.textContent = summary.total_alerts ?? 0;
    metricOpenAlerts.textContent = `${summary.by_status?.open ?? 0} open alerts`;
    const riskResults = riskAll.results || [];
    const highRiskUsers = new Set(
      riskResults
        .filter((row) => row.severity === "high" || row.severity === "critical")
        .map((row) => row.user_id)
    );
    metricHighRiskUsers.textContent = highRiskUsers.size;
    metricCriticalAlerts.textContent = `${summary.by_severity?.critical ?? 0} critical alerts`;
    const avgRisk = riskResults.length
      ? Math.round(riskResults.reduce((sum, row) => sum + Number(row.risk_score || 0), 0) / riskResults.length)
      : 0;
    metricAvgRiskScore.textContent = avgRisk;
    metricRiskResults.textContent = `${riskAll.count ?? riskResults.length} risk windows`;
    metricNewAlerts.textContent = todayAlerts.count ?? 0;
    metricRecentUploads.textContent = `${uploads.count ?? 0} uploaded files`;

    const outputsRows = sortedByDate(outputs.results || [], "created_at");
    const latestOutput = outputsRows[0];
    lastRunValue.textContent = latestOutput ? formatDateTime(latestOutput.created_at) : "-";
    profilesValue.textContent = stats.detection?.daily_profiles ?? 0;
    anomaliesValue.textContent = stats.detection?.anomalies_detected ?? 0;
    modelsReadyValue.textContent = modelStatus.ensemble_ready ? "Yes" : "No";

    if (latestOutput) {
      setDetectionStatus("Ready", "ready");
      setOverviewMessage("Latest detection data loaded successfully.", "success");
    } else if (modelStatus.ensemble_ready) {
      setDetectionStatus("Idle", "");
      setOverviewMessage("Models are ready. Start a detection run when needed.");
    } else {
      setDetectionStatus("Not Ready", "error");
      setOverviewMessage("Detection model files are incomplete.", "error");
    }

    coverageNormalized.textContent = stats.logs?.normalized_records ?? 0;
    coverageDetections.textContent = stats.detection?.detection_outputs ?? 0;
    coverageRiskResults.textContent = stats.detection?.risk_results ?? 0;
    coverageForwarded.textContent = stats.alerts?.forwarded_to_siem ?? 0;

    renderRecentAlerts(sortedByDate(alerts.results || [], "created_at"));
    renderRecentUploads(sortedByDate(uploads.results || [], "upload_time"));
    renderTopUsers(summary.top_affected_users || []);
    renderRiskWatchlist(sortedByDate(riskResults, "created_at").sort((a, b) => Number(b.risk_score || 0) - Number(a.risk_score || 0)));
  } catch (error) {
    setDetectionStatus("Error", "error");
    setOverviewMessage(`Could not load overview data: ${error.message}`, "error");
    recentAlertsBody.innerHTML = `<tr><td colspan="5" class="empty-row">Could not load alerts: ${error.message}</td></tr>`;
    recentUploadsBody.innerHTML = `<tr><td colspan="4" class="empty-row">Could not load uploads: ${error.message}</td></tr>`;
    topUsersList.innerHTML = `<div class="stack-empty">${error.message}</div>`;
    riskWatchlist.innerHTML = `<div class="stack-empty">${error.message}</div>`;
  }
}

async function runDetection() {
  runDetectionBtn.disabled = true;
  runDetectionBtn.textContent = "Running...";
  setDetectionStatus("Running", "running");
  setOverviewMessage("Detection run in progress...");

  try {
    const result = await fetchJson(`${API_BASE}/detection/run/`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ model: "ensemble" }),
    });
    setOverviewMessage(
      `Detection complete. ${result.alerts_generated} alerts generated from ${result.profiles_built} profiles.`,
      "success"
    );
    await loadOverview();
  } catch (error) {
    setDetectionStatus("Error", "error");
    setOverviewMessage(`Detection failed: ${error.message}`, "error");
  } finally {
    runDetectionBtn.disabled = false;
    runDetectionBtn.textContent = "Run Detection";
  }
}

sidebarToggleButton.addEventListener("click", () => {
  setSidebarCollapsed(!dashboardShell.classList.contains("sidebar-collapsed"));
});
logoutButton.addEventListener("click", handleLogout);

window.addEventListener("resize", initializeSidebarState);
runDetectionBtn.addEventListener("click", runDetection);

initializeSidebarState();
loadOverview();

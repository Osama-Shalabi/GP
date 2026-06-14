const API_BASE = "http://127.0.0.1:8000/api";
const token = localStorage.getItem("token");

if (!token) {
  window.location.href = "./index.html";
}

const dashboardShell = document.getElementById("dashboardShell");
const sidebarToggleButton = document.getElementById("sidebarToggleButton");
const logoutButton = document.getElementById("logoutButton");
const startDetectionBtn = document.getElementById("startDetectionBtn");
const refreshDetectionBtn = document.getElementById("refreshDetectionBtn");
const mitreToggle = document.getElementById("mitreToggle");
const runMessage = document.getElementById("runMessage");
const lastRunText = document.getElementById("lastRunText");
const statusPill = document.getElementById("statusPill");
const statusText = document.getElementById("statusText");
const metricTotalAlerts = document.getElementById("metricTotalAlerts");
const metricHighRiskUsers = document.getElementById("metricHighRiskUsers");
const metricAvgRisk = document.getElementById("metricAvgRisk");
const metricNewAlerts = document.getElementById("metricNewAlerts");
const dangerousUsersList = document.getElementById("dangerousUsersList");
const progressPreprocess = document.getElementById("progressPreprocess");
const progressFeatures = document.getElementById("progressFeatures");
const progressScoring = document.getElementById("progressScoring");

function setSidebarCollapsed(collapsed) {
  dashboardShell.classList.toggle("sidebar-collapsed", collapsed);
}

function initializeSidebarState() {
  const isSmallScreen = window.matchMedia("(max-width: 1000px)").matches;
  setSidebarCollapsed(isSmallScreen);
}

function setRunMessage(text, type = "") {
  runMessage.textContent = text;
  runMessage.className = "run-message";
  if (type) {
    runMessage.classList.add(`is-${type}`);
  }
}

function setStatus(state, label) {
  statusPill.className = "status-pill";
  if (state) {
    statusPill.classList.add(`is-${state}`);
  }
  statusText.textContent = label;
}

function setProgress(stepCount = 0) {
  [progressPreprocess, progressFeatures, progressScoring].forEach((segment, index) => {
    segment.classList.toggle("is-active", index < stepCount);
  });
}

function formatDateTime(value) {
  if (!value) {
    return "-";
  }
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) {
    return "-";
  }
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
  const local = new Date(now.getTime() - offset * 60000);
  return local.toISOString().slice(0, 10);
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

function formatDateOnly(value) {
  if (!value) {
    return "-";
  }
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) {
    return value;
  }
  return date.toLocaleDateString("en-US", {
    month: "short",
    day: "numeric",
    year: "numeric",
  });
}

function severityLabel(severity) {
  const map = {
    critical: "Critical",
    high: "High",
    medium: "Medium",
    low: "Low",
  };
  return map[severity] || severity || "-";
}

function severityRank(severity) {
  const map = {
    critical: 4,
    high: 3,
    medium: 2,
    low: 1,
  };
  return map[severity] || 0;
}

function renderDangerousUsers(rows) {
  if (!rows.length) {
    dangerousUsersList.innerHTML = '<div class="dangerous-users-empty">No risk-ranked users available yet.</div>';
    return;
  }

  const bestPerUser = new Map();

  rows.forEach((row) => {
    const existing = bestPerUser.get(row.user_id);
    if (!existing) {
      bestPerUser.set(row.user_id, row);
      return;
    }

    const existingSeverity = severityRank(existing.severity);
    const currentSeverity = severityRank(row.severity);
    if (currentSeverity > existingSeverity) {
      bestPerUser.set(row.user_id, row);
      return;
    }

    if (currentSeverity === existingSeverity) {
      const existingRisk = Number(existing.risk_score || 0);
      const currentRisk = Number(row.risk_score || 0);
      if (currentRisk > existingRisk) {
        bestPerUser.set(row.user_id, row);
        return;
      }

      if (currentRisk === existingRisk) {
        const existingAnomalies = Number(existing.anomaly_count || 0);
        const currentAnomalies = Number(row.anomaly_count || 0);
        if (currentAnomalies > existingAnomalies) {
          bestPerUser.set(row.user_id, row);
        }
      }
    }
  });

  const ranked = [...bestPerUser.values()]
    .sort((a, b) => {
      const severityDiff = severityRank(b.severity) - severityRank(a.severity);
      if (severityDiff !== 0) return severityDiff;
      const riskDiff = Number(b.risk_score || 0) - Number(a.risk_score || 0);
      if (riskDiff !== 0) return riskDiff;
      return Number(b.anomaly_count || 0) - Number(a.anomaly_count || 0);
    })
    .slice(0, 6);

  dangerousUsersList.innerHTML = ranked.map((row) => `
    <div class="dangerous-user-row">
      <div class="dangerous-user-main">
        <div class="dangerous-user-id">${row.user_id}</div>
        <div class="dangerous-user-window">${formatDateOnly(row.window_start)} - ${formatDateOnly(row.window_end)}</div>
      </div>
      <span class="severity-chip ${row.severity}">${severityLabel(row.severity)}</span>
      <div class="dangerous-user-stat">
        <div class="dangerous-user-stat-label">Risk Score</div>
        <div class="dangerous-user-stat-value">${Math.round(Number(row.risk_score || 0))}</div>
      </div>
      <div class="dangerous-user-stat">
        <div class="dangerous-user-stat-label">Anomalies</div>
        <div class="dangerous-user-stat-value">${row.anomaly_count || 0}</div>
      </div>
      <div class="dangerous-user-stat">
        <div class="dangerous-user-stat-label">Peak</div>
        <div class="dangerous-user-stat-value">${Math.round(Number(row.peak_score || 0))}</div>
      </div>
    </div>
  `).join("");
}

async function loadStatusAndMetrics() {
  try {
    const today = getTodayIsoDate();
    const [
      summary,
      riskAll,
      riskHigh,
      riskCritical,
      outputs,
      modelStatus,
      stats,
      todayAlerts,
    ] = await Promise.all([
      fetchJson(`${API_BASE}/alerts/summary/`),
      fetchJson(`${API_BASE}/detection/risk/`),
      fetchJson(`${API_BASE}/detection/risk/?severity=high`),
      fetchJson(`${API_BASE}/detection/risk/?severity=critical`),
      fetchJson(`${API_BASE}/detection/outputs/`),
      fetchJson(`${API_BASE}/detection/models/status/`),
      fetchJson(`${API_BASE}/stats/`),
      fetchJson(`${API_BASE}/alerts/?date_from=${today}&date_to=${today}`),
    ]);

    metricTotalAlerts.textContent = summary?.total_alerts ?? 0;
    metricHighRiskUsers.textContent = (riskHigh?.count || 0) + (riskCritical?.count || 0);

    const riskResults = riskAll?.results || [];
    const avgRisk = riskResults.length
      ? Math.round(riskResults.reduce((sum, item) => sum + Number(item.risk_score || 0), 0) / riskResults.length)
      : 0;
    metricAvgRisk.textContent = avgRisk;

    metricNewAlerts.textContent = todayAlerts?.count ?? 0;
    renderDangerousUsers(riskResults);

    const latestOutput = outputs?.results?.[0];
    lastRunText.textContent = latestOutput ? formatDateTime(latestOutput.created_at) : "-";

    if (latestOutput) {
      setStatus("success", "Ready");
      setProgress(3);
    } else if (modelStatus?.ensemble_ready || stats?.detection?.daily_profiles) {
      setStatus("", "Idle");
      setProgress(1);
    } else {
      setStatus("", "Idle");
      setProgress(0);
    }
  } catch (error) {
    setRunMessage(`Could not refresh detection data: ${error.message}`, "error");
    setStatus("error", "Error");
    setProgress(0);
    dangerousUsersList.innerHTML = `<div class="dangerous-users-empty">Could not load dangerous users: ${error.message}</div>`;
  }
}

async function refreshDetectionResults() {
  refreshDetectionBtn.disabled = true;
  refreshDetectionBtn.textContent = "Refreshing...";
  setRunMessage("Refreshing detection results...", "");

  try {
    await loadStatusAndMetrics();
    setRunMessage("Detection results refreshed.", "success");
  } catch (error) {
    setRunMessage(`Could not refresh detection results: ${error.message}`, "error");
  } finally {
    refreshDetectionBtn.disabled = false;
    refreshDetectionBtn.textContent = "Refresh Results";
  }
}

async function runDetection() {
  startDetectionBtn.disabled = true;
  refreshDetectionBtn.disabled = true;
  setRunMessage("Detection run in progress...", "");
  setStatus("running", "Running");
  setProgress(1);

  try {
    const data = await fetchJson(`${API_BASE}/detection/run/`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        model: "ensemble",
      }),
    });

    setProgress(3);
    setStatus("success", "Complete");
    setRunMessage(
      `Detection finished. ${data.alerts_generated} alerts generated from ${data.profiles_built} profiles.`,
      "success"
    );
    await loadStatusAndMetrics();
  } catch (error) {
    setStatus("error", "Failed");
    setProgress(0);
    setRunMessage(`Detection failed: ${error.message}`, "error");
  } finally {
    startDetectionBtn.disabled = false;
    refreshDetectionBtn.disabled = false;
  }
}

function syncToggleState() {
  document.querySelectorAll(".toggle-row").forEach((row) => {
    const input = row.querySelector("input");
    const label = row.querySelector(".toggle-state");
    if (input && label) {
      label.textContent = input.checked ? "ON" : "OFF";
    }
  });
}

sidebarToggleButton.addEventListener("click", () => {
  setSidebarCollapsed(!dashboardShell.classList.contains("sidebar-collapsed"));
});
logoutButton.addEventListener("click", handleLogout);

window.addEventListener("resize", initializeSidebarState);
startDetectionBtn.addEventListener("click", runDetection);
refreshDetectionBtn.addEventListener("click", refreshDetectionResults);
[mitreToggle].forEach((toggle) => {
  toggle.addEventListener("change", syncToggleState);
});

initializeSidebarState();
syncToggleState();
loadStatusAndMetrics();

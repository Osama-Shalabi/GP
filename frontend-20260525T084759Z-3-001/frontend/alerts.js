const API_BASE = "http://127.0.0.1:8000/api";
const token = localStorage.getItem("token");

if (!token) {
  window.location.href = "./index.html";
}

const dashboardShell = document.getElementById("dashboardShell");
const sidebarToggleButton = document.getElementById("sidebarToggleButton");
const logoutButton = document.getElementById("logoutButton");
const searchInput = document.getElementById("searchInput");
const lastDaysFilter = document.getElementById("lastDaysFilter");
const severityFilter = document.getElementById("severityFilter");
const userFilter = document.getElementById("userFilter");
const statusFilter = document.getElementById("statusFilter");
const moreFiltersBtn = document.getElementById("moreFiltersBtn");
const exportFormatSelect = document.getElementById("exportFormatSelect");
const alertsTableBody = document.getElementById("alertsTableBody");
const detailTableBody = document.getElementById("detailTableBody");
const topUsersList = document.getElementById("topUsersList");
const summaryTotalAlerts = document.getElementById("summaryTotalAlerts");
const summaryHighRisk = document.getElementById("summaryHighRisk");
const summaryNewToday = document.getElementById("summaryNewToday");
const alertsPrevBtn = document.getElementById("alertsPrevBtn");
const alertsNextBtn = document.getElementById("alertsNextBtn");
const alertsPageLabel = document.getElementById("alertsPageLabel");

let alertsResults = [];
let filteredAlerts = [];
let alertDetailsCache = new Map();
let currentPage = 1;
const pageSize = 5;

function setSidebarCollapsed(collapsed) {
  dashboardShell.classList.toggle("sidebar-collapsed", collapsed);
}

function initializeSidebarState() {
  const isSmallScreen = window.matchMedia("(max-width: 1000px)").matches;
  setSidebarCollapsed(isSmallScreen);
}

function formatDateTime(value, withYear = false) {
  if (!value) {
    return "-";
  }
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) {
    return "-";
  }
  const options = {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  };
  if (withYear) {
    options.year = "numeric";
  }
  return date.toLocaleString("en-US", options);
}

function getTodayIsoDate() {
  const now = new Date();
  const offset = now.getTimezoneOffset();
  return new Date(now.getTime() - offset * 60000).toISOString().slice(0, 10);
}

function getDateDaysAgo(days) {
  const now = new Date();
  now.setDate(now.getDate() - days);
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

function sourceTypeFromDetail(detail) {
  const factor = detail?.explanation?.contributing_factors?.[0]?.feature || "";
  if (factor.includes("email")) return "Email";
  if (factor.includes("file")) return "File Access";
  if (factor.includes("domain") || factor.includes("web")) return "Web Activity";
  if (factor.includes("device") || factor.includes("usb")) return "Device";
  if (factor.includes("logon")) return "Logon";
  return "Risk Event";
}

function eventTextFromDetail(detail) {
  return detail?.explanation?.top_concern || detail?.explanation?.summary || "Behavioral deviation detected";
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

  if (response.headers.get("content-type")?.includes("application/json")) {
    const data = await response.json();
    if (!response.ok) {
      throw new Error(data.detail || "Request failed.");
    }
    return data;
  }

  if (!response.ok) {
    throw new Error("Request failed.");
  }
  return response;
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

async function fetchAlertDetail(alertId) {
  if (alertDetailsCache.has(alertId)) {
    return alertDetailsCache.get(alertId);
  }
  const detail = await fetchJson(`${API_BASE}/alerts/${alertId}/`);
  alertDetailsCache.set(alertId, detail);
  return detail;
}

async function loadSummary() {
  const [summary, todayAlerts] = await Promise.all([
    fetchJson(`${API_BASE}/alerts/summary/`),
    fetchJson(`${API_BASE}/alerts/?date_from=${getTodayIsoDate()}&date_to=${getTodayIsoDate()}`),
  ]);

  summaryTotalAlerts.textContent = summary.total_alerts ?? 0;
  summaryHighRisk.textContent = summary.high_risk_alerts ?? 0;
  summaryNewToday.textContent = todayAlerts.count ?? 0;

  topUsersList.innerHTML = (summary.top_affected_users || [])
    .map((item) => `
      <div class="top-user-row">
        <span>${item.user_id}</span>
        <strong>${item.count}</strong>
      </div>
    `)
    .join("") || '<div class="top-user-row"><span>No data</span><strong>0</strong></div>';
}

function buildAlertsQuery() {
  const params = new URLSearchParams();
  const severity = severityFilter.value;
  const userId = userFilter.value;
  const status = statusFilter.value;
  const days = Number(lastDaysFilter.value);

  if (severity) params.set("severity", severity);
  if (userId) params.set("user_id", userId);
  if (status) params.set("status", status);
  if (days > 0) {
    params.set("date_from", getDateDaysAgo(days));
    params.set("date_to", getTodayIsoDate());
  }
  return params.toString();
}

async function loadAlerts() {
  const query = buildAlertsQuery();
  const data = await fetchJson(`${API_BASE}/alerts/${query ? `?${query}` : ""}`);
  alertsResults = data.results || [];

  const uniqueUsers = [...new Set(alertsResults.map((item) => item.user_id))].sort();
  const existing = userFilter.value;
  userFilter.innerHTML = '<option value="">Users</option>' + uniqueUsers.map((user) => `<option value="${user}">${user}</option>`).join("");
  if (uniqueUsers.includes(existing)) {
    userFilter.value = existing;
  }

  applyClientFilters();
}

function applyClientFilters() {
  const search = searchInput.value.trim().toLowerCase();
  filteredAlerts = alertsResults.filter((item) => {
    if (!search) return true;
    return (
      String(item.id).includes(search) ||
      `alt-${String(item.id).padStart(4, "0")}`.includes(search) ||
      item.user_id.toLowerCase().includes(search)
    );
  });
  currentPage = 1;
  renderAlertsTable();
  loadDetailRows();
}

function renderAlertsTable() {
  if (!filteredAlerts.length) {
    alertsTableBody.innerHTML = '<tr><td colspan="7" class="empty-row">No alerts match the selected filters.</td></tr>';
    alertsPageLabel.textContent = "1-0 of 0";
    alertsPrevBtn.disabled = true;
    alertsNextBtn.disabled = true;
    return;
  }

  const totalPages = Math.ceil(filteredAlerts.length / pageSize);
  currentPage = Math.min(currentPage, totalPages);
  const start = (currentPage - 1) * pageSize;
  const pageRows = filteredAlerts.slice(start, start + pageSize);

  alertsTableBody.innerHTML = pageRows.map((item) => `
    <tr>
      <td><a href="./alert-detail.html?id=${item.id}" class="alert-link">ALT-${String(item.id).padStart(4, "0")}</a></td>
      <td>${item.user_id}</td>
      <td><span class="risk-chip ${severityClass(item.severity)}">${severityLabel(item.severity)}</span></td>
      <td>${Math.round(Number(item.risk_score || 0))}</td>
      <td class="mitre-cell" id="mitre-${item.id}">Loading...</td>
      <td>${formatDateTime(item.created_at)}</td>
      <td><span class="status-badge ${item.status}">${statusLabel(item.status)}</span></td>
    </tr>
  `).join("");

  alertsPageLabel.textContent = `${start + 1}-${Math.min(start + pageSize, filteredAlerts.length)} of ${filteredAlerts.length}`;
  alertsPrevBtn.disabled = currentPage === 1;
  alertsNextBtn.disabled = currentPage === totalPages;

  hydrateMitreCells(pageRows);
}

async function hydrateMitreCells(rows) {
  await Promise.all(rows.map(async (row) => {
    try {
      const detail = await fetchAlertDetail(row.id);
      const technique = detail.mitre_mappings?.[0]?.technique;
      const cell = document.getElementById(`mitre-${row.id}`);
      if (!cell) return;
      if (technique?.technique_id) {
        cell.innerHTML = `<a href="${technique.url || "#"}" target="_blank" rel="noreferrer">${technique.technique_id} ${technique.technique_name}</a>`;
      } else {
        cell.textContent = "No mapping";
      }
    } catch {
      const cell = document.getElementById(`mitre-${row.id}`);
      if (cell) cell.textContent = "Unavailable";
    }
  }));
}

async function loadDetailRows() {
  if (!filteredAlerts.length) {
    detailTableBody.innerHTML = '<tr><td colspan="7" class="empty-row">No alert details to show.</td></tr>';
    return;
  }

  const rows = filteredAlerts.slice(0, 5);
  const details = await Promise.all(rows.map((row) => fetchAlertDetail(row.id).catch(() => null)));

  detailTableBody.innerHTML = rows.map((row, index) => {
    const detail = details[index];
    return `
      <tr>
        <td>${formatDateTime(row.created_at, true)}</td>
        <td>${sourceTypeFromDetail(detail)}</td>
        <td>${row.user_id}</td>
        <td><a href="./alert-detail.html?id=${row.id}" class="event-link">${eventTextFromDetail(detail)}</a></td>
        <td>${formatDateTime(row.created_at, true)}</td>
        <td><span class="status-badge ${row.status}">${statusLabel(row.status)}</span></td>
        <td><a href="./alert-detail.html?id=${row.id}" class="detail-action-btn">View Details</a></td>
      </tr>
    `;
  }).join("");
}

function applySeverityChip(value) {
  severityFilter.value = value;
  loadAlerts();
}

function getDownloadFilename(response, fallbackName) {
  const disposition = response.headers.get("content-disposition") || "";
  const match = disposition.match(/filename="?([^"]+)"?/i);
  return match ? match[1] : fallbackName;
}

async function triggerExport() {
  const format = exportFormatSelect.value;
  if (!format) {
    return;
  }

  exportFormatSelect.disabled = true;

  try {
    const response = await fetch(`${API_BASE}/alerts/export/?export_format=${format}`, {
      headers: {
        Authorization: `Token ${token}`,
      },
    });

    if (response.status === 401) {
      localStorage.removeItem("token");
      localStorage.removeItem("uebaUser");
      window.location.href = "./index.html";
      return;
    }

    if (!response.ok) {
      let message = "Export failed.";
      const contentType = response.headers.get("content-type") || "";
      if (contentType.includes("application/json")) {
        const data = await response.json();
        message = data.detail || message;
      }
      throw new Error(message);
    }

    const blob = await response.blob();
    const extension = format === "json" ? "json" : "csv";
    const fallbackName = `alerts_export.${extension}`;
    const downloadUrl = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = downloadUrl;
    link.download = getDownloadFilename(response, fallbackName);
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(downloadUrl);
  } catch (error) {
    alert(error.message);
  } finally {
    exportFormatSelect.disabled = false;
    exportFormatSelect.value = "";
  }
}

sidebarToggleButton.addEventListener("click", () => {
  setSidebarCollapsed(!dashboardShell.classList.contains("sidebar-collapsed"));
});
logoutButton.addEventListener("click", handleLogout);

window.addEventListener("resize", initializeSidebarState);
searchInput.addEventListener("input", applyClientFilters);
lastDaysFilter.addEventListener("change", loadAlerts);
severityFilter.addEventListener("change", () => {
  loadAlerts();
});
userFilter.addEventListener("change", loadAlerts);
statusFilter.addEventListener("change", loadAlerts);
alertsPrevBtn.addEventListener("click", () => {
  currentPage -= 1;
  renderAlertsTable();
});
alertsNextBtn.addEventListener("click", () => {
  currentPage += 1;
  renderAlertsTable();
});
moreFiltersBtn.addEventListener("click", () => statusFilter.focus());
exportFormatSelect.addEventListener("change", triggerExport);

function clearFilters() {
  searchInput.value = "";
  severityFilter.value = "";
  userFilter.value = "";
  statusFilter.value = "";
  loadAlerts();
}

initializeSidebarState();
Promise.all([loadSummary(), loadAlerts()]).catch((error) => {
  alertsTableBody.innerHTML = `<tr><td colspan="7" class="empty-row">Could not load alerts: ${error.message}</td></tr>`;
  detailTableBody.innerHTML = `<tr><td colspan="7" class="empty-row">Could not load details: ${error.message}</td></tr>`;
});

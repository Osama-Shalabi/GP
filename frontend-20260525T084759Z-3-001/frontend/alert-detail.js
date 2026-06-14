const API_BASE = "http://127.0.0.1:8000/api";
const token = localStorage.getItem("token");

if (!token) {
  window.location.href = "./index.html";
}

const dashboardShell = document.getElementById("dashboardShell");
const sidebarToggleButton = document.getElementById("sidebarToggleButton");
const logoutButton = document.getElementById("logoutButton");
const backButton = document.getElementById("backButton");
const alertIdLabel = document.getElementById("alertIdLabel");
const severityPill = document.getElementById("severityPill");
const userIdValue = document.getElementById("userIdValue");
const userAliasValue = document.getElementById("userAliasValue");
const riskScoreValue = document.getElementById("riskScoreValue");
const anomalyScoreValue = document.getElementById("anomalyScoreValue");
const severityMini = document.getElementById("severityMini");
const statusValue = document.getElementById("statusValue");
const statusTrackFill = document.getElementById("statusTrackFill");
const timestampValue = document.getElementById("timestampValue");
const windowValue = document.getElementById("windowValue");
const behaviorEvidenceList = document.getElementById("behaviorEvidenceList");
const factorList = document.getElementById("factorList");
const mitreBlock = document.getElementById("mitreBlock");
const rawLogBody = document.getElementById("rawLogBody");
const rawLogCount = document.getElementById("rawLogCount");
const markInvestigatingBtn = document.getElementById("markInvestigatingBtn");
const closeAlertBtn = document.getElementById("closeAlertBtn");
const exportAlertBtn = document.getElementById("exportAlertBtn");

const alertId = new URLSearchParams(window.location.search).get("id");
let currentDetail = null;

function setSidebarCollapsed(collapsed) {
  dashboardShell.classList.toggle("sidebar-collapsed", collapsed);
}

function initializeSidebarState() {
  const isSmallScreen = window.matchMedia("(max-width: 1000px)").matches;
  setSidebarCollapsed(isSmallScreen);
}

function formatDateTime(value, withYear = true) {
  if (!value) return "-";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "-";
  const options = {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  };
  if (withYear) options.year = "numeric";
  return date.toLocaleString("en-US", options);
}

function formatDateOnly(value) {
  if (!value) return "-";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return date.toLocaleDateString("en-US", {
    month: "short",
    day: "numeric",
    year: "numeric",
  });
}

function severityLabel(severity) {
  const map = {
    critical: "High Risk",
    high: "High Risk",
    medium: "Medium Risk",
    low: "Low Risk",
  };
  return map[severity] || "Risk";
}

function severityMiniLabel(severity) {
  const map = {
    critical: "High",
    high: "High",
    medium: "Medium",
    low: "Low",
  };
  return map[severity] || severity || "-";
}

function statusLabel(status) {
  const map = {
    open: "Open",
    investigating: "Investigating",
    resolved: "Closed",
    false_positive: "False Positive",
  };
  return map[status] || status || "-";
}

function statusProgress(status) {
  const map = {
    open: "36%",
    investigating: "68%",
    resolved: "100%",
    false_positive: "100%",
  };
  return map[status] || "36%";
}

function sourceTypeLabel(sourceType) {
  const map = {
    logon: "Logon",
    file: "File Access",
    email: "Email",
    web: "Web Activity",
    device: "Device",
  };
  return map[sourceType] || sourceType || "Event";
}

function eventFromMetadata(record) {
  const metadata = record?.metadata || {};
  if (record.source_type === "logon") {
    return `${metadata.activity || "Logon"} from IP: ${metadata.ip || "-"} at ${metadata.pc || "-"}`;
  }
  if (record.source_type === "file") {
    return `${metadata.activity || "File activity"} ${metadata.filename || ""}`.trim();
  }
  if (record.source_type === "email") {
    return `${metadata.activity || "Email"} to ${metadata.to || "-"}${metadata.subject ? ` | ${metadata.subject}` : ""}`;
  }
  if (record.source_type === "web") {
    return `${metadata.activity || "Visited"} ${metadata.url || "-"}`;
  }
  if (record.source_type === "device") {
    return `${metadata.activity || "Device activity"}${metadata.device_id ? ` on ${metadata.device_id}` : ""}`;
  }
  return JSON.stringify(metadata);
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

function badgeFromRecord(record) {
  const metadata = record?.metadata || {};
  if (record.source_type === "web") return metadata.url || "Web";
  if (record.source_type === "logon") return metadata.ip || "Logon";
  if (record.source_type === "file") return metadata.filename || "File";
  if (record.source_type === "email") return metadata.to || "Email";
  if (record.source_type === "device") return metadata.device_id || "Device";
  return sourceTypeLabel(record.source_type);
}

function titleFromFactor(feature) {
  if (feature.includes("logon")) return "Logon Anomaly";
  if (feature.includes("file")) return "Unusual File Access";
  if (feature.includes("domain") || feature.includes("web")) return "Web Access Spike";
  if (feature.includes("device") || feature.includes("usb")) return "Device Activity";
  return "Behavioral Indicator";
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

function renderHeader(detail) {
  alertIdLabel.textContent = `ALT-${String(detail.id).padStart(4, "0")}`;
  severityPill.textContent = severityLabel(detail.severity);
  userIdValue.textContent = detail.user_id;
  userAliasValue.textContent = detail.user_id.toLowerCase();
  riskScoreValue.textContent = Math.round(Number(detail.risk_score || 0));
  anomalyScoreValue.textContent = Math.round(Number(detail.confidence || 0) * 100);
  severityMini.textContent = severityMiniLabel(detail.severity);
  statusValue.textContent = statusLabel(detail.status);
  statusTrackFill.style.width = statusProgress(detail.status);
  timestampValue.textContent = formatDateTime(detail.created_at, true);
  windowValue.textContent = `${formatDateOnly(detail.window_start)} - ${formatDateOnly(detail.window_end)}`;
}

function renderFactors(detail) {
  const factors = detail.explanation?.contributing_factors || [];
  factorList.innerHTML = factors.map((factor) => `<li>${factor.description}</li>`).join("");
  if (!factors.length) {
    factorList.innerHTML = "<li>No contributing factors available.</li>";
  }
}

function renderMitre(detail) {
  const mappings = detail.mitre_mappings || [];
  if (!mappings.length) {
    mitreBlock.innerHTML = '<div class="mitre-empty">No MITRE mappings found for this alert.</div>';
    return;
  }

  const tactic = mappings[0].technique?.tactic || "Unknown";
  const cards = mappings.map((entry) => {
    const technique = entry.technique;
    const label = `${technique.technique_id} ${technique.technique_name}`;
    const href = technique.url || "#";
    return `
      <div class="mitre-card">
        <a href="${href}" target="_blank" rel="noreferrer">${label}</a>
        <span class="mitre-arrow">&#8250;</span>
      </div>
    `;
  }).join("");

  mitreBlock.innerHTML = `
    <div class="mitre-tactic">Tactic: <strong>${tactic}</strong></div>
    ${cards}
  `;
}

function pickEvidenceRecords(records, factors) {
  const featureMap = [
    { match: ["logon"], source: "logon" },
    { match: ["file"], source: "file" },
    { match: ["domain", "web"], source: "web" },
    { match: ["device", "usb"], source: "device" },
    { match: ["email"], source: "email" },
  ];

  const matches = [];
  factors.forEach((factor) => {
    const feature = factor.feature || "";
    const group = featureMap.find((item) => item.match.some((term) => feature.includes(term)));
    if (!group) return;
    const found = records.find((record) => record.source_type === group.source && !matches.includes(record));
    if (found) matches.push(found);
  });
  return matches;
}

function renderEvidence(detail, records) {
  const factors = detail.explanation?.contributing_factors || [];
  const evidenceRecords = pickEvidenceRecords(records, factors);

  if (!factors.length) {
    behaviorEvidenceList.innerHTML = '<div class="empty-state">No behavior evidence available.</div>';
    return;
  }

  behaviorEvidenceList.innerHTML = factors.map((factor, index) => {
    const record = evidenceRecords[index];
    const time = record ? formatDateTime(record.event_time, false).split(",").pop().trim() : "--:--";
    return `
      <div class="evidence-item">
        <div class="evidence-time">${time}</div>
        <div>
          <div class="evidence-title">${titleFromFactor(factor.feature || "")}</div>
          <div class="evidence-text">${factor.description}</div>
        </div>
        <div class="evidence-badge">${record ? badgeFromRecord(record) : sourceTypeLabel(record?.source_type)}</div>
      </div>
    `;
  }).join("");
}

function renderRawLogs(detail, records) {
  const windowStart = detail.window_start ? new Date(`${detail.window_start}T00:00:00`) : null;
  const windowEnd = detail.window_end ? new Date(`${detail.window_end}T23:59:59`) : null;

  const relevant = records.filter((record) => {
    const eventDate = new Date(record.event_time);
    if (Number.isNaN(eventDate.getTime())) return false;
    if (windowStart && eventDate < windowStart) return false;
    if (windowEnd && eventDate > windowEnd) return false;
    return true;
  }).slice(0, 8);

  rawLogCount.textContent = `${relevant.length} rows`;

  if (!relevant.length) {
    rawLogBody.innerHTML = '<tr><td colspan="5" class="empty-row">No raw log snippets available for this alert window.</td></tr>';
    return;
  }

  rawLogBody.innerHTML = relevant.map((record) => `
    <tr>
      <td>${formatDateTime(record.event_time, true)}</td>
      <td>${sourceTypeLabel(record.source_type)}</td>
      <td>${record.user_id}</td>
      <td class="log-event">${eventFromMetadata(record)}</td>
      <td><span class="status-badge ${currentDetail.status}">${statusLabel(currentDetail.status)}</span></td>
    </tr>
  `).join("");
}

async function loadAlert() {
  if (!alertId) {
    throw new Error("Missing alert id.");
  }

  const detail = await fetchJson(`${API_BASE}/alerts/${alertId}/`);
  currentDetail = detail;
  const normalizedRecords = await fetchJson(`${API_BASE}/logs/normalized/?user_id=${encodeURIComponent(detail.user_id)}`);

  renderHeader(detail);
  renderFactors(detail);
  renderMitre(detail);
  renderEvidence(detail, normalizedRecords || []);
  renderRawLogs(detail, normalizedRecords || []);
}

async function updateAlertStatus(status) {
  if (!currentDetail) return;
  await fetchJson(`${API_BASE}/alerts/${currentDetail.id}/`, {
    method: "PATCH",
    headers: {
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ status }),
  });
  await loadAlert();
}

function exportCurrentAlert() {
  if (!currentDetail) return;
  const blob = new Blob([JSON.stringify(currentDetail, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = `alert_${String(currentDetail.id).padStart(4, "0")}.json`;
  link.click();
  URL.revokeObjectURL(url);
}

sidebarToggleButton.addEventListener("click", () => {
  setSidebarCollapsed(!dashboardShell.classList.contains("sidebar-collapsed"));
});
logoutButton.addEventListener("click", handleLogout);

window.addEventListener("resize", initializeSidebarState);
backButton.addEventListener("click", () => {
  window.location.href = "http://localhost:5500/alerts.html";
});
markInvestigatingBtn.addEventListener("click", () => updateAlertStatus("investigating").catch(showError));
closeAlertBtn.addEventListener("click", () => updateAlertStatus("resolved").catch(showError));
exportAlertBtn.addEventListener("click", exportCurrentAlert);

function showError(error) {
  behaviorEvidenceList.innerHTML = `<div class="empty-state">Could not load alert details: ${error.message}</div>`;
  factorList.innerHTML = `<li>${error.message}</li>`;
  mitreBlock.innerHTML = `<div class="mitre-empty">${error.message}</div>`;
  rawLogBody.innerHTML = `<tr><td colspan="5" class="empty-row">Could not load raw logs: ${error.message}</td></tr>`;
}

initializeSidebarState();
loadAlert().catch(showError);

const API_BASE = "http://127.0.0.1:8000/api";
const token = localStorage.getItem("token");
const currentUser = JSON.parse(localStorage.getItem("uebaUser") || "null");

if (!token) {
  window.location.href = "./index.html";
}

const dashboardShell = document.getElementById("dashboardShell");
const sidebarToggleButton = document.getElementById("sidebarToggleButton");
const logoutButton = document.getElementById("logoutButton");
const createAnalystForm = document.getElementById("createAnalystForm");
const analystUsername = document.getElementById("analystUsername");
const analystPassword = document.getElementById("analystPassword");
const analystPasswordConfirm = document.getElementById("analystPasswordConfirm");
const settingsMessage = document.getElementById("settingsMessage");
const createAnalystBtn = document.getElementById("createAnalystBtn");
const analystsList = document.getElementById("analystsList");
const analystCount = document.getElementById("analystCount");
const settingsGrid = document.getElementById("settingsGrid");
const settingsLowerGrid = document.getElementById("settingsLowerGrid");
const auditPanel = document.getElementById("auditPanel");
const auditLogsBody = document.getElementById("auditLogsBody");
const auditLogsUserFilter = document.getElementById("auditLogsUserFilter");
const auditLogsLimit = document.getElementById("auditLogsLimit");
const refreshAuditLogsBtn = document.getElementById("refreshAuditLogsBtn");
const accessDeniedPanel = document.getElementById("accessDeniedPanel");
const auditUserFilterControl = document.querySelector(".audit-user-filter");
let auditLogsCache = [];
let usersCache = [];

function setSidebarCollapsed(collapsed) {
  dashboardShell.classList.toggle("sidebar-collapsed", collapsed);
}

function initializeSidebarState() {
  const isSmallScreen = window.matchMedia("(max-width: 1000px)").matches;
  setSidebarCollapsed(isSmallScreen);
}

function setMessage(text, type = "") {
  settingsMessage.textContent = text;
  settingsMessage.className = "settings-message";
  if (type) {
    settingsMessage.classList.add(`is-${type}`);
  }
}

function isAdmin() {
  return currentUser?.role === "admin";
}

function isAnalyst() {
  return currentUser?.role === "analyst";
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

function prettifyAuditAction(action) {
  const map = {
    login: "Login",
    logout: "Logout",
    log_upload: "Log Upload",
    run_detection: "Run Detection",
    view_alert: "View Alert",
    export_alerts: "Export Alerts",
    change_config: "Change Config",
    user_management: "User Mgmt",
  };
  return map[action] || action || "-";
}

function validatePassword(password) {
  if (password.length < 12) return "Password must be at least 12 characters long.";
  if (!/[a-z]/.test(password)) return "Password must contain at least one lowercase letter.";
  if (!/[A-Z]/.test(password)) return "Password must contain at least one uppercase letter.";
  if (!/\d/.test(password)) return "Password must contain at least one digit.";
  if (!/[^A-Za-z0-9]/.test(password)) return "Password must contain at least one special character.";
  return "";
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
    throw new Error(
      data.detail ||
      data.password?.[0] ||
      data.username?.[0] ||
      data.non_field_errors?.[0] ||
      "Request failed."
    );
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

function renderAnalysts(users) {
  const analysts = users.filter((user) => user.role === "analyst");
  analystCount.textContent = String(analysts.length);

  if (!analysts.length) {
    analystsList.innerHTML = '<div class="analysts-empty">No analysts created yet.</div>';
    return;
  }

  analystsList.innerHTML = analysts.map((user) => `
    <div class="analyst-row">
      <div>
        <div class="analyst-name">${user.username}</div>
        <div class="analyst-meta">${user.department || "No department"} | Created ${new Date(user.created_at).toLocaleDateString("en-US", { month: "short", day: "numeric", year: "numeric" })}</div>
      </div>
      <span class="analyst-role">Analyst</span>
    </div>
  `).join("");
}

function renderAuditLogUserOptions(users) {
  const baseOption = '<option value="">All Users</option>';
  const options = users.map((user) => `
    <option value="${user.id}">${user.username}</option>
  `).join("");
  auditLogsUserFilter.innerHTML = `${baseOption}${options}`;
}

async function loadAnalysts() {
  const users = await fetchJson(`${API_BASE}/auth/users/`);
  usersCache = users.results || users || [];
  renderAnalysts(usersCache);
  renderAuditLogUserOptions(usersCache);
}

function renderAuditLogs(logs) {
  const selectedLimit = Number(auditLogsLimit?.value || 10);

  if (!logs.length) {
    auditLogsBody.innerHTML = '<tr><td colspan="5" class="empty-row">No audit logs available.</td></tr>';
    return;
  }

  auditLogsBody.innerHTML = logs.slice(0, selectedLimit).map((log) => `
    <tr>
      <td>${log.username || "-"}</td>
      <td><span class="audit-action">${prettifyAuditAction(log.action)}</span></td>
      <td>${log.description || "-"}</td>
      <td>${log.ip_address || "-"}</td>
      <td>${formatDateTime(log.timestamp)}</td>
    </tr>
  `).join("");
}

async function loadAuditLogs() {
  const params = new URLSearchParams();
  if (isAdmin() && auditLogsUserFilter.value) {
    params.set("user", auditLogsUserFilter.value);
  }

  const query = params.toString() ? `?${params.toString()}` : "";
  const logs = await fetchJson(`${API_BASE}/auth/audit-logs/${query}`);
  auditLogsCache = logs.results || logs || [];
  renderAuditLogs(auditLogsCache);
}

async function handleCreateAnalyst(event) {
  event.preventDefault();
  const username = analystUsername.value.trim();
  const password = analystPassword.value;
  const password2 = analystPasswordConfirm.value;

  if (!username) {
    setMessage("Analyst name is required.", "error");
    return;
  }

  const passwordError = validatePassword(password);
  if (passwordError) {
    setMessage(passwordError, "error");
    return;
  }

  if (password !== password2) {
    setMessage("Passwords do not match.", "error");
    return;
  }

  createAnalystBtn.disabled = true;
  createAnalystBtn.textContent = "Creating...";
  setMessage("");

  try {
    await fetchJson(`${API_BASE}/auth/users/`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        username,
        email: "",
        password,
        password2,
        role: "analyst",
        department: "",
        first_name: "",
        last_name: "",
      }),
    });

    createAnalystForm.reset();
    setMessage(`Analyst ${username} created successfully.`, "success");
    await loadAnalysts();
  } catch (error) {
    setMessage(error.message, "error");
  } finally {
    createAnalystBtn.disabled = false;
    createAnalystBtn.textContent = "Add Analyst";
  }
}

async function refreshAuditLogs() {
  refreshAuditLogsBtn.disabled = true;
  refreshAuditLogsBtn.textContent = "Refreshing...";
  try {
    await loadAuditLogs();
  } catch (error) {
    auditLogsBody.innerHTML = `<tr><td colspan="5" class="empty-row">${error.message}</td></tr>`;
  } finally {
    refreshAuditLogsBtn.disabled = false;
    refreshAuditLogsBtn.textContent = "Refresh Logs";
  }
}

function applyAccessControl() {
  if (isAdmin()) {
    accessDeniedPanel.hidden = true;
    settingsGrid.hidden = false;
    settingsLowerGrid.hidden = false;
    auditPanel.hidden = false;
    auditUserFilterControl.hidden = false;
    return;
  }

  if (isAnalyst()) {
    accessDeniedPanel.hidden = true;
    settingsGrid.hidden = true;
    settingsLowerGrid.hidden = false;
    auditPanel.hidden = false;
    auditUserFilterControl.hidden = true;
    return;
  }

  settingsGrid.hidden = true;
  settingsLowerGrid.hidden = true;
  auditUserFilterControl.hidden = true;
  accessDeniedPanel.hidden = false;
}

sidebarToggleButton.addEventListener("click", () => {
  setSidebarCollapsed(!dashboardShell.classList.contains("sidebar-collapsed"));
});
logoutButton.addEventListener("click", handleLogout);

window.addEventListener("resize", initializeSidebarState);
createAnalystForm.addEventListener("submit", handleCreateAnalyst);
refreshAuditLogsBtn.addEventListener("click", refreshAuditLogs);
auditLogsLimit.addEventListener("change", () => {
  renderAuditLogs(auditLogsCache);
});
auditLogsUserFilter.addEventListener("change", refreshAuditLogs);

initializeSidebarState();
applyAccessControl();

if (isAdmin()) {
  Promise.all([loadAnalysts(), loadAuditLogs()]).catch((error) => {
    analystsList.innerHTML = `<div class="analysts-empty">${error.message}</div>`;
    auditLogsBody.innerHTML = `<tr><td colspan="5" class="empty-row">${error.message}</td></tr>`;
  });
} else if (isAnalyst()) {
  loadAuditLogs().catch((error) => {
    auditLogsBody.innerHTML = `<tr><td colspan="5" class="empty-row">${error.message}</td></tr>`;
  });
}

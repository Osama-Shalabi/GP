const API_BASE = "http://127.0.0.1:8000/api";
const token = localStorage.getItem("token");
const currentUser = JSON.parse(localStorage.getItem("uebaUser") || "null");

if (!token) {
  window.location.href = "./index.html";
}

const sourceTypeLabels = {
  logon: "User Activity",
  file: "File Access",
  email: "Email Activity",
  web: "Web Activity",
  device: "Removable Device",
};

const sourceTypeMatchers = [
  { type: "logon", patterns: ["logon", "login", "signin", "auth", "user_activity"] },
  { type: "file", patterns: ["file", "access", "document"] },
  { type: "email", patterns: ["email", "mail", "outlook"] },
  { type: "web", patterns: ["web", "http", "browser", "url"] },
  { type: "device", patterns: ["device", "usb", "removable", "media"] },
];

const fileInput = document.getElementById("fileInput");
const dashboardShell = document.getElementById("dashboardShell");
const sidebarToggleButton = document.querySelector('.topbar .icon-button[aria-label="Open navigation"]');
const logoutButton = document.getElementById("logoutButton");
const overviewNavLink = document.getElementById("overviewNavLink");
const browseButton = document.getElementById("browseButton");
const uploadButton = document.getElementById("uploadButton");
const cancelButton = document.getElementById("cancelButton");
const dropzone = document.getElementById("dropzone");
const validationHint = document.getElementById("validationHint");
const validationSource = document.getElementById("validationSource");
const historyTableBody = document.getElementById("historyTableBody");
const prevPageBtn = document.getElementById("prevPageBtn");
const nextPageBtn = document.getElementById("nextPageBtn");
const prevMirrorBtn = document.getElementById("prevMirrorBtn");
const nextMirrorBtn = document.getElementById("nextMirrorBtn");
const tableCount = document.getElementById("tableCount");
const tablePage = document.getElementById("tablePage");

const ruleSchema = document.getElementById("ruleSchema");
const ruleFields = document.getElementById("ruleFields");
const ruleNormalization = document.getElementById("ruleNormalization");

let selectedFile = null;
let detectedSourceType = null;
let historyRows = [];
let currentPage = 1;
const pageSize = 3;

function setSidebarCollapsed(collapsed) {
  dashboardShell.classList.toggle("sidebar-collapsed", collapsed);
}

function initializeSidebarState() {
  const isSmallScreen = window.matchMedia("(max-width: 1000px)").matches;
  setSidebarCollapsed(isSmallScreen);
}

function setValidationState(element, state) {
  element.classList.remove("pending", "failed");
  if (state === "pending") {
    element.classList.add("pending");
  }
  if (state === "failed") {
    element.classList.add("failed");
  }
}

function resetValidation() {
  selectedFile = null;
  detectedSourceType = null;
  fileInput.value = "";
  uploadButton.disabled = true;
  validationHint.textContent = "Select a CSV file to prepare the upload.";
  validationSource.textContent = "";
  setValidationState(ruleSchema, "pending");
  setValidationState(ruleFields, "pending");
  setValidationState(ruleNormalization, "pending");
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

function detectSourceType(fileName) {
  const normalized = fileName.toLowerCase();
  const match = sourceTypeMatchers.find((item) =>
    item.patterns.some((pattern) => normalized.includes(pattern))
  );
  return match ? match.type : null;
}

function prepareFile(file) {
  selectedFile = file;

  if (!file) {
    resetValidation();
    return;
  }

  if (!file.name.toLowerCase().endsWith(".csv")) {
    validationHint.textContent = "Only CSV files are accepted by the backend.";
    validationSource.textContent = "";
    setValidationState(ruleSchema, "failed");
    setValidationState(ruleFields, "failed");
    setValidationState(ruleNormalization, "failed");
    uploadButton.disabled = true;
    detectedSourceType = null;
    return;
  }

  detectedSourceType = detectSourceType(file.name);
  setValidationState(ruleSchema, "done");
  setValidationState(ruleFields, detectedSourceType ? "done" : "failed");
  setValidationState(ruleNormalization, detectedSourceType ? "done" : "failed");

  if (detectedSourceType) {
    validationHint.textContent = `${file.name} is ready to upload.`;
    validationSource.textContent = `Detected source type: ${sourceTypeLabels[detectedSourceType]}`;
    uploadButton.disabled = false;
  } else {
    validationHint.textContent = "Source type could not be inferred from the filename.";
    validationSource.textContent = "Use names like logon, file, email, web, or device in the CSV filename.";
    uploadButton.disabled = true;
  }
}

function formatTimestamp(value) {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) {
    return "-";
  }

  const month = date.toLocaleString("en-US", { month: "short" });
  const day = String(date.getDate()).padStart(2, "0");
  const year = date.getFullYear();
  const hours = String(date.getHours()).padStart(2, "0");
  const minutes = String(date.getMinutes()).padStart(2, "0");
  return `${month} ${day}, ${year} ${hours}:${minutes}`;
}

function prettifyStatus(status) {
  const labels = {
    complete: "Complete",
    error: "Error",
    valid: "Valid",
    pending: "Pending",
    processing: "Processing",
  };
  return labels[status] || status;
}

function sourceLabel(value) {
  return sourceTypeLabels[value] || value || "-";
}

function renderHistory() {
  if (!historyRows.length) {
    historyTableBody.innerHTML = '<tr><td colspan="6" class="empty-row">No uploaded logs yet.</td></tr>';
    tableCount.textContent = "0-0 of 0";
    tablePage.textContent = "1-0 of 0";
    [prevPageBtn, nextPageBtn, prevMirrorBtn, nextMirrorBtn].forEach((button) => {
      button.disabled = true;
    });
    return;
  }

  const totalPages = Math.max(1, Math.ceil(historyRows.length / pageSize));
  currentPage = Math.min(currentPage, totalPages);
  const start = (currentPage - 1) * pageSize;
  const pageRows = historyRows.slice(start, start + pageSize);

  historyTableBody.innerHTML = pageRows
    .map((row) => {
      const status = row.status || "pending";
      return `
        <tr>
          <td>${row.filename}</td>
          <td>${sourceLabel(row.source_type)}</td>
          <td>${row.uploaded_by_name || currentUser?.username || "-"}</td>
          <td>${formatTimestamp(row.upload_time)}</td>
          <td class="status-cell">
            <span class="status-pill">
              <span class="status-dot ${status}"></span>
              <span>${prettifyStatus(status)}</span>
            </span>
          </td>
          <td class="status-icon-cell"><span class="status-dot ${status}"></span></td>
        </tr>
      `;
    })
    .join("");

  tableCount.textContent = `${start + 1}-${Math.min(start + pageSize, historyRows.length)} of ${historyRows.length}`;
  tablePage.textContent = `${currentPage}-${totalPages} of ${historyRows.length}`;

  const disablePrev = currentPage === 1;
  const disableNext = currentPage === totalPages;
  [prevPageBtn, prevMirrorBtn].forEach((button) => {
    button.disabled = disablePrev;
  });
  [nextPageBtn, nextMirrorBtn].forEach((button) => {
    button.disabled = disableNext;
  });
}

async function fetchHistory() {
  try {
    const response = await fetch(`${API_BASE}/logs/`, {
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

    const payload = await response.json();
    historyRows = payload.results || [];
    renderHistory();
  } catch (error) {
    historyTableBody.innerHTML = `<tr><td colspan="6" class="empty-row">Could not load upload history: ${error.message}</td></tr>`;
  }
}

async function uploadSelectedFile() {
  if (!selectedFile || !detectedSourceType) {
    return;
  }

  uploadButton.disabled = true;
  uploadButton.textContent = "Uploading...";
  validationHint.textContent = "Uploading and normalizing the file...";

  const formData = new FormData();
  formData.append("file", selectedFile);
  formData.append("source_type", detectedSourceType);

  try {
    const response = await fetch(`${API_BASE}/logs/upload/`, {
      method: "POST",
      headers: {
        Authorization: `Token ${token}`,
      },
      body: formData,
    });

    const data = await response.json();

    if (!response.ok) {
      const errorText =
        data.errors?.join(", ") ||
        data.file?.[0] ||
        data.source_type?.[0] ||
        data.detail ||
        "Upload failed.";
      validationHint.textContent = errorText;
      return;
    }

    resetValidation();
    validationHint.textContent = `${data.filename} uploaded successfully.`;
    validationSource.textContent = `Detected source type: ${sourceLabel(data.source_type)}`;
    await fetchHistory();
  } catch (error) {
    validationHint.textContent = `Upload failed: ${error.message}`;
  } finally {
    uploadButton.disabled = !(selectedFile && detectedSourceType);
    uploadButton.textContent = "Upload";
  }
}

browseButton.addEventListener("click", () => fileInput.click());
fileInput.addEventListener("change", (event) => prepareFile(event.target.files[0]));
uploadButton.addEventListener("click", uploadSelectedFile);
cancelButton.addEventListener("click", resetValidation);

["dragenter", "dragover"].forEach((eventName) => {
  dropzone.addEventListener(eventName, (event) => {
    event.preventDefault();
    dropzone.classList.add("dragover");
  });
});

["dragleave", "drop"].forEach((eventName) => {
  dropzone.addEventListener(eventName, (event) => {
    event.preventDefault();
    dropzone.classList.remove("dragover");
  });
});

dropzone.addEventListener("drop", (event) => {
  const [file] = event.dataTransfer.files;
  prepareFile(file);
});

function changePage(direction) {
  currentPage += direction;
  renderHistory();
}

prevPageBtn.addEventListener("click", () => changePage(-1));
nextPageBtn.addEventListener("click", () => changePage(1));
prevMirrorBtn.addEventListener("click", () => changePage(-1));
nextMirrorBtn.addEventListener("click", () => changePage(1));
logoutButton.addEventListener("click", handleLogout);

sidebarToggleButton.addEventListener("click", () => {
  setSidebarCollapsed(!dashboardShell.classList.contains("sidebar-collapsed"));
});

overviewNavLink.addEventListener("click", (event) => {
  event.preventDefault();
  window.location.href = "./overview.html";
});

window.addEventListener("resize", initializeSidebarState);

resetValidation();
initializeSidebarState();
fetchHistory();

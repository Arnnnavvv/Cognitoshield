import { apiFetch, formatDateTime } from "./api.js";
import {
  initAppShell,
  renderEmptyState,
  renderLevelChip,
  requireLogin,
  showToast
} from "./common.js";

requireLogin();
initAppShell("activity");

const searchInput = document.getElementById("searchInput");
const deviceInput = document.getElementById("deviceInput");
const tableBody = document.getElementById("activityTableBody");
const detectForm = document.getElementById("detectForm");
const userSelect = document.getElementById("userSelect");
const userDirectory = document.getElementById("userDirectory");
const detectResult = document.getElementById("detectResult");
const detectSubmitButton = detectForm?.querySelector('button[type="submit"]');
const fileAccessInput = document.getElementById("fileAccessed");
const deviceFieldInput = document.getElementById("device");
const fileRiskHint = document.getElementById("fileRiskHint");
const deviceRiskHint = document.getElementById("deviceRiskHint");
const activityCount = document.getElementById("activityCount");
const highRiskCount = document.getElementById("highRiskCount");
const clearSearchInputButton = document.getElementById("clearSearchInput");
const clearDeviceInputButton = document.getElementById("clearDeviceInput");
const feedLoginTimePreset = document.getElementById("feedLoginTimePreset");
const feedTransferRangePreset = document.getElementById("feedTransferRangePreset");
const feedRiskHint = document.getElementById("feedRiskHint");
const feedSuggestionCopy = document.getElementById("feedSuggestionCopy");
const feedDeviceHint = document.getElementById("feedDeviceHint");
const feedDeviceSuggestions = document.getElementById("feedDeviceSuggestions");

const SENSITIVE_FILE_KEYWORDS = ["vault", "confidential", "dump", "payroll", "records"];
const RISKY_DEVICES = {
  "unknown-device": { level: "high", label: "Unknown device" },
  "personal-macbook": { level: "high", label: "Personal device" },
  "personal-windows-pc": { level: "medium", label: "Personal workstation" }
};
const DEFAULT_DEVICE_PLACEHOLDER = "Filter by device name...";
const DEFAULT_DEVICE_SUGGESTIONS = [
  "Office-PC-01",
  "Office-PC-02",
  "Work-Laptop",
  "Secure-Server",
  "VPN-Remote",
  "Personal-MacBook",
  "Personal-Windows-PC",
  "Unknown-Device",
  "Admin-Terminal",
  "Remote-Desktop-Node"
];
const DEFAULT_LOGIN_WINDOWS = [
  "Business Hours",
  "Office Hours",
  "Late Office Hours",
  "After Office Hours",
  "Late Night",
  "Weekend Access"
];
const DEFAULT_TRANSFER_RANGES = ["1k–5k", "5k–10k", "10k–20k", "20k–50k", "50k–100k", "100k+"];
const TRANSFER_RANGE_VALUES = {
  "1k–5k": { min: 1000, max: 5000, representative: 3000 },
  "5k–10k": { min: 5000, max: 10000, representative: 7500 },
  "10k–20k": { min: 10000, max: 20000, representative: 15000 },
  "20k–40k": { min: 20000, max: 40000, representative: 30000 },
  "20k–50k": { min: 20000, max: 50000, representative: 35000 },
  "50k–100k": { min: 50000, max: 100000, representative: 75000 },
  "100k+": { min: 100000, max: Number.POSITIVE_INFINITY, representative: 120000 }
};
const FILE_PROFILES = {
  "customer-vault-export.csv": {
    riskLevel: "high",
    riskLabel: "Sensitive vault export",
    hint:
      "Vault exports often appear after hours with elevated outbound transfer volume and unmanaged endpoints.",
    loginTimes: ["Late Night", "After Office Hours"],
    transferRanges: ["20k–50k", "50k–100k"],
    devices: ["Personal-MacBook", "VPN-Remote", "Unknown-Device"]
  },
  "employee-records.xlsx": {
    riskLevel: "medium",
    riskLabel: "Personnel records monitored",
    hint:
      "HR record access usually happens during office windows, with moderate transfer sizes on managed workstations.",
    loginTimes: ["Office Hours", "Late Office Hours"],
    transferRanges: ["10k–20k", "20k–40k"],
    devices: ["Work-Laptop", "Office-PC-01"]
  },
  "financial-report-q4.pdf": {
    riskLevel: "medium",
    riskLabel: "Financial report review",
    hint:
      "Quarter-end reporting typically happens in controlled windows, with moderate exports from corporate laptops or analyst desktops.",
    loginTimes: ["Office Hours", "Late Office Hours"],
    transferRanges: ["5k–10k", "10k–20k"],
    devices: ["Work-Laptop", "Office-PC-02", "VPN-Remote"]
  },
  "meeting-notes.docx": {
    riskLevel: "neutral",
    riskLabel: "Routine collaboration file",
    hint:
      "Collaboration documents trend toward standard business-hour access with smaller transfers from office devices.",
    loginTimes: ["Business Hours"],
    transferRanges: ["1k–5k", "5k–10k"],
    devices: ["Office-PC-02", "Work-Laptop"]
  },
  "database-dump.sql": {
    riskLevel: "high",
    riskLabel: "Database dump watchlist",
    hint:
      "Database dumps are high-impact assets. Review late-night or weekend sessions, large transfers, and privileged nodes first.",
    loginTimes: ["Late Night", "Weekend Access"],
    transferRanges: ["50k–100k", "100k+"],
    devices: ["Secure-Server", "Admin-Terminal", "Remote-Desktop-Node"]
  }
};

document.getElementById("loginTime").value = new Date().toISOString().slice(0, 16);

let users = [];
let activities = [];
let activityRefreshTimer = null;
let filterRefreshTimer = null;
let activeFeedProfileKey = "";

await loadPage();

searchInput.addEventListener("input", handleFeedSearchInput);
searchInput.addEventListener("change", handleFeedSearchInput);
searchInput.addEventListener("focus", handleSearchFieldFocus);
searchInput.addEventListener("click", handleSearchFieldFocus);
deviceInput.addEventListener("input", handleDeviceFilterInput);
deviceInput.addEventListener("change", handleDeviceFilterInput);
fileAccessInput.addEventListener("input", updateFormRiskHints);
deviceFieldInput.addEventListener("input", updateFormRiskHints);
window.addEventListener("realtime-detection", scheduleActivityRefresh);
window.addEventListener("containment-update", scheduleActivityRefresh);
feedLoginTimePreset?.addEventListener("change", renderFilteredActivities);
feedTransferRangePreset?.addEventListener("change", renderFilteredActivities);
clearSearchInputButton?.addEventListener("click", clearFeedSearch);
clearDeviceInputButton?.addEventListener("click", clearDeviceFilter);

detectForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const payload = Object.fromEntries(new FormData(detectForm).entries());

  if (detectSubmitButton) {
    detectSubmitButton.disabled = true;
    detectSubmitButton.textContent = "Detecting...";
  }

  detectResult.className = "empty-state";
  detectResult.textContent = "Scoring activity and preparing response...";

  try {
    const result = await apiFetch("/detect-threat", {
      method: "POST",
      body: JSON.stringify({
        ...payload,
        helper_context: buildRiskContext(payload.file_accessed, payload.device)
      })
    });

    detectResult.className = "";
    detectResult.innerHTML = `
      <div class="signal-item">
        <div>
          <strong>Activity #${result.activity_id}</strong>
          <div class="table-subtext">Anomaly score ${result.anomaly_score}</div>
        </div>
        ${renderLevelChip(result.threat_level)}
      </div>
    `;

    showToast(
      "Threat detection complete",
      `Result: ${result.threat_level} (${result.anomaly_score}).`,
      "alert"
    );

    loadActivities().catch((error) => {
      console.error("Activity refresh failed:", error);
    });
  } catch (error) {
    detectResult.className = "status error";
    detectResult.textContent = error.message;
  } finally {
    if (detectSubmitButton) {
      detectSubmitButton.disabled = false;
      detectSubmitButton.textContent = "Detect Threat";
    }
  }
});

async function loadPage() {
  try {
    const [userResponse, activityResponse] = await Promise.all([
      apiFetch("/users"),
      apiFetch("/activities")
    ]);

    users = userResponse;
    activities = activityResponse;

    populateUsers();
    renderUsers();
    initialiseFeedSuggestions();
    renderFilteredActivities();
    updateFormRiskHints();
  } catch (error) {
    tableBody.innerHTML = `<tr><td colspan="6">${error.message}</td></tr>`;
  }
}

async function loadActivities() {
  try {
    const resolvedProfile = resolveFileProfile(searchInput.value);
    const params = new URLSearchParams({
      search: resolvedProfile ? "" : searchInput.value.trim(),
      device: deviceInput.value.trim()
    });

    activities = await apiFetch(`/activities?${params.toString()}`);
    renderFilteredActivities();
  } catch (error) {
    tableBody.innerHTML = `<tr><td colspan="6">${error.message}</td></tr>`;
  }
}

function populateUsers() {
  userSelect.innerHTML = "";

  users.forEach((user) => {
    const option = new Option(buildUserOptionLabel(user), user.id);
    userSelect.add(option);
  });
}

function renderUsers() {
  userDirectory.innerHTML = users
    .map(
      (user) => `
        <div class="mini-item">
          <div>
            <strong>${user.name}</strong>
            <div class="table-subtext">${user.email}</div>
          </div>
          <div style="text-align:right;">
            <span class="tag">${user.blocked ? "Blocked" : "Monitored"}</span>
            ${user.blocked ? '<div class="status-tag danger">Contained</div>' : ""}
          </div>
        </div>
      `
    )
    .join("");
}

function renderActivities(list) {
  if (activityCount) {
    activityCount.textContent = `${list.length} records`;
  }

  if (highRiskCount) {
    highRiskCount.textContent = `${list.filter((item) => item.threat_level === "High Risk").length} high-risk`;
  }

  if (!list.length) {
    tableBody.innerHTML = `<tr><td colspan="6">${renderEmptyState("No matching activity records.")}</td></tr>`;
    return;
  }

  tableBody.innerHTML = list
    .map(
      (activity) => `
        <tr>
          <td>
            <strong>${activity.user_name}</strong>
            <div class="table-subtext">${activity.email}</div>
            ${activity.blocked ? '<div class="status-tag danger">Blocked</div>' : ""}
          </td>
          <td>${formatDateTime(activity.login_time)}</td>
          <td>${activity.file_accessed ?? "-"}</td>
          <td>${Number(activity.data_transfer || 0).toLocaleString()} MB</td>
          <td>${activity.device ?? "-"}</td>
          <td>${renderLevelChip(activity.threat_level)}</td>
        </tr>
      `
    )
    .join("");
}

function scheduleActivityRefresh() {
  window.clearTimeout(activityRefreshTimer);
  activityRefreshTimer = window.setTimeout(() => {
    loadPage();
  }, 700);
}

function handleFeedSearchInput() {
  updateFeedSuggestions(searchInput.value);
  syncClearButtons();
  scheduleFilterRefresh();
}

function handleDeviceFilterInput() {
  syncClearButtons();
  scheduleFilterRefresh();
}

function scheduleFilterRefresh() {
  window.clearTimeout(filterRefreshTimer);
  filterRefreshTimer = window.setTimeout(() => {
    loadActivities();
  }, 180);
}

function initialiseFeedSuggestions() {
  populatePresetSelect(feedLoginTimePreset, "Any login pattern", DEFAULT_LOGIN_WINDOWS);
  populatePresetSelect(feedTransferRangePreset, "Any transfer range", DEFAULT_TRANSFER_RANGES);
  updateFeedSuggestions(searchInput.value);
  syncClearButtons();
}

function updateFeedSuggestions(query) {
  const profile = resolveFileProfile(query);
  const nextProfileKey = profile ? getProfileKey(query) : "";
  const loginSuggestions = profile?.loginTimes || DEFAULT_LOGIN_WINDOWS;
  const transferSuggestions = profile?.transferRanges || DEFAULT_TRANSFER_RANGES;
  const deviceSuggestions = profile
    ? [...new Set([...profile.devices, ...DEFAULT_DEVICE_SUGGESTIONS])]
    : DEFAULT_DEVICE_SUGGESTIONS;

  populatePresetSelect(feedLoginTimePreset, "Any login pattern", loginSuggestions);
  populatePresetSelect(feedTransferRangePreset, "Any transfer range", transferSuggestions);

  if (activeFeedProfileKey !== nextProfileKey) {
    if (feedLoginTimePreset) {
      feedLoginTimePreset.value = "";
    }

    if (feedTransferRangePreset) {
      feedTransferRangePreset.value = "";
    }
  }

  activeFeedProfileKey = nextProfileKey;
  repopulateDatalist(feedDeviceSuggestions, deviceSuggestions);

  if (deviceInput) {
    deviceInput.placeholder = profile
      ? `Suggested: ${profile.devices.join(" • ")}`
      : DEFAULT_DEVICE_PLACEHOLDER;
  }

  applyAssistTag(feedRiskHint, profile?.riskLevel || "neutral", profile?.riskLabel || "General monitoring");
  applyAssistTag(
    feedDeviceHint,
    profile ? profile.riskLevel : "neutral",
    profile ? `Focus devices: ${profile.devices.join(", ")}` : "Managed device"
  );

  if (feedSuggestionCopy) {
    feedSuggestionCopy.textContent = profile
      ? `${profile.hint} Profile mode is active, so the feed stays broad unless you also filter by device, login window, or transfer range. Suggested transfer anchor: ${describeRepresentativeRange(profile.transferRanges[0])}.`
      : "Select or type a file to surface related login windows, transfer ranges, and device patterns.";
  }

  syncClearButtons();
}

function populatePresetSelect(node, placeholder, options) {
  if (!node) {
    return;
  }

  const optionMarkup = [
    `<option value="">${placeholder}</option>`,
    ...options.map((option) => `<option value="${option}">${option}</option>`)
  ];

  node.innerHTML = optionMarkup.join("");
}

function repopulateDatalist(node, options) {
  if (!node) {
    return;
  }

  node.innerHTML = options.map((option) => `<option value="${option}"></option>`).join("");
}

function renderFilteredActivities() {
  renderActivities(applyFeedSmartFilters(activities));
}

function handleSearchFieldFocus() {
  if (!searchInput || !searchInput.value.trim()) {
    return;
  }

  window.setTimeout(() => {
    searchInput.select();
  }, 0);
}

function clearFeedSearch() {
  if (!searchInput) {
    return;
  }

  searchInput.value = "";
  updateFeedSuggestions("");
  syncClearButtons();
  loadActivities();
  searchInput.focus();
}

function clearDeviceFilter() {
  if (!deviceInput) {
    return;
  }

  deviceInput.value = "";
  syncClearButtons();
  loadActivities();
  deviceInput.focus();
}

function syncClearButtons() {
  clearSearchInputButton?.classList.toggle("hidden", !String(searchInput?.value || "").trim());
  clearDeviceInputButton?.classList.toggle("hidden", !String(deviceInput?.value || "").trim());
}

function applyFeedSmartFilters(list) {
  const loginWindow = feedLoginTimePreset?.value || "";
  const transferRange = feedTransferRangePreset?.value || "";

  return list.filter((activity) => {
    const matchesWindow = !loginWindow || matchLoginWindow(activity.login_time, loginWindow);
    const matchesTransfer = !transferRange || matchTransferRange(activity.data_transfer, transferRange);
    return matchesWindow && matchesTransfer;
  });
}

function matchLoginWindow(rawDate, windowLabel) {
  const date = new Date(rawDate);

  if (Number.isNaN(date.getTime())) {
    return true;
  }

  const hour = date.getHours();
  const isWeekend = date.getDay() === 0 || date.getDay() === 6;
  const isWeekday = !isWeekend;

  switch (windowLabel) {
    case "Business Hours":
    case "Office Hours":
      return isWeekday && hour >= 9 && hour < 18;
    case "Late Office Hours":
      return isWeekday && hour >= 17 && hour < 21;
    case "After Office Hours":
      return isWeekday && hour >= 18 && hour < 23;
    case "Late Night":
      return hour >= 21 || hour < 5;
    case "Weekend Access":
      return isWeekend;
    default:
      return true;
  }
}

function matchTransferRange(rawValue, rangeLabel) {
  const range = TRANSFER_RANGE_VALUES[rangeLabel];

  if (!range) {
    return true;
  }

  const amount = Number(rawValue || 0);
  return amount >= range.min && amount < range.max;
}

function resolveFileProfile(query) {
  const normalizedQuery = String(query || "").trim().toLowerCase();

  if (!normalizedQuery) {
    return null;
  }

  const entries = Object.entries(FILE_PROFILES);
  const exactMatch = entries.find(([fileName]) => fileName.toLowerCase() === normalizedQuery);

  if (exactMatch) {
    return exactMatch[1];
  }

  const partialMatch = entries.find(([fileName]) => {
    const normalizedFile = fileName.toLowerCase();
    return normalizedFile.includes(normalizedQuery) || normalizedQuery.includes(normalizedFile);
  });

  return partialMatch?.[1] || null;
}

function getProfileKey(query) {
  const normalizedQuery = String(query || "").trim().toLowerCase();
  const entries = Object.keys(FILE_PROFILES);
  const exactMatch = entries.find((fileName) => fileName.toLowerCase() === normalizedQuery);

  if (exactMatch) {
    return exactMatch;
  }

  return entries.find((fileName) => {
    const normalizedFile = fileName.toLowerCase();
    return normalizedFile.includes(normalizedQuery) || normalizedQuery.includes(normalizedFile);
  }) || "";
}

function describeRepresentativeRange(rangeLabel) {
  const range = TRANSFER_RANGE_VALUES[rangeLabel];

  if (!range) {
    return rangeLabel;
  }

  return `${rangeLabel} (~${range.representative.toLocaleString()} MB)`;
}

function buildUserOptionLabel(user) {
  const name = String(user?.name || "").trim();
  const email = String(user?.email || "").trim();

  if (name && email && name.toLowerCase() !== email.toLowerCase()) {
    return `${name} - ${email}`;
  }

  return email || name || `User ${user?.id ?? ""}`.trim();
}

function updateFormRiskHints() {
  const context = buildRiskContext(fileAccessInput.value, deviceFieldInput.value);

  applyAssistTag(
    fileRiskHint,
    context.file.level,
    context.file.label
  );

  applyAssistTag(
    deviceRiskHint,
    context.device.level,
    context.device.label
  );
}

function buildRiskContext(fileName, deviceName) {
  const normalizedFile = String(fileName || "").trim().toLowerCase();
  const normalizedDevice = String(deviceName || "").trim().toLowerCase();
  const matchingKeyword = SENSITIVE_FILE_KEYWORDS.find((keyword) => normalizedFile.includes(keyword));
  const deviceProfile = RISKY_DEVICES[normalizedDevice];

  return {
    file: matchingKeyword
      ? {
          level: matchingKeyword === "confidential" || matchingKeyword === "dump" || matchingKeyword === "vault"
            ? "high"
            : "medium",
          label: `Sensitive file: ${matchingKeyword}`
        }
      : {
          level: "neutral",
          label: normalizedFile ? "General asset" : "Awaiting file"
        },
    device: deviceProfile || {
      level: "neutral",
      label: normalizedDevice ? "Managed device" : "Awaiting device"
    }
  };
}

function applyAssistTag(node, level, label) {
  if (!node) {
    return;
  }

  node.className = `assist-tag ${level}`;
  node.textContent = label;
}

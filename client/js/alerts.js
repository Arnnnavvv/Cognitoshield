import { apiFetch, formatDateTime } from "./api.js";
import {
  initAppShell,
  renderEmptyState,
  renderLevelChip,
  requireLogin
} from "./common.js";

requireLogin();
initAppShell("alerts", { skipInitialAlertSync: true });

const openAlertsNode = document.getElementById("openAlertsMetric");
const highRiskNode = document.getElementById("highRiskMetric");
const avgAnomalyNode = document.getElementById("avgScoreMetric");
const alertQueueNode = document.getElementById("alertList");
const liveAttackFeedNode = document.getElementById("liveAttackFeed");
const blockedUsersListNode = document.getElementById("blockedUsersList");
const autoBlockStatusNode = document.getElementById("autoBlockStatus");
const severityButtons = document.querySelectorAll("[data-level-filter]");

let severityChart;
let allAlerts = [];
let selectedLevel = "";
let alertsRefreshTimer = null;

loadAlerts();
window.addEventListener("realtime-detection", (e) => {
  if (e.detail && String(e.detail.id).startsWith("DEMO")) {
    handleFakeAttackAlerts(e.detail);
  } else {
    scheduleAlertRefresh();
  }
});
window.addEventListener("containment-update", (e) => {
  if (e.detail && String(e.detail.id).startsWith("DEMO")) return;
  scheduleAlertRefresh();
});

severityButtons.forEach((button) => {
  button.addEventListener("click", () => {
    severityButtons.forEach((entry) => entry.classList.remove("active"));
    button.classList.add("active");
    selectedLevel = button.dataset.levelFilter || "";
    renderAlertQueue(allAlerts);
  });
});

async function loadAlerts() {
  try {
    const [alerts, liveAttacks, blockedUsers] = await Promise.all([
      apiFetch("/alerts"),
      apiFetch("/live-attacks?limit=8"),
      apiFetch("/blocked-users?limit=10")
    ]);
    allAlerts = normalizeAlerts(alerts);

    renderStats(allAlerts);
    renderAlertQueue(allAlerts);
    renderSeverityChart(allAlerts);
    renderLiveAttacks(liveAttacks);
    renderBlockedUsers(blockedUsers);
  } catch (error) {
    console.error("Alerts load error:", error);
    if (alertQueueNode) {
      alertQueueNode.innerHTML = renderEmptyState(error.message);
    }
  }
}

function normalizeAlerts(alerts) {
  return (Array.isArray(alerts) ? alerts : []).map((alert, index) => ({
    id: alert.id || index + 1,
    user_name: alert.user_name || alert.email || "Unknown User",
    email: alert.email || "unknown@company.com",
    timestamp:
      alert.timestamp ||
      alert.login_time ||
      alert.event_timestamp ||
      new Date().toISOString(),
    anomaly_score:
      alert.anomaly_score != null && !Number.isNaN(Number(alert.anomaly_score))
        ? Number(alert.anomaly_score)
        : 50,
    threat_level: alert.threat_level || "Suspicious",
    blocked: Boolean(alert.blocked),
    source: alert.source || "alerts-feed",
    reasons: Array.isArray(alert.reasons) ? alert.reasons : []
  }));
}

function renderStats(alerts) {
  const highRiskCount = alerts.filter((alert) => alert.threat_level === "High Risk").length;
  const averageScore = alerts.length
    ? Math.round(
        alerts.reduce((sum, alert) => sum + Number(alert.anomaly_score || 0), 0) /
          alerts.length
      )
    : 0;

  if (openAlertsNode) openAlertsNode.textContent = alerts.length;
  if (highRiskNode) highRiskNode.textContent = highRiskCount;
  if (avgAnomalyNode) avgAnomalyNode.textContent = averageScore;
}

function renderAlertQueue(alerts) {
  const filtered = selectedLevel
    ? alerts.filter((alert) => alert.threat_level === selectedLevel)
    : alerts;

  if (!filtered.length) {
    alertQueueNode.innerHTML = renderEmptyState("No alerts found for this filter.");
    return;
  }

  alertQueueNode.innerHTML = filtered
    .map(
      (alert) => `
        <article class="alert-item">
          <div>
            <strong>${alert.user_name}</strong>
            <div class="table-subtext">${alert.email}</div>
            <div class="alert-meta">${formatDateTime(alert.timestamp)}</div>
            <div class="alert-meta">${alert.reasons.join(" • ") || "Behavior threshold exceeded."}</div>
            ${alert.threat_level === "High Risk" ? `<button class="btn replay-btn" data-replay-user="${alert.user_name}" style="margin-top: 8px; font-size: 0.7rem; padding: 4px 12px; height: auto; border-radius: 4px; background: rgba(255, 62, 62, 0.1); border: 1px solid var(--primary); color: var(--primary);">▶ Replay Incident</button>` : ''}
          </div>
          <div style="text-align:right;">
            ${renderLevelChip(alert.threat_level)}
            <div class="alert-meta">Score ${alert.anomaly_score}</div>
            ${alert.blocked ? '<div class="status-tag danger">Auto-blocked</div>' : ""}
          </div>
        </article>
      `
    )
    .join("");

  // Attach listeners
  document.querySelectorAll('.replay-btn').forEach(btn => {
    btn.addEventListener('click', (e) => {
      const userName = e.target.getAttribute('data-replay-user');
      showIncidentReplay(userName);
    });
  });
}

function showIncidentReplay(userName) {
  if (document.getElementById("replayModal")) return;

  const modal = document.createElement("div");
  modal.id = "replayModal";
  modal.innerHTML = `
    <style>
      .rp-overlay { position: fixed; inset: 0; z-index: 9999; background: rgba(0,0,0,0.8); backdrop-filter: blur(5px); display: flex; align-items: center; justify-content: center; }
      .rp-window { width: 600px; background: #0a0a0a; border: 1px solid #ff3e3e; border-radius: 12px; box-shadow: 0 0 50px rgba(255,62,62,0.2); overflow: hidden; font-family: 'JetBrains Mono', monospace; }
      .rp-header { background: #ff3e3e; color: #000; padding: 12px 20px; font-weight: 700; display: flex; justify-content: space-between; align-items: center; }
      .rp-close { background: none; border: none; color: #000; font-size: 20px; cursor: pointer; }
      .rp-body { padding: 20px; min-height: 300px; position: relative; }
      .rp-line { display: flex; margin-bottom: 12px; opacity: 0; transform: translateX(-10px); animation: rp-fade-in 0.3s forwards; }
      .rp-time { color: #0ea5e9; margin-right: 15px; flex-shrink: 0; }
      .rp-text { color: #e2e8f0; }
      .rp-text.danger { color: #ff3e3e; }
      .rp-map { position: absolute; top: 20px; right: 20px; width: 120px; height: 120px; border: 1px dashed rgba(255,62,62,0.3); border-radius: 50%; display: flex; align-items: center; justify-content: center; }
      .rp-map-ping { width: 10px; height: 10px; background: #ff3e3e; border-radius: 50%; box-shadow: 0 0 10px #ff3e3e; opacity: 0; }
      @keyframes rp-fade-in { to { opacity: 1; transform: translateX(0); } }
      @keyframes rp-ping { 0% { transform: scale(1); opacity: 1; } 100% { transform: scale(5); opacity: 0; } }
    </style>
    <div class="rp-overlay">
      <div class="rp-window">
        <div class="rp-header">
          <span>INCIDENT PLAYBACK // ${userName.toUpperCase()}</span>
          <button class="rp-close" onclick="document.getElementById('replayModal').remove()">×</button>
        </div>
        <div class="rp-body" id="rpBody">
          <div class="rp-map" id="rpMap"><div class="rp-map-ping" id="rpPing"></div></div>
        </div>
      </div>
    </div>
  `;
  document.body.appendChild(modal);

  const body = document.getElementById("rpBody");
  const ping = document.getElementById("rpPing");

  const steps = [
    { time: "-00:14:22", text: `User ${userName} authenticated via VPN (IP: 192.168.4.112)` },
    { time: "-00:08:05", text: "Lateral movement detected. Accessing Customer Database." },
    { time: "-00:07:42", text: "Mass export script triggered. 5,400 rows extracted." },
    { time: "-00:02:10", text: "Attempting outbound transfer via generic cloud storage.", danger: true },
    { time: " 00:00:00", text: "CRITICAL: CognitoShield ML threshold crossed (Score: 92).", danger: true },
    { time: "+00:00:01", text: "ACTION: Automatic session termination executed.", danger: true },
    { time: "+00:00:02", text: "STATUS: Asset secured. Operator contained." }
  ];

  let stepIdx = 0;
  function playStep() {
    if (stepIdx >= steps.length) return;
    const step = steps[stepIdx];
    
    const line = document.createElement("div");
    line.className = "rp-line";
    line.innerHTML = `<span class="rp-time">${step.time}</span><span class="rp-text ${step.danger ? 'danger' : ''}">${step.text}</span>`;
    body.appendChild(line);

    if (step.danger) {
      ping.style.animation = "rp-ping 1s ease-out";
      setTimeout(() => ping.style.animation = "none", 1000);
    }

    stepIdx++;
    setTimeout(playStep, 1500);
  }

  setTimeout(playStep, 500);
}

function renderLiveAttacks(attacks) {
  if (!liveAttackFeedNode) {
    return;
  }

  const list = Array.isArray(attacks) ? attacks : [];

  if (!list.length) {
    liveAttackFeedNode.innerHTML = renderEmptyState("No live attack detections yet.");
    return;
  }

  liveAttackFeedNode.innerHTML = list
    .map(
      (attack) => `
        <article class="alert-item">
          <div>
            <strong>${attack.user_name || attack.email || "Unknown User"}</strong>
            <div class="table-subtext">${attack.source || "live-monitor"}</div>
            <div class="alert-meta">${formatDateTime(attack.timestamp)}</div>
          </div>
          <div style="text-align:right;">
            ${renderLevelChip(attack.threat_level || "Suspicious")}
            <div class="alert-meta">Score ${attack.anomaly_score}</div>
            ${attack.blocked ? '<div class="status-tag danger">Contained</div>' : ""}
          </div>
        </article>
      `
    )
    .join("");
}

function renderBlockedUsers(blockedUsers) {
  if (!blockedUsersListNode) {
    return;
  }

  const list = Array.isArray(blockedUsers) ? blockedUsers : [];

  if (autoBlockStatusNode) {
    autoBlockStatusNode.textContent = `${list.length} users contained`;
  }

  if (!list.length) {
    blockedUsersListNode.innerHTML = renderEmptyState("No users are currently auto-blocked.");
    return;
  }

  blockedUsersListNode.innerHTML = list
    .map(
      (user) => `
        <div class="mini-item">
          <div>
            <strong>${user.user_name || user.email || "Unknown User"}</strong>
            <div class="table-subtext">${user.reason || "High-risk containment"}</div>
            <div class="alert-meta">${formatDateTime(user.last_seen_at || user.blocked_at)}</div>
          </div>
          <div style="text-align:right;">
            <span class="tag">${user.anomaly_score || 0}</span>
            <div class="status-tag danger">${user.mode || "automatic"}</div>
          </div>
        </div>
      `
    )
    .join("");
}

function renderSeverityChart(alerts) {
  const suspiciousCount = alerts.filter((alert) => alert.threat_level === "Suspicious").length;
  const highRiskCount = alerts.filter((alert) => alert.threat_level === "High Risk").length;

  const canvas = document.getElementById("alertsChart");
  if (!canvas) return;

  if (severityChart) severityChart.destroy();

  severityChart = new Chart(canvas, {
    type: "doughnut",
    data: {
      labels: ["Suspicious", "High Risk"],
      datasets: [
        {
          data: [suspiciousCount, highRiskCount],
          backgroundColor: ["#ffb86b", "#ff6b7a"],
          borderWidth: 0
        }
      ]
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: {
        legend: {
          labels: {
            color: currentTextColor(),
            font: { family: "Space Grotesk" }
          }
        }
      }
    }
  });
}

function currentTextColor() {
  return getComputedStyle(document.body).getPropertyValue("--text").trim();
}

function scheduleAlertRefresh() {
  window.clearTimeout(alertsRefreshTimer);
  alertsRefreshTimer = window.setTimeout(() => {
    loadAlerts();
  }, 600);
}

function handleFakeAttackAlerts(item) {
  const html = `
    <article class="alert-item" style="animation: ai-pulse 2s infinite;">
      <div>
        <strong>${item.user_name}</strong>
        <div class="table-subtext">${item.email}</div>
        <div class="alert-meta">${new Date(item.timestamp).toLocaleString()}</div>
        <div class="alert-meta">${(item.reasons || []).join(" • ")}</div>
        <button class="btn replay-btn" data-replay-user="${item.user_name}" style="margin-top: 8px; font-size: 0.7rem; padding: 4px 12px; height: auto; border-radius: 4px; background: rgba(255, 62, 62, 0.1); border: 1px solid var(--primary); color: var(--primary);">▶ Replay Incident</button>
      </div>
      <div style="text-align:right;">
        <span class="level-chip level-high">${item.threat_level}</span>
        <div class="alert-meta">Score ${item.anomaly_score}</div>
        <div class="status-tag danger">Auto-blocked</div>
      </div>
    </article>
  `;
  if (alertQueueNode) alertQueueNode.insertAdjacentHTML('afterbegin', html);
  if (liveAttackFeedNode) liveAttackFeedNode.insertAdjacentHTML('afterbegin', html);
  
  // Attach replay listener to new button
  const newBtn = document.querySelector('.replay-btn[data-replay-user="' + item.user_name + '"]');
  if (newBtn) {
    newBtn.addEventListener('click', () => showIncidentReplay(item.user_name));
  }
}

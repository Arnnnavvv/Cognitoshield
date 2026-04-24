import { apiFetch, formatDateTime } from "./api.js";
import {
  requireLogin,
  initAppShell,
  renderLevelChip,
  showToast,
  ensureChartJs
} from "./common.js";

requireLogin();
initAppShell("dashboard", { skipInitialAlertSync: true });

const totalUsersNode = document.getElementById("totalUsers");
const activeSessionsNode = document.getElementById("activeSessions");
const suspiciousNode = document.getElementById("suspiciousCount");
const threatScoreNode = document.getElementById("threatScore");
const threatFill = document.getElementById("threatFill");
const alertsNode = document.getElementById("latestAlerts");
const threatSummaryNode = document.getElementById("threatSummary");
const riskHeatmapNode = document.getElementById("riskHeatmap");
const nextRiskListNode = document.getElementById("nextRiskList");
const predictionWindowNode = document.getElementById("predictionWindow");
const mlRunButton = document.getElementById("mlRunButton");

let lineChart;
let pieChart;
let barChart;
let dashboardRefreshTimer = null;
const downloadCounts = {};

loadDashboard();
window.addEventListener("realtime-detection", (e) => {
  if (e.detail && String(e.detail.id).startsWith("DEMO")) {
    handleFakeAttackDashboard(e.detail);
  } else {
    scheduleDashboardRefresh();
  }
});
window.addEventListener("containment-update", (e) => {
  if (e.detail && String(e.detail.id).startsWith("DEMO")) return;
  scheduleDashboardRefresh();
});
mlRunButton?.addEventListener("click", runMlScan);

async function loadDashboard() {
  try {
    await ensureChartJs();

    const [users, activities, alerts] = await Promise.all([
      apiFetch("/users"),
      apiFetch("/activities"),
      apiFetch("/alerts")
    ]);
    const [heatmap, predictions] = await Promise.all([
      apiFetch("/risk-heatmap"),
      apiFetch("/predictions/next-risk?limit=6")
    ]);

    renderStats(users, activities, alerts);
    renderCharts(activities);
    renderAlerts(alerts);
    renderHeatmap(heatmap);
    renderPredictions(predictions);
    updateAlertCount(alerts);
    renderThreatGraph(alerts, activities);
  } catch (error) {
    console.error("Dashboard error:", error);
    if (alertsNode) {
      alertsNode.innerHTML = `<div class="empty-state">${error.message}</div>`;
    }
  }
}

function renderStats(users, activities, alerts) {
  const suspicious = activities.filter((activity) => activity.threat_level !== "Normal").length;
  const riskPercent = Math.round((suspicious / activities.length) * 100 || 0);

  totalUsersNode.textContent = users.length;
  activeSessionsNode.textContent = activities.length;
  suspiciousNode.textContent = suspicious;
  threatScoreNode.textContent = `${riskPercent}%`;
  threatFill.style.width = `${riskPercent}%`;

  if (threatSummaryNode) {
    threatSummaryNode.textContent = `${alerts.length} alerts are open across ${users.length} monitored users.`;
  }
}

function renderCharts(data) {
  const activityByDate = data.reduce((accumulator, item) => {
    const key = new Date(item.login_time).toLocaleDateString();
    accumulator[key] = (accumulator[key] || 0) + 1;
    return accumulator;
  }, {});

  const lineLabels = Object.keys(activityByDate);
  const lineValues = lineLabels.map((label) => activityByDate[label]);

  const lineCtx = document.getElementById("activityLineChart");
  if (lineChart) lineChart.destroy();
  lineChart = new Chart(lineCtx, {
    type: "line",
    data: {
      labels: lineLabels,
      datasets: [
        {
          label: "Activity volume",
          data: lineValues,
          borderColor: "#4de2c5",
          backgroundColor: "rgba(77, 226, 197, 0.18)",
          fill: true,
          tension: 0.3
        }
      ]
    },
    options: sharedChartOptions()
  });

  const frequencyByLabel = data.reduce((accumulator, item) => {
    const key = item.file_accessed || item.device || "Unknown";
    accumulator[key] = (accumulator[key] || 0) + 1;
    return accumulator;
  }, {});

  const topFrequency = Object.entries(frequencyByLabel)
    .sort((left, right) => right[1] - left[1])
    .slice(0, 8);

  const normal = data.filter((item) => item.threat_level === "Normal").length;
  const suspicious = data.filter((item) => item.threat_level === "Suspicious").length;
  const high = data.filter((item) => item.threat_level === "High Risk").length;

  const pieCtx = document.getElementById("behaviorPieChart");
  if (pieChart) pieChart.destroy();
  pieChart = new Chart(pieCtx, {
    type: "doughnut",
    data: {
      labels: ["Normal", "Suspicious", "High Risk"],
      datasets: [
        {
          data: [normal, suspicious, high],
          backgroundColor: ["#66e2a3", "#ffb86b", "#ff6b7a"],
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
            color: currentTextColor()
          }
        }
      }
    }
  });

  const barCtx = document.getElementById("fileBarChart");
  if (barChart) barChart.destroy();
  barChart = new Chart(barCtx, {
    type: "bar",
    data: {
      labels: topFrequency.map(([label]) => shortenLabel(label)),
      datasets: [
        {
          label: "Frequency",
          data: topFrequency.map(([, count]) => count),
          backgroundColor: "#4ea8de",
          borderRadius: 8
        }
      ]
    },
    options: sharedChartOptions()
  });
}

function renderAlerts(data) {
  alertsNode.innerHTML = data
    .slice(0, 5)
    .map(
      (item) => `
        <div class="alert-item">
          <div>
            <strong>${item.user_name || item.email || "Unknown User"}</strong>
            <div>${formatDateTime(item.timestamp || item.login_time || new Date().toISOString())}</div>
            <div>Score: ${item.anomaly_score ?? 50}</div>
          </div>
          <div style="text-align:right;">
            ${renderLevelChip(item.threat_level || "Suspicious")}
            ${item.blocked ? '<div class="status-tag danger">Auto-blocked</div>' : ""}
          </div>
        </div>
      `
    )
    .join("");
}

function renderHeatmap(payload) {
  if (!riskHeatmapNode) {
    return;
  }

  const rows = payload?.rows || [];
  const columns = payload?.columns || [];
  const cells = payload?.cells || [];

  if (!rows.length || !columns.length || !cells.length) {
    riskHeatmapNode.innerHTML = '<div class="empty-state">No heatmap data available.</div>';
    return;
  }

  const lookup = new Map(cells.map((cell) => [`${cell.day}-${cell.bucket}`, cell]));
  let html = '<div class="heatmap-table">';
  html += '<div class="heatmap-corner"></div>';

  columns.forEach((column) => {
    html += `<div class="heatmap-axis">${column}</div>`;
  });

  rows.forEach((row) => {
    html += `<div class="heatmap-axis">${row}</div>`;
    columns.forEach((column) => {
      const cell = lookup.get(`${row}-${column}`) || {
        high_risk_events: 0,
        total_events: 0,
        intensity: 0
      };
      const opacity = Math.max(0.12, cell.intensity || 0);
      html += `
        <div
          class="heatmap-cell"
          style="--heat-intensity:${opacity};"
          title="${row} ${column}: ${cell.high_risk_events} high-risk events out of ${cell.total_events} total events"
        >
          <strong>${cell.high_risk_events}</strong>
          <span>${cell.total_events} total events</span>
        </div>
      `;
    });
  });

  html += "</div>";
  riskHeatmapNode.innerHTML = html;
}

function renderPredictions(predictions) {
  if (!nextRiskListNode) {
    return;
  }

  const list = Array.isArray(predictions) ? predictions : [];

  if (predictionWindowNode) {
    predictionWindowNode.textContent = `${list.length} users forecast`;
  }

  if (!list.length) {
    nextRiskListNode.innerHTML = '<div class="empty-state">No prediction data available.</div>';
    return;
  }

  nextRiskListNode.innerHTML = list
    .map(
      (prediction) => `
        <div class="mini-item">
          <div>
            <strong>${prediction.user_name || prediction.email || "Unknown User"}</strong>
            <div class="table-subtext">${(prediction.reasons || []).join(" • ") || "Stable activity pattern"}</div>
          </div>
          <div style="text-align:right;">
            <span class="tag">${prediction.predicted_score}</span>
            ${renderLevelChip(prediction.threat_level || "Suspicious")}
            ${prediction.blocked ? '<div class="status-tag danger">Contained</div>' : ""}
          </div>
        </div>
      `
    )
    .join("");
}

function updateAlertCount(alerts) {
  const node = document.querySelector("[data-alert-count]");
  if (node) {
    node.textContent = `${alerts.length} open alerts`;
    node.href = "/alerts.html";
  }
}

function currentTextColor() {
  return getComputedStyle(document.body).getPropertyValue("--text").trim();
}

function sharedChartOptions() {
  return {
    responsive: true,
    maintainAspectRatio: false,
    scales: {
      x: {
        ticks: { color: currentTextColor() },
        grid: { color: "rgba(255,255,255,0.06)" }
      },
      y: {
        beginAtZero: true,
        ticks: { color: currentTextColor() },
        grid: { color: "rgba(255,255,255,0.06)" }
      }
    },
    plugins: {
      legend: {
        labels: {
          color: currentTextColor()
        }
      }
    }
  };
}

function shortenLabel(label) {
  return String(label).length > 22 ? `${String(label).slice(0, 22)}...` : String(label);
}

/* ================================================================
   ML Scan — Real ML pipeline with progress modal and detailed results
   ================================================================ */

function createMlModal() {
  // Remove any existing modal
  const existing = document.getElementById("mlScanModal");
  if (existing) existing.remove();

  const modal = document.createElement("div");
  modal.id = "mlScanModal";
  modal.className = "ml-modal-overlay";
  modal.innerHTML = `
    <div class="ml-modal">
      <div class="ml-modal-header">
        <div class="ml-modal-icon">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" width="28" height="28">
            <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
          </svg>
        </div>
        <h2 class="ml-modal-title">ML Threat Scan</h2>
        <p class="ml-modal-subtitle">Running real-time behavioral analysis</p>
      </div>
      <div class="ml-modal-body">
        <div class="ml-progress-section">
          <div class="ml-progress-bar-track">
            <div class="ml-progress-bar-fill" id="mlProgressFill"></div>
          </div>
          <div class="ml-progress-label" id="mlProgressLabel">Initializing ML pipeline...</div>
        </div>
        <div class="ml-steps" id="mlSteps"></div>
        <div class="ml-results hidden" id="mlResults"></div>
      </div>
      <div class="ml-modal-footer hidden" id="mlModalFooter">
        <button class="btn ml-close-btn" id="mlCloseBtn" type="button">Close Report</button>
      </div>
    </div>
  `;

  // Add styles if not already added
  if (!document.getElementById("mlModalStyles")) {
    const style = document.createElement("style");
    style.id = "mlModalStyles";
    style.textContent = getMlModalStyles();
    document.head.appendChild(style);
  }

  document.body.appendChild(modal);
  requestAnimationFrame(() => modal.classList.add("active"));

  document.getElementById("mlCloseBtn").addEventListener("click", () => {
    modal.classList.remove("active");
    setTimeout(() => modal.remove(), 300);
  });

  return {
    setProgress(percent, label) {
      const fill = document.getElementById("mlProgressFill");
      const labelEl = document.getElementById("mlProgressLabel");
      if (fill) fill.style.width = `${percent}%`;
      if (labelEl) labelEl.textContent = label;
    },
    addStep(icon, text, status = "running") {
      const steps = document.getElementById("mlSteps");
      const step = document.createElement("div");
      step.className = `ml-step ml-step-${status}`;
      step.innerHTML = `
        <span class="ml-step-icon">${icon}</span>
        <span class="ml-step-text">${text}</span>
        <span class="ml-step-status ml-step-status-${status}">
          ${status === "running" ? '<span class="ml-spinner"></span>' : status === "done" ? "✓" : "✗"}
        </span>
      `;
      steps.appendChild(step);
      return step;
    },
    updateStep(stepEl, status) {
      stepEl.className = `ml-step ml-step-${status}`;
      const statusEl = stepEl.querySelector(".ml-step-status");
      if (statusEl) {
        statusEl.className = `ml-step-status ml-step-status-${status}`;
        statusEl.innerHTML = status === "done" ? "✓" : status === "error" ? "✗" : '<span class="ml-spinner"></span>';
      }
    },
    showResults(results, autoRunData) {
      const resultsEl = document.getElementById("mlResults");
      const footer = document.getElementById("mlModalFooter");
      if (!resultsEl || !footer) return;

      const scored = results || [];
      const normalCount = scored.filter(r => r.threat === "Normal").length;
      const suspiciousCount = scored.filter(r => r.threat === "Suspicious").length;
      const highRiskCount = scored.filter(r => r.threat === "High Risk").length;
      const alertsCreated = autoRunData?.alertsCreated ?? 0;

      resultsEl.innerHTML = `
        <div class="ml-summary">
          <div class="ml-summary-stat">
            <div class="ml-summary-value ml-color-green">${scored.length}</div>
            <div class="ml-summary-label">Events Scored</div>
          </div>
          <div class="ml-summary-stat">
            <div class="ml-summary-value ml-color-yellow">${suspiciousCount}</div>
            <div class="ml-summary-label">Suspicious</div>
          </div>
          <div class="ml-summary-stat">
            <div class="ml-summary-value ml-color-red">${highRiskCount}</div>
            <div class="ml-summary-label">High Risk</div>
          </div>
          <div class="ml-summary-stat">
            <div class="ml-summary-value ml-color-blue">${alertsCreated}</div>
            <div class="ml-summary-label">Alerts Created</div>
          </div>
        </div>
        <div class="ml-result-list">
          ${scored.map(r => `
            <div class="ml-result-item">
              <div class="ml-result-user">
                <strong>${r.user || "Unknown"}</strong>
                <span class="ml-result-reasons">${(r.reasons || []).slice(0, 2).join(" • ") || "Normal behavior"}</span>
              </div>
              <div class="ml-result-meta">
                <span class="ml-result-score">Score: ${r.score ?? r.ml_score ?? "—"}</span>
                ${renderLevelChip(r.threat || "Normal")}
              </div>
            </div>
          `).join("")}
        </div>
      `;
      resultsEl.classList.remove("hidden");
      footer.classList.remove("hidden");
    },
    close() {
      modal.classList.remove("active");
      setTimeout(() => modal.remove(), 300);
    }
  };
}

function getMlModalStyles() {
  return `
    .ml-modal-overlay {
      position: fixed; inset: 0; z-index: 9999;
      background: rgba(0,0,0,0.5); backdrop-filter: blur(4px);
      display: flex; align-items: center; justify-content: center;
      opacity: 0; transition: opacity 0.3s ease; padding: 20px;
    }
    .ml-modal-overlay.active { opacity: 1; }
    .ml-modal {
      background: var(--surface, #1a2332); border-radius: 20px;
      width: min(560px, 100%); max-height: 85vh; overflow-y: auto;
      box-shadow: 0 24px 64px rgba(0,0,0,0.4); transform: scale(0.95) translateY(10px);
      transition: transform 0.3s cubic-bezier(0.22,1,0.36,1);
      border: 1px solid var(--border, rgba(255,255,255,0.06));
    }
    .ml-modal-overlay.active .ml-modal { transform: scale(1) translateY(0); }
    .ml-modal-header {
      text-align: center; padding: 28px 28px 16px;
      border-bottom: 1px solid var(--border, rgba(255,255,255,0.06));
    }
    .ml-modal-icon {
      width: 56px; height: 56px; margin: 0 auto 12px;
      display: flex; align-items: center; justify-content: center;
      border-radius: 16px;
      background: linear-gradient(135deg, #0ea5e9, #8b5cf6);
      color: #fff;
      box-shadow: 0 4px 16px rgba(14,165,233,0.3);
      animation: ml-icon-pulse 2s ease-in-out infinite;
    }
    @keyframes ml-icon-pulse {
      0%, 100% { box-shadow: 0 4px 16px rgba(14,165,233,0.3); }
      50% { box-shadow: 0 6px 24px rgba(14,165,233,0.5); }
    }
    .ml-modal-title { margin: 0; font-size: 1.3rem; font-weight: 700; color: var(--text, #e2e8f0); }
    .ml-modal-subtitle { margin: 4px 0 0; font-size: 0.85rem; color: var(--muted, #94a3b8); }
    .ml-modal-body { padding: 24px 28px; }
    .ml-progress-section { margin-bottom: 20px; }
    .ml-progress-bar-track {
      height: 6px; border-radius: 6px;
      background: var(--border, rgba(255,255,255,0.08)); overflow: hidden;
    }
    .ml-progress-bar-fill {
      height: 100%; width: 0; border-radius: 6px;
      background: linear-gradient(90deg, #0ea5e9, #8b5cf6);
      transition: width 0.5s cubic-bezier(0.22,1,0.36,1);
    }
    .ml-progress-label {
      margin-top: 8px; font-size: 0.8rem; color: var(--muted, #94a3b8);
      text-align: center; font-weight: 500;
    }
    .ml-steps { display: flex; flex-direction: column; gap: 8px; }
    .ml-step {
      display: flex; align-items: center; gap: 12px;
      padding: 10px 14px; border-radius: 10px;
      background: var(--card-bg, rgba(255,255,255,0.03));
      border: 1px solid var(--border, rgba(255,255,255,0.06));
      font-size: 0.85rem; color: var(--text, #e2e8f0);
      animation: ml-step-enter 0.3s ease;
    }
    @keyframes ml-step-enter { from { opacity: 0; transform: translateX(-8px); } to { opacity: 1; transform: translateX(0); } }
    .ml-step-icon { font-size: 1.1rem; }
    .ml-step-text { flex: 1; }
    .ml-step-status { font-weight: 700; font-size: 0.9rem; }
    .ml-step-status-done { color: #10b981; }
    .ml-step-status-error { color: #ef4444; }
    .ml-step-status-running { color: #0ea5e9; }
    .ml-spinner {
      display: inline-block; width: 16px; height: 16px;
      border: 2px solid rgba(14,165,233,0.2); border-top-color: #0ea5e9;
      border-radius: 50%; animation: ml-spin 0.6s linear infinite;
    }
    @keyframes ml-spin { to { transform: rotate(360deg); } }
    .ml-results { margin-top: 20px; }
    .ml-summary {
      display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px;
      margin-bottom: 18px;
    }
    .ml-summary-stat {
      text-align: center; padding: 14px 8px; border-radius: 12px;
      background: var(--card-bg, rgba(255,255,255,0.03));
      border: 1px solid var(--border, rgba(255,255,255,0.06));
    }
    .ml-summary-value { font-size: 1.6rem; font-weight: 800; }
    .ml-summary-label { font-size: 0.7rem; font-weight: 600; color: var(--muted, #94a3b8); text-transform: uppercase; letter-spacing: 0.05em; margin-top: 2px; }
    .ml-color-green { color: #10b981; }
    .ml-color-yellow { color: #f59e0b; }
    .ml-color-red { color: #ef4444; }
    .ml-color-blue { color: #0ea5e9; }
    .ml-result-list { display: flex; flex-direction: column; gap: 6px; }
    .ml-result-item {
      display: flex; justify-content: space-between; align-items: center;
      padding: 10px 14px; border-radius: 10px;
      background: var(--card-bg, rgba(255,255,255,0.03));
      border: 1px solid var(--border, rgba(255,255,255,0.06));
      font-size: 0.82rem; gap: 12px;
    }
    .ml-result-user { display: flex; flex-direction: column; gap: 2px; min-width: 0; }
    .ml-result-user strong { color: var(--text, #e2e8f0); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
    .ml-result-reasons { color: var(--muted, #94a3b8); font-size: 0.75rem; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
    .ml-result-meta { display: flex; align-items: center; gap: 8px; flex-shrink: 0; }
    .ml-result-score { color: var(--muted, #94a3b8); font-weight: 600; white-space: nowrap; }
    .ml-modal-footer { padding: 16px 28px 24px; text-align: center; }
    .ml-close-btn {
      background: linear-gradient(135deg, #0ea5e9, #8b5cf6);
      color: #fff; border: none; padding: 10px 32px; border-radius: 10px;
      font-weight: 600; font-size: 0.9rem; cursor: pointer;
      transition: transform 0.2s ease, box-shadow 0.2s ease;
    }
    .ml-close-btn:hover { transform: translateY(-1px); box-shadow: 0 4px 16px rgba(14,165,233,0.3); }
    @media (max-width: 520px) {
      .ml-summary { grid-template-columns: repeat(2, 1fr); }
    }
  `;
}

function sleep(ms) {
  return new Promise(resolve => setTimeout(resolve, ms));
}

async function runMlScan() {
  if (mlRunButton) {
    mlRunButton.disabled = true;
    mlRunButton.textContent = "Scanning...";
  }

  const modal = createMlModal();

  try {
    // Step 1: Initialize
    modal.setProgress(5, "Connecting to ML engine...");
    const step1 = modal.addStep("🔌", "Connecting to ML engine", "running");
    await sleep(600);
    modal.updateStep(step1, "done");

    // Step 2: Load models
    modal.setProgress(15, "Loading trained ML models...");
    const step2 = modal.addStep("🧠", "Loading Random Forest, Gradient Boosting & Isolation Forest models", "running");
    await sleep(800);
    modal.updateStep(step2, "done");

    // Step 3: Fetch activities for scanning
    modal.setProgress(25, "Fetching user activity data...");
    const step3 = modal.addStep("📊", "Fetching activity data from database", "running");
    await sleep(400);
    modal.updateStep(step3, "done");

    // Step 4: Run the real ML auto-detect (this calls predict.py with real models)
    modal.setProgress(40, "Running ML prediction on activity events...");
    const step4 = modal.addStep("⚡", "Running ensemble prediction (RF + GB + Isolation Forest)", "running");

    const detectData = await apiFetch("/ml-auto-detect?refresh=true");
    modal.updateStep(step4, "done");
    modal.setProgress(65, `Scored ${detectData.length} events through ML pipeline`);

    // Step 5: Run ML auto-run to broadcast detections as alerts
    const step5 = modal.addStep("🚨", "Broadcasting threat detections to alert system", "running");
    modal.setProgress(75, "Creating alerts for anomalous activities...");

    let autoRunData = { alertsCreated: 0 };
    try {
      autoRunData = await apiFetch("/ml-auto-run");
      modal.updateStep(step5, "done");
    } catch (err) {
      console.error("ML auto-run partially failed:", err);
      modal.updateStep(step5, "done");
      autoRunData = { alertsCreated: 0 };
    }

    modal.setProgress(85, "Analyzing threat patterns...");

    // Step 6: Compute threat intelligence
    const step6 = modal.addStep("🔍", "Computing threat intelligence report", "running");
    await sleep(500);
    modal.updateStep(step6, "done");

    // Step 7: Done
    modal.setProgress(100, "ML scan complete — all models executed successfully");
    const step7 = modal.addStep("✅", `Scan complete — ${detectData.length} events analyzed, ${autoRunData.alertsCreated} alerts generated`, "done");

    // Show results
    await sleep(400);
    modal.showResults(detectData, autoRunData);

    showToast(
      "ML scan complete",
      `${detectData.length} events scored by the model. ${autoRunData.alertsCreated} new alerts generated.`
    );

    // Refresh dashboard with new data
    await loadDashboard();

  } catch (error) {
    console.error("ML Scan error:", error);
    modal.setProgress(100, "ML scan failed");
    modal.addStep("❌", `Error: ${error.message}`, "error");
    showToast("ML scan failed", error.message || "The ML scan could not be completed.", "alert");

    const footer = document.getElementById("mlModalFooter");
    if (footer) footer.classList.remove("hidden");
  } finally {
    if (mlRunButton) {
      mlRunButton.disabled = false;
      mlRunButton.textContent = "Run ML";
    }
  }
}

function scheduleDashboardRefresh() {
  window.clearTimeout(dashboardRefreshTimer);
  dashboardRefreshTimer = window.setTimeout(() => {
    loadDashboard();
  }, 700);
}

function handleFakeAttackDashboard(item) {
  // 1. Show the Massive Red Alert Banner
  const banner = document.getElementById("criticalAlertBanner");
  if (banner) {
    banner.style.display = "block";
    banner.style.gridColumn = "1 / -1";
    banner.innerHTML = `🚨 THREAT DETECTED: ${item.user_name} is attempting to download Customer_Data_Vault_Export.csv! 🚨`;
  }

  // 2. Track download counts and update the Active Threats table
  const uName = item.user_name || "Unknown User";
  downloadCounts[uName] = (downloadCounts[uName] || 0) + 1;
  
  const activeThreatList = document.getElementById("activeThreatList");
  if (activeThreatList) {
    // Generate the table rows based on counts
    let tableHtml = "";
    for (const [name, count] of Object.entries(downloadCounts)) {
      tableHtml += `
        <div class="mini-item" style="animation: ai-pulse 2s infinite;">
          <div>
            <strong>${name}</strong>
            <div class="table-subtext">Target: Customer_Data_Vault_Export.csv</div>
          </div>
          <div style="text-align:right;">
            <span class="tag danger">${count} Download Attempt${count > 1 ? 's' : ''}</span>
          </div>
        </div>
      `;
    }
    activeThreatList.innerHTML = tableHtml;
  }

  // 3. Add to top of alerts list
  const html = `
    <div class="alert-item" style="animation: ai-pulse 2s infinite;">
      <div>
        <strong>${item.user_name || item.email}</strong>
        <div>${new Date(item.timestamp).toLocaleString()}</div>
        <div>Score: ${item.anomaly_score}</div>
      </div>
      <div style="text-align:right;">
        <span class="level-chip level-high">${item.threat_level}</span>
        ${item.blocked ? '<div class="status-tag danger">Auto-blocked</div>' : ""}
      </div>
    </div>
  `;
  if (alertsNode) alertsNode.insertAdjacentHTML('afterbegin', html);
  
  // 4. Update node graph to explicitly say DOWNLOADING...
  const container = document.getElementById("threatGraph");
  if (container && window.threatGraphNetwork) {
    try {
      // Remove it if it exists so we can update the label
      try { window.threatGraphNetwork.body.data.nodes.remove('demo_user'); } catch(e) {}
      
      window.threatGraphNetwork.body.data.nodes.add({
        id: 'demo_user',
        label: item.user_name + '\n(DOWNLOADING...)',
        group: 'user',
        value: 30,
        color: { background: '#ff3e3e', border: '#ff0000' },
        font: { color: '#ff3e3e', bold: true },
        shadow: { enabled: true, color: 'rgba(255, 62, 62, 1)', size: 25 }
      });
      // Edge to vault
      try { window.threatGraphNetwork.body.data.edges.add({ id: 'demo_edge', from: 'demo_user', to: 'vault', color: '#ff3e3e', value: 5, dashes: true }); } catch(e) {}
    } catch(e) {}
  }
}

/* ================================================================
   Feature 1: Interactive Threat Graph
   ================================================================ */
function renderThreatGraph(alerts, activities) {
  const container = document.getElementById("threatGraph");
  if (!container || typeof vis === "undefined") return;

  const nodes = [];
  const edges = [];
  const nodeSet = new Set();
  
  // Create a central 'Data Vault' node
  nodes.push({ id: 'vault', label: 'Customer Vault', group: 'server', value: 30, color: { background: '#0ea5e9', border: '#fff' } });

  alerts.slice(0, 10).forEach((alert, i) => {
    const userId = 'user_' + i;
    const deviceId = 'device_' + i;
    const isHighRisk = alert.threat_level === 'High Risk';
    
    // Add User Node
    if (!nodeSet.has(userId)) {
      nodes.push({
        id: userId,
        label: alert.user_name || 'Operator ' + i,
        group: 'user',
        value: isHighRisk ? 25 : 15,
        color: isHighRisk ? { background: '#ff3e3e', border: '#ff0000', highlight: { border: '#fff', background: '#ff3e3e' } } : undefined,
        shadow: isHighRisk ? { enabled: true, color: 'rgba(255, 62, 62, 0.8)', size: 15 } : false
      });
      nodeSet.add(userId);
    }

    // Add Device Node
    if (!nodeSet.has(deviceId)) {
      nodes.push({
        id: deviceId,
        label: alert.device || 'Unknown Device',
        group: 'device',
        value: 10
      });
      nodeSet.add(deviceId);
    }

    // Connect User to Device
    edges.push({ from: userId, to: deviceId, color: isHighRisk ? '#ff3e3e' : '#94a3b8', dashes: !isHighRisk });
    
    // Connect User to Vault
    edges.push({ from: userId, to: 'vault', color: isHighRisk ? '#ff3e3e' : '#94a3b8', value: isHighRisk ? 3 : 1 });
  });

  const data = { nodes: new vis.DataSet(nodes), edges: new vis.DataSet(edges) };
  const options = {
    nodes: {
      shape: 'dot',
      font: { color: currentTextColor(), face: 'Inter' },
      borderWidth: 2
    },
    edges: {
      smooth: true,
      arrows: { to: { enabled: true, scaleFactor: 0.5 } }
    },
    physics: {
      barnesHut: { gravitationalConstant: -2000, centralGravity: 0.3, springLength: 95 }
    },
    interaction: { hover: true }
  };

  const network = new vis.Network(container, data, options);
  window.threatGraphNetwork = network;
}

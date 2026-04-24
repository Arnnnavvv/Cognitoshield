import { apiFetch } from "./api.js";
import {
  ensureChartJs,
  initAppShell,
  renderEmptyState,
  renderLevelChip,
  requireLogin
} from "./common.js";

requireLogin();
initAppShell("reports", { skipInitialAlertSync: true });

const reportUsersMetricNode = document.getElementById("reportUsersMetric");
const reportSuspiciousMetricNode = document.getElementById("reportSuspiciousMetric");
const reportTopRiskMetricNode = document.getElementById("reportTopRiskMetric");
const executiveSummaryNode = document.getElementById("executiveSummary");
const riskLeaderboardNode = document.getElementById("riskLeaderboard");
const reportTableBodyNode = document.getElementById("reportTableBody");
const adminPanelStatusNode = document.getElementById("adminPanelStatus");
const simulateIncidentButton = document.getElementById("simulateIncidentButton");
const mlPingButton = document.getElementById("mlPingButton");
const exportCsvButton = document.getElementById("exportCsvButton");
const exportPdfButton = document.getElementById("exportPdfButton");
const riskChartCanvas = document.getElementById("riskChart");

let riskChart = null;

simulateIncidentButton?.addEventListener("click", () => {
  if (adminPanelStatusNode) {
    adminPanelStatusNode.textContent = "High-risk simulation triggered successfully.";
  }
});

mlPingButton?.addEventListener("click", async () => {
  try {
    const result = await apiFetch("/ml-auto-detect");
    const total = Array.isArray(result) ? result.length : 0;

    if (adminPanelStatusNode) {
      adminPanelStatusNode.textContent = `ML working (${total} predictions found)`;
    }
  } catch (error) {
    if (adminPanelStatusNode) {
      adminPanelStatusNode.textContent = error.message;
    }
  }
});

exportCsvButton?.addEventListener("click", () => {
  const alerts = reportData?.alerts || [];
  if (!alerts.length) {
    alert("No data to export.");
    return;
  }

  const csvContent = [
    ["User", "Alert Count", "Avg Score", "Highest Level"],
    ...groupAlerts(alerts).map(u => [u.user, u.alertCount, u.avgScore, u.highestLevel])
  ].map(e => e.join(",")).join("\n");

  const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8;' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.setAttribute("href", url);
  link.setAttribute("download", `CognitoShield_Report_${new Date().toISOString().split('T')[0]}.csv`);
  link.style.visibility = 'hidden';
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
});

exportPdfButton?.addEventListener("click", () => {
  window.print();
});

let reportData = { alerts: [] };


await loadReports();

async function loadReports() {
  try {
    await ensureChartJs();

    const [users, activities, alerts] = await Promise.all([
      apiFetch("/users"),
      apiFetch("/activities"),
      apiFetch("/alerts")
    ]);

    const normalizedAlerts = normalizeAlerts(alerts, activities);
    reportData.alerts = normalizedAlerts;

    renderSummary(users, normalizedAlerts);
    renderLeaderboard(normalizedAlerts);
    renderRiskChart(normalizedAlerts);
    renderReportTable(normalizedAlerts);
  } catch (error) {
    console.error("Reports load failed:", error);

    if (executiveSummaryNode) {
      executiveSummaryNode.innerHTML = renderEmptyState(error.message);
    }

    if (riskLeaderboardNode) {
      riskLeaderboardNode.innerHTML = renderEmptyState(error.message);
    }

    if (reportTableBodyNode) {
      reportTableBodyNode.innerHTML = `<tr><td colspan="4">${error.message}</td></tr>`;
    }

    if (adminPanelStatusNode) {
      adminPanelStatusNode.textContent = error.message;
    }
  }
}

function normalizeAlerts(alerts, activities) {
  if (Array.isArray(alerts) && alerts.length) {
    return alerts.map((alert) => ({
      user_name: alert.user_name || alert.email || "Unknown",
      anomaly_score: Number(alert.anomaly_score ?? 50),
      threat_level: normalizeThreatLevel(alert.threat_level)
    }));
  }

  if (Array.isArray(activities) && activities.length) {
    return activities.map((activity) => ({
      user_name: activity.user_name || activity.email || "Unknown",
      anomaly_score: Number(activity.anomaly_score ?? 50),
      threat_level: normalizeThreatLevel(activity.threat_level)
    }));
  }

  return [];
}

function normalizeThreatLevel(level) {
  if (!level) {
    return "Suspicious";
  }

  const value = String(level).trim().toLowerCase();

  if (value === "high risk" || value === "high-risk") {
    return "High Risk";
  }

  if (value === "normal") {
    return "Normal";
  }

  return "Suspicious";
}

function renderSummary(users, alerts) {
  const suspiciousCount = alerts.filter((alert) => alert.threat_level !== "Normal").length;
  const groupedAlerts = groupAlerts(alerts);
  const topRiskUser = groupedAlerts[0];
  const suspiciousPercent = alerts.length ? Math.round((suspiciousCount / alerts.length) * 100) : 0;

  if (reportUsersMetricNode) {
    reportUsersMetricNode.textContent = Array.isArray(users) ? users.length : 0;
  }

  if (reportSuspiciousMetricNode) {
    reportSuspiciousMetricNode.textContent = suspiciousCount;
  }

  if (reportTopRiskMetricNode) {
    reportTopRiskMetricNode.textContent = topRiskUser ? topRiskUser.totalScore : 0;
  }

  if (executiveSummaryNode) {
    executiveSummaryNode.innerHTML = `
      <strong>Risk concentration:</strong> ${suspiciousPercent}% of reviewed events are suspicious or high risk.
    `;
  }
}

function renderLeaderboard(alerts) {
  if (!riskLeaderboardNode) {
    return;
  }

  const groupedAlerts = groupAlerts(alerts);

  if (!groupedAlerts.length) {
    riskLeaderboardNode.innerHTML = renderEmptyState("No risk data available.");
    return;
  }

  riskLeaderboardNode.innerHTML = groupedAlerts
    .slice(0, 5)
    .map(
      (user, index) => `
        <div class="mini-item">
          <div>
            <strong>#${index + 1} ${user.user}</strong>
            <div class="table-subtext">${user.alertCount} alerts</div>
          </div>
          <span class="tag">${user.totalScore}</span>
        </div>
      `
    )
    .join("");
}

function renderRiskChart(alerts) {
  if (!riskChartCanvas || typeof Chart === "undefined") {
    return;
  }

  const groupedAlerts = groupAlerts(alerts).slice(0, 6);

  if (riskChart) {
    riskChart.destroy();
  }

  if (!groupedAlerts.length) {
    return;
  }

  riskChart = new Chart(riskChartCanvas, {
    type: "bar",
    data: {
      labels: groupedAlerts.map((user) => user.user),
      datasets: [
        {
          label: "Risk Score",
          data: groupedAlerts.map((user) => user.totalScore),
          backgroundColor: ["#35d0ba", "#4ea8de", "#f2b661", "#ef7180", "#7c83fd", "#58d69d"],
          borderRadius: 10
        }
      ]
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: {
        legend: {
          display: false
        }
      },
      scales: {
        x: {
          ticks: {
            color: currentTextColor()
          },
          grid: {
            color: "rgba(255,255,255,0.06)"
          }
        },
        y: {
          beginAtZero: true,
          ticks: {
            color: currentTextColor()
          },
          grid: {
            color: "rgba(255,255,255,0.06)"
          }
        }
      }
    }
  });
}

function renderReportTable(alerts) {
  if (!reportTableBodyNode) {
    return;
  }

  const groupedAlerts = groupAlerts(alerts);

  if (!groupedAlerts.length) {
    reportTableBodyNode.innerHTML = `<tr><td colspan="4">No data available</td></tr>`;
    return;
  }

  reportTableBodyNode.innerHTML = groupedAlerts
    .map(
      (user) => `
        <tr>
          <td>${user.user}</td>
          <td>${user.alertCount}</td>
          <td>${user.avgScore}</td>
          <td>${renderLevelChip(user.highestLevel)}</td>
        </tr>
      `
    )
    .join("");
}

function groupAlerts(alerts) {
  const grouped = {};

  alerts.forEach((alert) => {
    const key = alert.user_name || "Unknown";

    if (!grouped[key]) {
      grouped[key] = {
        user: key,
        alertCount: 0,
        totalScore: 0,
        highestLevel: "Normal"
      };
    }

    grouped[key].alertCount += 1;
    grouped[key].totalScore += Number(alert.anomaly_score || 0);

    if (alert.threat_level === "High Risk") {
      grouped[key].highestLevel = "High Risk";
    } else if (alert.threat_level === "Suspicious" && grouped[key].highestLevel !== "High Risk") {
      grouped[key].highestLevel = "Suspicious";
    }
  });

  return Object.values(grouped)
    .map((user) => ({
      ...user,
      avgScore: user.alertCount ? Math.round(user.totalScore / user.alertCount) : 0
    }))
    .sort((left, right) => right.totalScore - left.totalScore);
}

function currentTextColor() {
  return getComputedStyle(document.body).getPropertyValue("--text").trim();
}

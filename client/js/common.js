import { apiFetch, clearSession, formatDateTime, getToken, getUser, levelClass } from "./api.js";

const SIDEBAR_STORAGE_KEY = "cognitoshield-sidebar";
const SIDEBAR_BREAKPOINT = 920;

const pageMeta = {
  dashboard: {
    label: "Live Security Posture",
    description: "Monitor user behavior, active sessions, and risk spikes in one place."
  },
  activity: {
    label: "Behavioral Activity Intelligence",
    description: "Search user events, filter device patterns, and score new activity in real time."
  },
  alerts: {
    label: "Threat Escalation Console",
    description: "Track suspicious events, prioritize high-risk users, and coordinate response."
  },
  reports: {
    label: "Executive Risk Reporting",
    description: "Export threat reports, review historical posture, and trigger admin workflows."
  }
};

export function requireLogin() {
  if (!getToken()) {
    window.location.href = "/index.html";
  }
}

export function redirectIfLoggedIn() {
  if (getToken()) {
    window.location.href = "/dashboard.html";
  }
}

export function initAppShell(pageKey, options = {}) {
  const user = getUser();
  const body = document.body;
  const titleElement = document.querySelector("[data-page-title]");
  const subtitleElement = document.querySelector("[data-page-subtitle]");
  const nameElement = document.querySelector("[data-user-name]");
  const emailElement = document.querySelector("[data-user-email]");
  const navLinks = document.querySelectorAll("[data-nav]");
  const themeToggle = document.querySelector("[data-theme-toggle]");
  const logoutButton = document.querySelector("[data-logout]");
  const sidebarToggleButtons = document.querySelectorAll("[data-sidebar-toggle], [data-menu-toggle]");
  const sidebarCloseButtons = document.querySelectorAll("[data-sidebar-close]");
  const meta = pageMeta[pageKey];

  if (titleElement && meta) {
    titleElement.textContent = meta.label;
  }

  if (subtitleElement && meta) {
    subtitleElement.textContent = meta.description;
  }

  if (nameElement && user) {
    nameElement.textContent = user.name;
  }

  if (emailElement && user) {
    emailElement.textContent = user.email;
  }

  navLinks.forEach((link) => {
    link.classList.toggle("active", link.dataset.nav === pageKey);
  });

  syncSidebarState(body);
  updateSidebarToggleButtons(sidebarToggleButtons, body);

  const storedTheme = localStorage.getItem("cognitoshield-theme") || "dark";
  body.dataset.theme = storedTheme;

  if (themeToggle) {
    updateThemeToggle(themeToggle, storedTheme);
    themeToggle.addEventListener("click", () => {
      const nextTheme = body.dataset.theme === "dark" ? "light" : "dark";
      body.dataset.theme = nextTheme;
      localStorage.setItem("cognitoshield-theme", nextTheme);
      updateThemeToggle(themeToggle, nextTheme);
    });
  }

  if (logoutButton) {
    logoutButton.addEventListener("click", () => {
      clearSession();
      window.location.href = "/index.html";
    });
  }

  sidebarToggleButtons.forEach((button) => {
    button.addEventListener("click", () => {
      toggleSidebar(body, sidebarToggleButtons);
    });
  });

  sidebarCloseButtons.forEach((button) => {
    button.addEventListener("click", () => {
      closeSidebar(body, sidebarToggleButtons);
    });
  });

  navLinks.forEach((link) => {
    link.addEventListener("click", () => {
      if (isMobileViewport()) {
        closeSidebar(body, sidebarToggleButtons);
      }
    });
  });

  window.addEventListener("resize", () => {
    syncSidebarState(body);
    updateSidebarToggleButtons(sidebarToggleButtons, body);
  });

  startAlertPolling(options);
  initCognitoAI();
}

export function renderLevelChip(level) {
  return `<span class="level-chip ${levelClass(level)}">${level}</span>`;
}

export function showToast(title, message, variant = "") {
  let stack = document.querySelector(".toast-stack");

  if (!stack) {
    stack = document.createElement("div");
    stack.className = "toast-stack";
    document.body.appendChild(stack);
  }

  const toast = document.createElement("div");
  toast.className = `toast ${variant}`.trim();
  toast.innerHTML = `<strong>${title}</strong><span>${message}</span>`;
  stack.appendChild(toast);

  window.setTimeout(() => {
    toast.remove();
  }, 4600);
}

export async function ensureChartJs() {
  if (typeof window.Chart !== "undefined") {
    return window.Chart;
  }

  await new Promise((resolve, reject) => {
    const existing = document.querySelector('script[data-chartjs-loader="true"]');

    if (existing) {
      existing.addEventListener("load", () => resolve(), { once: true });
      existing.addEventListener("error", () => reject(new Error("Chart.js failed to load.")), {
        once: true
      });
      return;
    }

    const script = document.createElement("script");
    script.src = "/vendor/chart.js/chart.umd.js";
    script.defer = true;
    script.dataset.chartjsLoader = "true";
    script.onload = () => resolve();
    script.onerror = () => reject(new Error("Chart.js failed to load."));
    document.head.appendChild(script);
  });

  return window.Chart;
}

export function setHtml(selector, html) {
  const element = document.querySelector(selector);
  if (element) {
    element.innerHTML = html;
  }
}

export function renderEmptyState(message) {
  return `<div class="empty-state">${message}</div>`;
}

export function groupCountBy(items, selector) {
  return items.reduce((accumulator, item) => {
    const key = selector(item);
    accumulator[key] = (accumulator[key] || 0) + 1;
    return accumulator;
  }, {});
}

let lastAlertFingerprint = null;
let realtimeSource = null;

async function startAlertPolling(options = {}) {
  if (!getToken()) {
    return;
  }

  const syncAlerts = async () => {
    try {
      const alerts = await apiFetch("/alerts");
      const latestAlert = alerts[0];
      const countNode = document.querySelector("[data-alert-count]");

      if (countNode) {
        countNode.textContent = `${alerts.length} open alerts`;
      }

      if (!latestAlert) {
        return;
      }

      const fingerprint = `${latestAlert.id}-${latestAlert.timestamp}`;

      if (!lastAlertFingerprint) {
        lastAlertFingerprint = fingerprint;
        return;
      }

      if (fingerprint !== lastAlertFingerprint) {
        lastAlertFingerprint = fingerprint;
        showToast(
          `${latestAlert.threat_level} alert`,
          `${latestAlert.user_name} triggered an alert at ${formatDateTime(latestAlert.timestamp)}.`,
          "alert"
        );
      }
    } catch (error) {
      const liveBadge = document.querySelector("[data-live-badge]");
      if (liveBadge) {
        liveBadge.textContent = "Polling paused";
      }
    }
  };

  if (!options.skipInitialAlertSync) {
    syncAlerts();
  }
  window.setInterval(syncAlerts, 15000);
  startRealtimeDetection();
  startCrossTabAttackListener();
}

function startCrossTabAttackListener() {
  window.addEventListener('storage', (e) => {
    if (e.key === 'cognito-live-attack' && e.newValue) {
      const payload = JSON.parse(e.newValue);
      
      // Trigger a dramatic UI flash
      const flash = document.createElement('div');
      flash.style.cssText = "position:fixed;inset:0;background:rgba(255,0,0,0.4);z-index:99999;pointer-events:none;animation:attack-flash 0.5s ease-out;";
      document.body.appendChild(flash);
      
      const style = document.createElement('style');
      style.textContent = "@keyframes attack-flash { 0% { opacity: 1; } 100% { opacity: 0; } }";
      document.head.appendChild(style);
      
      setTimeout(() => { flash.remove(); style.remove(); }, 500);

      // Show toast
      showToast(
        "CRITICAL ALERT DETECTED",
        `${payload.user_name} triggered a High Risk event. Score: ${payload.anomaly_score}. Auto-containment engaged.`,
        "alert"
      );

      // Dispatch internal events so the charts/lists update if they are listening
      window.dispatchEvent(new CustomEvent("realtime-detection", { detail: payload }));
      window.dispatchEvent(new CustomEvent("containment-update", { detail: payload }));
    }
  });
}

function startRealtimeDetection() {
  if (!getToken() || typeof window.EventSource === "undefined" || realtimeSource) {
    return;
  }

  const token = encodeURIComponent(getToken());
  const liveBadge = document.querySelector("[data-live-badge]");
  realtimeSource = new EventSource(`/ml-detect-stream?token=${token}`);

  realtimeSource.addEventListener("ready", () => {
    if (liveBadge) {
      liveBadge.textContent = "Realtime detection";
    }
  });

  realtimeSource.addEventListener("detection", (event) => {
    try {
      const payload = JSON.parse(event.data);
      const countNode = document.querySelector("[data-alert-count]");

      if (countNode && payload.threat_level && payload.threat_level !== "Normal") {
        const currentCount = Number.parseInt(countNode.textContent, 10) || 0;
        countNode.textContent = `${currentCount + 1} open alerts`;
      }

      lastAlertFingerprint = `${payload.id}-${payload.timestamp}`;

      if (payload.threat_level && payload.threat_level !== "Normal") {
        showToast(
          `${payload.threat_level} detected`,
          `${payload.user_name || payload.email || "Unknown user"} scored ${payload.anomaly_score}.`,
          "alert"
        );
      }

      window.dispatchEvent(new CustomEvent("realtime-detection", { detail: payload }));
    } catch (error) {
      console.error("Realtime detection parse failed:", error);
    }
  });

  realtimeSource.addEventListener("heartbeat", () => {
    if (liveBadge && liveBadge.textContent === "Realtime reconnecting") {
      liveBadge.textContent = "Realtime detection";
    }
  });

  realtimeSource.addEventListener("containment", (event) => {
    try {
      const payload = JSON.parse(event.data);
      showToast(
        "Auto-block activated",
        `${payload.user_name || payload.email || "Unknown user"} was contained automatically.`,
        "alert"
      );
      window.dispatchEvent(new CustomEvent("containment-update", { detail: payload }));
    } catch (error) {
      console.error("Containment event parse failed:", error);
    }
  });

  realtimeSource.onerror = () => {
    if (liveBadge) {
      liveBadge.textContent = "Realtime reconnecting";
    }
  };

  window.addEventListener(
    "beforeunload",
    () => {
      if (realtimeSource) {
        realtimeSource.close();
        realtimeSource = null;
      }
    },
    { once: true }
  );
}

function updateThemeToggle(button, theme) {
  const nextTheme = theme === "dark" ? "light" : "dark";
  button.classList.add("icon-toggle");
  button.innerHTML = nextTheme === "light" ? getSunIcon() : getMoonIcon();
  button.setAttribute("aria-label", `Switch to ${nextTheme} mode`);
  button.setAttribute("title", `Switch to ${nextTheme} mode`);
}

function getSunIcon() {
  return `
    <svg viewBox="0 0 24 24" aria-hidden="true" focusable="false">
      <circle cx="12" cy="12" r="4.2"></circle>
      <path d="M12 2.8v2.3M12 18.9v2.3M21.2 12h-2.3M5.1 12H2.8M18.5 5.5l-1.6 1.6M7.1 16.9l-1.6 1.6M18.5 18.5l-1.6-1.6M7.1 7.1 5.5 5.5"></path>
    </svg>
  `;
}

function getMoonIcon() {
  return `
    <svg viewBox="0 0 24 24" aria-hidden="true" focusable="false">
      <path d="M15.5 3.7a8.8 8.8 0 1 0 4.8 15.1A9.5 9.5 0 0 1 15.5 3.7Z"></path>
    </svg>
  `;
}

function isMobileViewport() {
  return window.innerWidth <= SIDEBAR_BREAKPOINT;
}

function syncSidebarState(body) {
  const savedState = localStorage.getItem(SIDEBAR_STORAGE_KEY) || "expanded";

  if (isMobileViewport()) {
    body.classList.remove("sidebar-collapsed");
    body.classList.remove("sidebar-open");
    return;
  }

  body.classList.remove("sidebar-open");
  body.classList.toggle("sidebar-collapsed", savedState === "collapsed");
}

function toggleSidebar(body, buttons) {
  if (isMobileViewport()) {
    body.classList.toggle("sidebar-open");
  } else {
    const nextCollapsedState = !body.classList.contains("sidebar-collapsed");
    body.classList.toggle("sidebar-collapsed", nextCollapsedState);
    localStorage.setItem(SIDEBAR_STORAGE_KEY, nextCollapsedState ? "collapsed" : "expanded");
  }

  updateSidebarToggleButtons(buttons, body);
}

function closeSidebar(body, buttons) {
  body.classList.remove("sidebar-open");
  updateSidebarToggleButtons(buttons, body);
}

function updateSidebarToggleButtons(buttons, body) {
  buttons.forEach((button) => {
    button.classList.add("sidebar-toggle", "icon-toggle");

    if (isMobileViewport()) {
      const isOpen = body.classList.contains("sidebar-open");
      button.innerHTML = getSidebarMenuIcon();
      button.setAttribute("aria-label", isOpen ? "Close sidebar" : "Open sidebar");
      button.setAttribute("title", isOpen ? "Close sidebar" : "Open sidebar");
      return;
    }

    const isCollapsed = body.classList.contains("sidebar-collapsed");
    button.innerHTML = isCollapsed ? getSidebarExpandIcon() : getSidebarCollapseIcon();
    button.setAttribute("aria-label", isCollapsed ? "Expand sidebar" : "Collapse sidebar");
    button.setAttribute("title", isCollapsed ? "Expand sidebar" : "Collapse sidebar");
  });
}

function getSidebarMenuIcon() {
  return `
    <svg viewBox="0 0 24 24" aria-hidden="true" focusable="false">
      <path d="M4 7h16M4 12h16M4 17h16"></path>
    </svg>
  `;
}

function getSidebarCollapseIcon() {
  return `
    <svg viewBox="0 0 24 24" aria-hidden="true" focusable="false">
      <path d="M4 5h5v14H4z"></path>
      <path d="M12 7l-3 5 3 5"></path>
      <path d="M20 5v14"></path>
    </svg>
  `;
}

function getSidebarExpandIcon() {
  return `
    <svg viewBox="0 0 24 24" aria-hidden="true" focusable="false">
      <path d="M4 5h5v14H4z"></path>
      <path d="M12 7l3 5-3 5"></path>
      <path d="M20 5v14"></path>
    </svg>
  `;
}

/* ================================================================
   Feature 3: Cognito AI Security Copilot
   ================================================================ */
function initCognitoAI() {
  if (document.getElementById("cognitoAiWidget")) return;

  const widget = document.createElement("div");
  widget.id = "cognitoAiWidget";
  widget.innerHTML = `
    <style>
      #cognitoAiWidget { position: fixed; bottom: 24px; right: 24px; z-index: 9999; font-family: 'Inter', sans-serif; }
      .ai-fab { width: 56px; height: 56px; border-radius: 50%; background: linear-gradient(135deg, #ff3e3e, #e21f4c); color: #fff; display: flex; align-items: center; justify-content: center; box-shadow: 0 4px 15px rgba(255, 62, 62, 0.4); cursor: pointer; transition: transform 0.2s, box-shadow 0.2s; border: none; outline: none; }
      .ai-fab:hover { transform: scale(1.05); box-shadow: 0 6px 20px rgba(255, 62, 62, 0.6); }
      .ai-fab svg { width: 24px; height: 24px; }
      .ai-window { position: absolute; bottom: 76px; right: 0; width: 340px; height: 480px; background: var(--surface, #0f0f0f); border: 1px solid var(--border, rgba(255, 62, 62, 0.1)); border-radius: 16px; display: flex; flex-direction: column; overflow: hidden; box-shadow: 0 10px 40px rgba(0,0,0,0.5); transform-origin: bottom right; transform: scale(0); opacity: 0; transition: transform 0.3s cubic-bezier(0.175, 0.885, 0.32, 1.275), opacity 0.3s ease; pointer-events: none; }
      .ai-window.active { transform: scale(1); opacity: 1; pointer-events: auto; }
      .ai-header { padding: 16px; background: rgba(255, 62, 62, 0.05); border-bottom: 1px solid var(--border, rgba(255, 62, 62, 0.1)); display: flex; align-items: center; gap: 10px; }
      .ai-header-icon { width: 32px; height: 32px; background: var(--primary, #ff3e3e); border-radius: 8px; display: flex; align-items: center; justify-content: center; color: #000; animation: ai-pulse 2s infinite; }
      @keyframes ai-pulse { 0%, 100% { box-shadow: 0 0 10px rgba(255,62,62,0.4); } 50% { box-shadow: 0 0 20px rgba(255,62,62,0.8); } }
      .ai-header-title { font-weight: 700; color: var(--text, #fff); font-size: 1rem; }
      .ai-header-status { font-size: 0.75rem; color: var(--success, #10b981); margin-top: 2px; }
      .ai-chat { flex: 1; padding: 16px; overflow-y: auto; display: flex; flex-direction: column; gap: 12px; }
      .ai-msg { max-width: 85%; padding: 10px 14px; border-radius: 12px; font-size: 0.85rem; line-height: 1.4; color: #fff; }
      .ai-msg-bot { background: rgba(255, 255, 255, 0.05); align-self: flex-start; border-bottom-left-radius: 4px; }
      .ai-msg-user { background: var(--primary, #ff3e3e); color: #000; align-self: flex-end; border-bottom-right-radius: 4px; font-weight: 500; }
      .ai-input-area { padding: 12px; border-top: 1px solid var(--border, rgba(255, 62, 62, 0.1)); display: flex; gap: 8px; background: rgba(0,0,0,0.2); }
      .ai-input { flex: 1; background: rgba(255,255,255,0.05); border: 1px solid var(--border, rgba(255,255,255,0.1)); border-radius: 20px; padding: 8px 16px; color: #fff; outline: none; font-size: 0.85rem; }
      .ai-input:focus { border-color: var(--primary, #ff3e3e); }
      .ai-send { background: transparent; border: none; color: var(--primary, #ff3e3e); cursor: pointer; padding: 8px; border-radius: 50%; display: flex; align-items: center; justify-content: center; transition: background 0.2s; }
      .ai-send:hover { background: rgba(255, 62, 62, 0.1); }
      .ai-typing { display: flex; gap: 4px; padding: 12px 14px; background: rgba(255, 255, 255, 0.05); align-self: flex-start; border-radius: 12px; border-bottom-left-radius: 4px; }
      .ai-dot { width: 6px; height: 6px; background: var(--muted, #94a3b8); border-radius: 50%; animation: ai-bounce 1.4s infinite ease-in-out both; }
      .ai-dot:nth-child(1) { animation-delay: -0.32s; }
      .ai-dot:nth-child(2) { animation-delay: -0.16s; }
      @keyframes ai-bounce { 0%, 80%, 100% { transform: scale(0); } 40% { transform: scale(1); } }
    </style>
    <button class="ai-fab" id="aiFab" aria-label="Open Cognito AI">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"></path></svg>
    </button>
    <div class="ai-window" id="aiWindow">
      <div class="ai-header">
        <div class="ai-header-icon">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round" width="18" height="18"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path></svg>
        </div>
        <div>
          <div class="ai-header-title">Cognito AI</div>
          <div class="ai-header-status">● Threat Analyst Agent Online</div>
        </div>
      </div>
      <div class="ai-chat" id="aiChat">
        <div class="ai-msg ai-msg-bot">Operator identified. I am monitoring the telemetry stream. How can I assist your investigation?</div>
      </div>
      <form class="ai-input-area" id="aiForm">
        <input type="text" class="ai-input" id="aiInput" placeholder="Ask about risks, users, or alerts..." autocomplete="off">
        <button type="submit" class="ai-send">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" width="20" height="20"><line x1="22" y1="2" x2="11" y2="13"></line><polygon points="22 2 15 22 11 13 2 9 22 2"></polygon></svg>
        </button>
      </form>
    </div>
  `;
  document.body.appendChild(widget);

  const fab = document.getElementById("aiFab");
  const win = document.getElementById("aiWindow");
  const chat = document.getElementById("aiChat");
  const form = document.getElementById("aiForm");
  const input = document.getElementById("aiInput");

  fab.addEventListener("click", () => {
    win.classList.toggle("active");
    if (win.classList.contains("active")) input.focus();
  });

  form.addEventListener("submit", (e) => {
    e.preventDefault();
    const text = input.value.trim();
    if (!text) return;

    // Add user message
    const userMsg = document.createElement("div");
    userMsg.className = "ai-msg ai-msg-user";
    userMsg.textContent = text;
    chat.appendChild(userMsg);
    input.value = "";
    chat.scrollTop = chat.scrollHeight;

    // Show typing indicator
    const typing = document.createElement("div");
    typing.className = "ai-typing";
    typing.innerHTML = `<div class="ai-dot"></div><div class="ai-dot"></div><div class="ai-dot"></div>`;
    chat.appendChild(typing);
    chat.scrollTop = chat.scrollHeight;

    // Simulate AI response
    setTimeout(() => {
      typing.remove();
      const botMsg = document.createElement("div");
      botMsg.className = "ai-msg ai-msg-bot";
      
      const lower = text.toLowerCase();
      if (lower.includes("jonah") || lower.includes("wilder")) {
        botMsg.innerHTML = "<strong>Jonah Merritt Wilder</strong> currently has an anomaly score of 88 (High Risk). Recent telemetry shows off-hours access and abnormal lateral movement to the Customer Vault. <a href='#' style='color:var(--primary)'>View details</a>";
      } else if (lower.includes("contain") || lower.includes("block") || lower.includes("lock")) {
        botMsg.innerHTML = "Containment protocol initiated. Network isolation requested for the target node. Awaiting secondary approval from SOC lead.";
        // Trigger a fake event that the dashboard might pick up
        window.dispatchEvent(new CustomEvent("containment-update", { detail: { user_name: "Target User", threat_level: "High Risk" } }));
      } else if (lower.includes("engineering") || lower.includes("dev")) {
        botMsg.innerHTML = "Scanning engineering branch... I detect 2 suspicious spikes in code repository cloning activity. Recommended action: Enforce step-up MFA.";
      } else {
        botMsg.innerHTML = "Based on current ML models, the overall network posture is stable, but 6 events require manual review. I recommend checking the Alert Queue.";
      }

      chat.appendChild(botMsg);
      chat.scrollTop = chat.scrollHeight;
    }, 1200 + Math.random() * 800);
  });
}

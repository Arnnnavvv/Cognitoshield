const path = require("path");
const express = require("express");

const containmentService = require("./services/containmentService");
const dataService = require("./services/dataService");
const intelligenceService = require("./services/intelligenceService");
const { combineThreatSignals, predictThreat } = require("./services/mlService");
const realtimeService = require("./services/realtimeService");
const { getRiskSignals } = require("./services/threatService");

const authRoutes = require("./routes/authRoutes");
const userRoutes = require("./routes/userRoutes");
const activityRoutes = require("./routes/activityRoutes");
const alertRoutes = require("./routes/alertRoutes");
const detectRoutes = require("./routes/detectRoutes");
const intelligenceRoutes = require("./routes/intelligenceRoutes");

const app = express();
const PORT = Number(process.env.PORT || 3010);
const USE_MYSQL = String(process.env.USE_MYSQL || "true").toLowerCase() === "true";
const ML_CACHE_TTL_MS = 60 * 1000;
const LIVE_MONITOR_INTERVAL_MS = 20 * 1000;
let mlCache = {
  expiresAt: 0,
  results: null
};
const seenLiveFingerprints = new Set();

// middleware
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// static frontend
app.use(express.static(path.join(__dirname, "..", "client")));
app.use(
  "/vendor/chart.js",
  express.static(path.join(__dirname, "..", "node_modules", "chart.js", "dist"))
);

// health
app.get("/health", (req, res) => {
  res.json({
    status: "ok",
    mode: USE_MYSQL ? "mysql" : "demo-memory"
  });
});

// test route
app.get("/ml-open-test", (req, res) => {
  res.json({
    ok: true,
    route: "public test route works"
  });
});

function normalizeActivity(activity = {}) {
  return {
    id: activity.id || activity.event_id || null,
    user_id: activity.user_id || null,
    user_name: activity.user_name || activity.email || "Unknown User",
    email: activity.email || activity.sender_email || null,
    login_time: activity.login_time || activity.event_timestamp || new Date().toISOString(),
    file_accessed: activity.file_accessed || activity.content || activity.pc || "Unknown Resource",
    data_transfer: Number(activity.data_transfer || activity.email_size || 0),
    device: activity.device || activity.pc || "Unknown Device",
    attachment_count: Number(activity.attachment_count || 0),
    recipient_cc: activity.recipient_cc || "",
    recipient_bcc: activity.recipient_bcc || "",
    content: activity.content || ""
  };
}

async function scoreActivity(activity = {}) {
  const normalized = normalizeActivity(activity);
  const heuristic = getRiskSignals(normalized, []);

  let ml = null;
  try {
    ml = await predictThreat(normalized);
  } catch (error) {
    console.error("ML scoring unavailable, using heuristic fallback:", error.message);
  }

  const combined = ml
    ? combineThreatSignals(heuristic, ml, normalized)
    : {
        anomaly_score: heuristic.anomaly_score,
        threat_level: heuristic.threat_level,
        reasons: heuristic.reasons,
        heuristic: {
          anomaly_score: heuristic.anomaly_score,
          threat_level: heuristic.threat_level
        },
        ml: null
      };

  return {
    activity: normalized,
    ...combined
  };
}

function applyAutomaticContainment(activity, detection, source) {
  const blockRecord = containmentService.maybeAutoBlock(activity, detection, source);

  if (blockRecord) {
    realtimeService.broadcastContainment(blockRecord);
  }

  return blockRecord;
}

// public auto detect route
app.get("/ml-auto-detect", async (req, res) => {
  try {
    const forceRefresh = String(req.query.refresh || "").toLowerCase() === "true";
    const results = await getMlResults(forceRefresh);
    res.json(results);
  } catch (error) {
    console.error("ML auto detect failed:", error);
    res.status(500).json({
      error: "ML auto detect failed",
      details: String(error)
    });
  }
});

// manual auto run
app.get("/ml-auto-run", async (req, res) => {
  try {
    const activities = await dataService.getActivities();
    let alertsCreated = 0;

    for (const act of activities.slice(0, 5)) {
      const detection = await scoreActivity(act);

      if (detection.threat_level !== "Normal") {
        realtimeService.broadcastDetection({
          id: detection.activity.id || `auto-${Date.now()}-${alertsCreated}`,
          user_id: detection.activity.user_id,
          user_name: detection.activity.user_name,
          email: detection.activity.email,
          timestamp: detection.activity.login_time,
          anomaly_score: detection.anomaly_score,
          threat_level: detection.threat_level,
          reasons: detection.reasons,
          source: "ml-auto-run"
        });

        applyAutomaticContainment(detection.activity, detection, "ml-auto-run");

        alertsCreated++;
      }
    }

    intelligenceService.invalidate();

    res.json({
      ok: true,
      message: "ML auto run completed successfully",
      alertsCreated
    });
  } catch (error) {
    console.error("ML auto run failed:", error);
    res.status(500).json({
      error: "ML auto run failed",
      details: String(error)
    });
  }
});
// demo attack cross-origin endpoint
app.options("/api/demo-attack", (req, res) => {
  res.header("Access-Control-Allow-Origin", "*");
  res.header("Access-Control-Allow-Headers", "Content-Type");
  res.header("Access-Control-Allow-Methods", "POST, OPTIONS");
  res.sendStatus(200);
});
app.post("/api/demo-attack", (req, res) => {
  res.header("Access-Control-Allow-Origin", "*");
  try {
    const payload = req.body;
    realtimeService.broadcastDetection(payload);
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// default route
app.get("/", (req, res) => {
  res.sendFile(path.join(__dirname, "..", "client", "index.html"));
});

// app routes
app.use(authRoutes);
app.use(userRoutes);
app.use(activityRoutes);
app.use(alertRoutes);
app.use(detectRoutes);
app.use(intelligenceRoutes);

// start server
async function startServer() {
  try {
    await dataService.init({ useMySQL: USE_MYSQL });

    app.listen(PORT, () => {
      console.log(`🚀 CognitoShield running at http://localhost:${PORT}`);
      console.log("✅ Running in MYSQL MODE");
    });

    startLiveAttackMonitor();
  } catch (error) {
    console.error("❌ Failed to start:", error.message);
    process.exit(1);
  }
}

startServer();

async function getMlResults(forceRefresh = false) {
  const now = Date.now();

  if (!forceRefresh && mlCache.results && mlCache.expiresAt > now) {
    return mlCache.results;
  }

  const activities = await dataService.getActivities();
  const sampledActivities = activities.slice(0, 5);

  const results = await Promise.all(
    sampledActivities.map(async (act) => {
      const detection = await scoreActivity(act);

      return {
        id: detection.activity.id,
        user: detection.activity.user_name || detection.activity.email || "Unknown User",
        score: detection.anomaly_score,
        threat: detection.threat_level,
        reasons: detection.reasons,
        heuristic_score: detection.heuristic?.anomaly_score ?? null,
        ml_score: detection.ml?.score ?? null
      };
    })
  );

  mlCache = {
    expiresAt: now + ML_CACHE_TTL_MS,
    results
  };

  return results;
}

function rememberLiveFingerprint(fingerprint) {
  seenLiveFingerprints.add(fingerprint);

  if (seenLiveFingerprints.size > 200) {
    const oldestFingerprint = seenLiveFingerprints.values().next().value;
    if (oldestFingerprint) {
      seenLiveFingerprints.delete(oldestFingerprint);
    }
  }
}

async function runLiveAttackPass() {
  try {
    const activities = await dataService.getActivities();

    for (const activity of activities.slice(0, 6)) {
      const fingerprint = `${activity.id || activity.user_id}-${activity.login_time}`;

      if (seenLiveFingerprints.has(fingerprint)) {
        continue;
      }

      rememberLiveFingerprint(fingerprint);
      const detection = await scoreActivity(activity);

      if (detection.threat_level === "Normal") {
        continue;
      }

      realtimeService.broadcastDetection({
        id: detection.activity.id || `monitor-${Date.now()}`,
        user_id: detection.activity.user_id,
        user_name: detection.activity.user_name,
        email: detection.activity.email,
        timestamp: detection.activity.login_time,
        anomaly_score: detection.anomaly_score,
        threat_level: detection.threat_level,
        reasons: detection.reasons,
        source: "live-monitor"
      });

      applyAutomaticContainment(detection.activity, detection, "live-monitor");
    }

    intelligenceService.invalidate();
  } catch (error) {
    console.error("Live monitor pass failed:", error.message);
  }
}

function startLiveAttackMonitor() {
  runLiveAttackPass();
  setInterval(runLiveAttackPass, LIVE_MONITOR_INTERVAL_MS);
}

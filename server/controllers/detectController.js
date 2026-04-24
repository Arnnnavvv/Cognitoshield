const containmentService = require("../services/containmentService");
const dataService = require("../services/dataService");
const intelligenceService = require("../services/intelligenceService");
const { combineThreatSignals, predictThreat } = require("../services/mlService");
const realtimeService = require("../services/realtimeService");
const { verifyToken } = require("../services/securityService");
const MANUAL_DETECT_ML_TIMEOUT_MS = 1200;

function isValidActivity(body = {}) {
  const hasRequiredIdentity = body.user_id || body.email || body.user_name;
  const hasTime = body.login_time || body.event_timestamp;
  const hasTarget = body.file_accessed || body.content || body.pc;
  const hasDevice = body.device || body.pc;

  return Boolean(hasRequiredIdentity && hasTime && hasTarget && hasDevice) &&
    Number.isFinite(Number(body.data_transfer || body.email_size || 0));
}

function normalizeActivity(body = {}) {
  return {
    id: body.id || body.event_id || null,
    user_id: body.user_id || null,
    user_name: body.user_name || body.email || "Unknown User",
    email: body.email || body.sender_email || null,
    login_time: body.login_time || body.event_timestamp || new Date().toISOString(),
    file_accessed: body.file_accessed || body.content || body.pc || "Unknown Resource",
    data_transfer: Number(body.data_transfer || body.email_size || 0),
    device: body.device || body.pc || "Unknown Device",
    attachment_count: Number(body.attachment_count || 0),
    recipient_cc: body.recipient_cc || "",
    recipient_bcc: body.recipient_bcc || "",
    content: body.content || ""
  };
}

function readStreamToken(req) {
  const queryToken = String(req.query.token || "").trim();
  if (queryToken && verifyToken(queryToken)) {
    return queryToken;
  }

  const authorization = req.headers.authorization || "";
  if (authorization.startsWith("Bearer ")) {
    const bearerToken = authorization.slice(7);
    if (verifyToken(bearerToken)) {
      return bearerToken;
    }
  }

  return null;
}

function shouldBroadcast(result = {}) {
  return result.threat_level === "Suspicious" || result.threat_level === "High Risk";
}

function buildRealtimePayload(activity, result, source) {
  return {
    id: activity.id || `live-${Date.now()}`,
    user_id: activity.user_id,
    user_name: activity.user_name,
    email: activity.email,
    timestamp: activity.login_time,
    anomaly_score: result.anomaly_score,
    threat_level: result.threat_level,
    reasons: result.reasons || [],
    source
  };
}

function applyAutomaticContainment(activity, result, source) {
  const blockRecord = containmentService.maybeAutoBlock(activity, result, source);

  if (blockRecord) {
    realtimeService.broadcastContainment(blockRecord);
  }

  return blockRecord;
}

function withTimeout(promise, timeoutMs, message) {
  let timer = null;

  return Promise.race([
    promise.finally(() => {
      if (timer) {
        clearTimeout(timer);
      }
    }),
    new Promise((_, reject) => {
      timer = setTimeout(() => reject(new Error(message)), timeoutMs);
    })
  ]);
}

async function detectThreat(req, res) {
  if (!isValidActivity(req.body)) {
    return res.status(400).json({
      message: "user_id/email, login_time, file_accessed, data_transfer, and device are required."
    });
  }

  const activity = normalizeActivity(req.body);

  try {
    const heuristicPromise = dataService.detectThreat(activity);
    const heuristicResult = await heuristicPromise;
    let mlResult = null;

    try {
      mlResult = await withTimeout(
        predictThreat(activity),
        MANUAL_DETECT_ML_TIMEOUT_MS,
        "ML detection timed out"
      );
    } catch (mlError) {
      console.error("ML prediction failed, using heuristic fallback:", mlError.message);
    }

    const finalResult = mlResult
      ? combineThreatSignals(heuristicResult, mlResult, activity)
      : {
          ...heuristicResult,
          ml: null,
          heuristic: {
            anomaly_score: heuristicResult.anomaly_score,
            threat_level: heuristicResult.threat_level
          }
        };

    const responsePayload = {
      message: mlResult ? "Threat detection completed." : "Threat detection completed with fast heuristic response.",
      activity_id: heuristicResult.activity_id,
      ...finalResult
    };

    const blockRecord = applyAutomaticContainment(activity, responsePayload, "manual-detect");
    intelligenceService.invalidate();

    if (blockRecord) {
      responsePayload.blocked = true;
      responsePayload.block_record = blockRecord;
    }

    if (shouldBroadcast(responsePayload)) {
      realtimeService.broadcastDetection(
        buildRealtimePayload(activity, responsePayload, "manual-detect")
      );
    }

    return res.status(201).json(responsePayload);
  } catch (error) {
    return res.status(error.message === "User not found" ? 404 : 500).json({
      message: error.message === "User not found" ? error.message : "Threat detection failed.",
      error: error.message
    });
  }
}

async function mlDetect(req, res) {
  const activity = normalizeActivity(req.body || {});

  try {
    const mlResult = await predictThreat(activity);
    const heuristicResult = await dataService.detectThreat(activity);
    const finalResult = combineThreatSignals(heuristicResult, mlResult, activity);
    const blockRecord = applyAutomaticContainment(activity, finalResult, "ml-detect");
    intelligenceService.invalidate();

    if (shouldBroadcast(finalResult)) {
      realtimeService.broadcastDetection(buildRealtimePayload(activity, finalResult, "ml-detect"));
    }

    return res.status(200).json({
      message: "ML prediction completed.",
      ...finalResult,
      blocked: Boolean(blockRecord),
      block_record: blockRecord
    });
  } catch (error) {
    const heuristicResult = await dataService.detectThreat(activity);
    intelligenceService.invalidate();

    return res.status(200).json({
      message: "ML runtime unavailable. Returned heuristic-only detection.",
      anomaly_score: heuristicResult.anomaly_score,
      threat_level: heuristicResult.threat_level,
      reasons: heuristicResult.reasons,
      heuristic: {
        anomaly_score: heuristicResult.anomaly_score,
        threat_level: heuristicResult.threat_level
      },
      ml: null,
      degraded: true,
      error: error.message
    });
  }
}

function streamDetections(req, res) {
  const token = readStreamToken(req);

  if (!token) {
    return res.status(401).json({
      message: "A valid session token is required for realtime detection."
    });
  }

  return realtimeService.subscribe(res);
}

module.exports = {
  detectThreat,
  mlDetect,
  streamDetections
};

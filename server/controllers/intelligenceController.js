const containmentService = require("../services/containmentService");
const intelligenceService = require("../services/intelligenceService");
const realtimeService = require("../services/realtimeService");

async function getLiveAttacks(req, res) {
  try {
    const limit = Number(req.query.limit || 10);
    const attacks = await intelligenceService.getLiveAttacks(limit);
    return res.json(attacks);
  } catch (error) {
    return res.status(500).json({
      message: "Unable to load live attacks.",
      error: error.message
    });
  }
}

async function getRiskHeatmap(req, res) {
  try {
    const heatmap = await intelligenceService.getRiskHeatmap();
    return res.json(heatmap);
  } catch (error) {
    return res.status(500).json({
      message: "Unable to build the risk heatmap.",
      error: error.message
    });
  }
}

async function getNextRiskPredictions(req, res) {
  try {
    const limit = Number(req.query.limit || 6);
    const predictions = await intelligenceService.getNextRiskPredictions(limit);
    return res.json(predictions);
  } catch (error) {
    return res.status(500).json({
      message: "Unable to calculate next-risk predictions.",
      error: error.message
    });
  }
}

async function getBlockedUsers(req, res) {
  try {
    const limit = Number(req.query.limit || 20);
    const blockedUsers = await intelligenceService.getBlockedUsers(limit);
    return res.json(blockedUsers);
  } catch (error) {
    return res.status(500).json({
      message: "Unable to load blocked users.",
      error: error.message
    });
  }
}

function autoBlockUser(req, res) {
  const subject = {
    user_id: req.body.user_id ?? null,
    user_name: req.body.user_name || req.body.email || "Unknown User",
    email: req.body.email || null
  };

  const record = containmentService.blockUser(subject, {
    mode: req.body.mode || "manual",
    source: req.body.source || "alert-console",
    anomaly_score: Number(req.body.anomaly_score || 0),
    reason: req.body.reason || "Analyst initiated containment"
  });

  if (!record) {
    return res.status(400).json({
      message: "user_id, email, or user_name is required to block a user."
    });
  }

  intelligenceService.invalidate();
  realtimeService.broadcastContainment(record);

  return res.status(201).json({
    message: `${record.user_name} has been blocked.`,
    ...record
  });
}

module.exports = {
  getLiveAttacks,
  getRiskHeatmap,
  getNextRiskPredictions,
  getBlockedUsers,
  autoBlockUser
};

const path = require("path");
const { execFile } = require("child_process");
const { getThreatLevel } = require("./threatService");

function isOffHours(dateValue) {
  const date = new Date(dateValue);
  const hour = date.getHours();
  return hour < 6 || hour >= 22;
}

function countRecipients(value) {
  if (!value) {
    return 0;
  }

  return String(value)
    .split(";")
    .map((item) => item.trim())
    .filter(Boolean).length;
}

function buildMlPayload(activity = {}) {
  const totalEmails = Math.max(1, Number(activity.total_emails || 1));
  const totalAttachments = Math.max(0, Number(activity.attachment_count || activity.total_attachments || 0));
  const totalEmailSize = Math.max(0, Number(activity.email_size || activity.data_transfer || activity.total_email_size || 0));
  const avgEmailSize = Number(activity.avg_email_size || totalEmailSize / totalEmails || 0);
  const offHoursEmails = isOffHours(activity.login_time || activity.event_timestamp || new Date().toISOString()) ? 1 : 0;
  const ccEmails = countRecipients(activity.recipient_cc);
  const bccEmails = countRecipients(activity.recipient_bcc);
  const contentLength = activity.content ? String(activity.content).length : 0;
  const emailsWithAttachments = totalAttachments > 0 ? 1 : 0;
  const activeDays = Math.max(1, Number(activity.active_days || 1));

  return {
    openness: Number(activity.openness || 0),
    conscientiousness: Number(activity.conscientiousness || 0),
    extroversion: Number(activity.extroversion || 0),
    agreeableness: Number(activity.agreeableness || 0),
    neuroticism: Number(activity.neuroticism || 0),
    total_emails: totalEmails,
    total_attachments: totalAttachments,
    total_email_size: totalEmailSize,
    avg_email_size: avgEmailSize,
    unique_pcs: Math.max(1, Number(activity.unique_pcs || 1)),
    off_hours_emails: offHoursEmails,
    emails_with_attachments: emailsWithAttachments,
    cc_emails: ccEmails,
    bcc_emails: bccEmails,
    avg_content_length: Number(activity.avg_content_length || contentLength),
    active_days: activeDays,
    off_hours_ratio: offHoursEmails / totalEmails,
    attachment_ratio: emailsWithAttachments / totalEmails,
    bcc_ratio: bccEmails / totalEmails,
    cc_ratio: ccEmails / totalEmails,
    emails_per_day: totalEmails / activeDays
  };
}

function runMlPrediction(payload) {
  const scriptPath = path.join(__dirname, "..", "..", "ml", "predict.py");

  return new Promise((resolve, reject) => {
    execFile("python", [scriptPath, JSON.stringify(payload)], (error, stdout, stderr) => {
      if (error) {
        return reject(new Error(stderr || error.message));
      }

      try {
        resolve(JSON.parse(stdout));
      } catch (parseError) {
        reject(new Error(`Invalid ML output: ${stdout}`));
      }
    });
  });
}

async function predictThreat(activity = {}) {
  const payload = buildMlPayload(activity);
  const prediction = await runMlPrediction(payload);

  return {
    ...prediction,
    features: payload
  };
}

function clampScore(value) {
  return Math.max(0, Math.min(100, Math.round(Number(value) || 0)));
}

function combineThreatSignals(heuristic = {}, prediction = {}, activity = {}) {
  const heuristicScore = clampScore(heuristic.anomaly_score);
  const mlScore = clampScore(prediction.score);
  const probabilities = prediction.probabilities || {};
  const anomalyThreshold = Number(prediction.anomaly_threshold || 0);
  const anomalyValue = Number(prediction.anomaly_score || 0);
  const anomalyDelta = Math.max(0, anomalyValue - anomalyThreshold);
  const anomalyBoost = Math.min(10, Math.round(anomalyDelta * 18));
  const probabilityBoost = probabilities.high_risk >= 0.65 ? 6 : probabilities.high_risk >= 0.5 ? 3 : 0;

  const combinedScore = clampScore(
    (heuristicScore * 0.58) + (mlScore * 0.42) + anomalyBoost + probabilityBoost
  );

  const reasons = [];

  for (const reason of heuristic.reasons || []) {
    if (!reasons.includes(reason)) {
      reasons.push(reason);
    }
  }

  if (probabilities.high_risk >= 0.55) {
    reasons.push("ML ensemble detected strong high-risk behavior");
  } else if ((probabilities.suspicious || 0) + (probabilities.high_risk || 0) >= 0.5) {
    reasons.push("ML ensemble detected elevated behavioral drift");
  }

  if (anomalyDelta > 0.03) {
    reasons.push("Isolation forest detected an anomalous activity pattern");
  }

  if (!reasons.length && activity.device) {
    reasons.push(`Behavior scored from device ${activity.device}`);
  }

  return {
    anomaly_score: combinedScore,
    threat_level: getThreatLevel(combinedScore),
    reasons,
    heuristic: {
      anomaly_score: heuristicScore,
      threat_level: heuristic.threat_level || getThreatLevel(heuristicScore)
    },
    ml: {
      score: mlScore,
      threat: prediction.threat || getThreatLevel(mlScore),
      probabilities: probabilities,
      anomaly_score: anomalyValue,
      anomaly_threshold: anomalyThreshold
    }
  };
}

module.exports = {
  buildMlPayload,
  predictThreat,
  combineThreatSignals
};

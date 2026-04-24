function clampScore(score) {
  return Math.max(0, Math.min(100, Math.round(score)));
}

function getThreatLevel(score) {
  if (score <= 30) {
    return "Normal";
  }

  if (score <= 70) {
    return "Suspicious";
  }

  return "High Risk";
}

function isUnusualLoginHour(dateValue) {
  const hour = new Date(dateValue).getHours();
  return hour < 6 || hour >= 22;
}

function getRiskSignals(activity = {}, knownDevices = []) {
  const signals = [];
  let score = 8;

  if (isUnusualLoginHour(activity.login_time)) {
    score += 24;
    signals.push("Unusual login time");
  }

  const dataTransfer = Number(activity.data_transfer || 0);

  if (dataTransfer >= 5000) {
    score += 42;
    signals.push("Massive data transfer");
  } else if (dataTransfer >= 1000) {
    score += 28;
    signals.push("Large data transfer");
  } else if (dataTransfer >= 350) {
    score += 12;
    signals.push("Elevated data transfer");
  }

  const knownDeviceSet = new Set((knownDevices || []).map((item) => item.toLowerCase()));
  const currentDevice = String(activity.device || "").toLowerCase();

  if (currentDevice && !knownDeviceSet.has(currentDevice)) {
    score += 35;
    signals.push("Unknown device");
  }

  const accessedFile = String(activity.file_accessed || "").toLowerCase();

  if (/(finance|source|hr|customer|vault|payroll|roadmap|admin)/.test(accessedFile)) {
    score += 12;
    signals.push("Sensitive file access");
  }

  if (/(usb|external|personal)/.test(currentDevice)) {
    score += 10;
    signals.push("Removable or personal device");
  }

  return {
    anomaly_score: clampScore(score),
    threat_level: getThreatLevel(score),
    reasons: signals
  };
}

module.exports = {
  getThreatLevel,
  getRiskSignals
};

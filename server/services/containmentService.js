class ContainmentService {
  constructor() {
    this.blockedUsers = new Map();
    this.autoBlockThreshold = 85;
  }

  buildKey(subject = {}) {
    if (subject.user_id != null && subject.user_id !== "") {
      return `id:${subject.user_id}`;
    }

    if (subject.email) {
      return `email:${String(subject.email).trim().toLowerCase()}`;
    }

    if (subject.user_name) {
      return `name:${String(subject.user_name).trim().toLowerCase()}`;
    }

    return null;
  }

  getRecord(subject = {}) {
    const directKey = this.buildKey(subject);

    if (directKey && this.blockedUsers.has(directKey)) {
      return this.blockedUsers.get(directKey);
    }

    if (subject.user_id != null && this.blockedUsers.has(`id:${subject.user_id}`)) {
      return this.blockedUsers.get(`id:${subject.user_id}`);
    }

    if (subject.email) {
      const emailKey = `email:${String(subject.email).trim().toLowerCase()}`;
      if (this.blockedUsers.has(emailKey)) {
        return this.blockedUsers.get(emailKey);
      }
    }

    if (subject.user_name) {
      const nameKey = `name:${String(subject.user_name).trim().toLowerCase()}`;
      if (this.blockedUsers.has(nameKey)) {
        return this.blockedUsers.get(nameKey);
      }
    }

    return null;
  }

  isBlocked(subject = {}) {
    return Boolean(this.getRecord(subject));
  }

  blockUser(subject = {}, options = {}) {
    const key = this.buildKey(subject);

    if (!key) {
      return null;
    }

    const existing = this.getRecord(subject);
    const timestamp = new Date().toISOString();
    const record = {
      key,
      user_id: subject.user_id ?? existing?.user_id ?? null,
      user_name: subject.user_name || subject.email || existing?.user_name || "Unknown User",
      email: subject.email || existing?.email || null,
      blocked: true,
      blocked_at: existing?.blocked_at || timestamp,
      last_seen_at: timestamp,
      reason: options.reason || existing?.reason || "High-risk activity detected",
      mode: options.mode || existing?.mode || "automatic",
      source: options.source || existing?.source || "detection-engine",
      anomaly_score: Number(options.anomaly_score ?? existing?.anomaly_score ?? 0),
      event_count: Number(existing?.event_count || 0) + 1
    };

    this.blockedUsers.set(key, record);

    if (record.user_id != null) {
      this.blockedUsers.set(`id:${record.user_id}`, record);
    }

    if (record.email) {
      this.blockedUsers.set(`email:${String(record.email).trim().toLowerCase()}`, record);
    }

    if (record.user_name) {
      this.blockedUsers.set(`name:${String(record.user_name).trim().toLowerCase()}`, record);
    }

    return record;
  }

  maybeAutoBlock(subject = {}, detection = {}, source = "live-monitor") {
    if (detection.threat_level !== "High Risk") {
      return null;
    }

    if (Number(detection.anomaly_score || 0) < this.autoBlockThreshold) {
      return null;
    }

    const reasons = Array.isArray(detection.reasons) && detection.reasons.length
      ? detection.reasons.join(", ")
      : "High-risk behavior exceeded the containment threshold";

    return this.blockUser(subject, {
      mode: "automatic",
      source,
      anomaly_score: detection.anomaly_score,
      reason: reasons
    });
  }

  getBlockedUsers(limit = 25) {
    const uniqueRecords = [...new Map(
      [...this.blockedUsers.values()].map((record) => [record.key, record])
    ).values()];

    return uniqueRecords
      .sort((left, right) => new Date(right.last_seen_at) - new Date(left.last_seen_at))
      .slice(0, Math.max(0, Number(limit) || 0));
  }
}

module.exports = new ContainmentService();

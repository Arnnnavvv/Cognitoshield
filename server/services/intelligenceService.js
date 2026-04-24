const dataService = require("./dataService");
const containmentService = require("./containmentService");
const { getThreatLevel } = require("./threatService");

const HEATMAP_DAY_LABELS = [
  "Sunday",
  "Monday",
  "Tuesday",
  "Wednesday",
  "Thursday",
  "Friday",
  "Saturday"
];
const HOUR_BUCKETS = [
  { label: "00-03", start: 0, end: 3 },
  { label: "04-07", start: 4, end: 7 },
  { label: "08-11", start: 8, end: 11 },
  { label: "12-15", start: 12, end: 15 },
  { label: "16-19", start: 16, end: 19 },
  { label: "20-23", start: 20, end: 23 }
];

class IntelligenceService {
  constructor() {
    this.cacheTtlMs = 20 * 1000;
    this.snapshotCache = {
      expiresAt: 0,
      data: null
    };
  }

  async getSnapshot(forceRefresh = false) {
    const now = Date.now();

    if (!forceRefresh && this.snapshotCache.data && this.snapshotCache.expiresAt > now) {
      return this.snapshotCache.data;
    }

    const [activities, alerts] = await Promise.all([
      dataService.getActivities(),
      dataService.getAlerts()
    ]);

    const snapshot = {
      generated_at: new Date().toISOString(),
      activities: Array.isArray(activities) ? activities.slice(0, 100) : [],
      alerts: Array.isArray(alerts) ? alerts.slice(0, 100) : [],
      blocked_users: containmentService.getBlockedUsers(25)
    };

    this.snapshotCache = {
      expiresAt: now + this.cacheTtlMs,
      data: snapshot
    };

    return snapshot;
  }

  invalidate() {
    this.snapshotCache = {
      expiresAt: 0,
      data: null
    };
  }

  deriveScore(record = {}) {
    if (record.anomaly_score != null && !Number.isNaN(Number(record.anomaly_score))) {
      return Number(record.anomaly_score);
    }

    if (record.threat_level === "High Risk") {
      return 85;
    }

    if (record.threat_level === "Suspicious") {
      return 60;
    }

    return 20;
  }

  buildUserProfiles(snapshot) {
    const profiles = new Map();

    for (const activity of snapshot.activities) {
      const key = this.userKey(activity);

      if (!profiles.has(key)) {
        profiles.set(key, {
          user_id: activity.user_id ?? null,
          user_name: activity.user_name || activity.email || "Unknown User",
          email: activity.email || null,
          activity_count: 0,
          risky_event_count: 0,
          high_risk_count: 0,
          off_hours_count: 0,
          unique_devices: new Set(),
          total_score: 0,
          max_score: 0,
          recent_files: new Set(),
          latest_seen_at: activity.login_time || new Date().toISOString()
        });
      }

      const profile = profiles.get(key);
      const score = this.deriveScore(activity);

      profile.activity_count += 1;
      profile.total_score += score;
      profile.max_score = Math.max(profile.max_score, score);
      profile.latest_seen_at = this.pickLatest(profile.latest_seen_at, activity.login_time);
      profile.unique_devices.add(activity.device || "Unknown Device");
      profile.recent_files.add(activity.file_accessed || "Unknown Resource");

      if (activity.threat_level === "Suspicious" || activity.threat_level === "High Risk") {
        profile.risky_event_count += 1;
      }

      if (activity.threat_level === "High Risk") {
        profile.high_risk_count += 1;
      }

      const hour = new Date(activity.login_time || Date.now()).getHours();
      if (hour < 6 || hour >= 22) {
        profile.off_hours_count += 1;
      }
    }

    for (const alert of snapshot.alerts) {
      const key = this.userKey(alert);

      if (!profiles.has(key)) {
        profiles.set(key, {
          user_id: alert.user_id ?? null,
          user_name: alert.user_name || alert.email || "Unknown User",
          email: alert.email || null,
          activity_count: 0,
          risky_event_count: 0,
          high_risk_count: 0,
          off_hours_count: 0,
          unique_devices: new Set(),
          total_score: 0,
          max_score: 0,
          recent_files: new Set(),
          latest_seen_at: alert.timestamp || new Date().toISOString()
        });
      }

      const profile = profiles.get(key);
      const score = this.deriveScore(alert);

      profile.total_score += score;
      profile.max_score = Math.max(profile.max_score, score);
      profile.risky_event_count += 1;
      if (alert.threat_level === "High Risk") {
        profile.high_risk_count += 1;
      }
      profile.latest_seen_at = this.pickLatest(profile.latest_seen_at, alert.timestamp);
    }

    return [...profiles.values()].map((profile) => {
      const blockedRecord = containmentService.getRecord(profile);
      const averageScore = profile.activity_count
        ? Math.round(profile.total_score / profile.activity_count)
        : Math.round(profile.total_score / Math.max(profile.risky_event_count, 1));

      return {
        user_id: profile.user_id,
        user_name: profile.user_name,
        email: profile.email,
        activity_count: profile.activity_count,
        risky_event_count: profile.risky_event_count,
        high_risk_count: profile.high_risk_count,
        off_hours_count: profile.off_hours_count,
        device_count: profile.unique_devices.size,
        average_score: averageScore,
        max_score: profile.max_score,
        predicted_score: this.buildPredictedScore(profile, blockedRecord),
        latest_seen_at: profile.latest_seen_at,
        blocked: Boolean(blockedRecord),
        blocked_record: blockedRecord,
        recent_files: [...profile.recent_files].slice(0, 3)
      };
    });
  }

  buildPredictedScore(profile, blockedRecord) {
    const baseline = profile.activity_count ? profile.total_score / profile.activity_count : profile.max_score;
    const weighted = (
      (baseline * 0.45) +
      (profile.high_risk_count * 14) +
      (profile.risky_event_count * 6) +
      (profile.off_hours_count * 8) +
      (profile.unique_devices.size > 1 ? 12 : 0) +
      (blockedRecord ? 14 : 0)
    );

    return Math.max(0, Math.min(99, Math.round(weighted)));
  }

  async getNextRiskPredictions(limit = 6) {
    const snapshot = await this.getSnapshot();
    return this.buildUserProfiles(snapshot)
      .map((profile) => ({
        ...profile,
        threat_level: getThreatLevel(profile.predicted_score),
        reasons: this.buildPredictionReasons(profile)
      }))
      .sort((left, right) => right.predicted_score - left.predicted_score)
      .slice(0, Math.max(0, Number(limit) || 0));
  }

  buildPredictionReasons(profile) {
    const reasons = [];

    if (profile.high_risk_count > 0) {
      reasons.push(`${profile.high_risk_count} recent high-risk detections`);
    }

    if (profile.off_hours_count > 0) {
      reasons.push(`${profile.off_hours_count} off-hours events`);
    }

    if (profile.device_count > 1) {
      reasons.push(`activity across ${profile.device_count} devices`);
    }

    if (profile.recent_files.length > 0) {
      reasons.push(`recent access to ${profile.recent_files[0]}`);
    }

    if (profile.blocked) {
      reasons.push("already auto-blocked by containment");
    }

    return reasons.slice(0, 3);
  }

  async getRiskHeatmap() {
    const rows = await dataService.getRiskHeatmap();
    const cells = HEATMAP_DAY_LABELS.flatMap((day, dayIndex) =>
      HOUR_BUCKETS.map((bucket, bucketIndex) => ({
        day,
        day_index: dayIndex,
        bucket: bucket.label,
        bucket_index: bucketIndex,
        total_events: 0,
        high_risk_events: 0
      }))
    );

    const cellMap = new Map(
      cells.map((cell) => [`${cell.day}-${cell.bucket_index}`, cell])
    );

    for (const row of rows) {
      const normalizedDay = String(row.day || "").trim();
      const bucketHour = Number(row.hour_block || 0);
      const bucketIndex = HOUR_BUCKETS.findIndex((bucket) => bucket.start === bucketHour);

      if (!normalizedDay || bucketIndex === -1) {
        continue;
      }

      const cell = cellMap.get(`${normalizedDay}-${bucketIndex}`);
      if (!cell) {
        continue;
      }

      cell.total_events = Number(row.total_events || 0);
      cell.high_risk_events = Number(row.high_risk_events || 0);
    }

    const maxHighRisk = cells.reduce(
      (maximum, cell) => Math.max(maximum, cell.high_risk_events),
      0
    );
    const maxTotal = cells.reduce(
      (maximum, cell) => Math.max(maximum, cell.total_events),
      0
    );

    return {
      generated_at: new Date().toISOString(),
      rows: HEATMAP_DAY_LABELS,
      columns: HOUR_BUCKETS.map((bucket) => bucket.label),
      cells: cells.map((cell) => {
        const highRiskIntensity = maxHighRisk
          ? cell.high_risk_events / maxHighRisk
          : 0;
        const totalEventIntensity = maxTotal
          ? cell.total_events / maxTotal
          : 0;

        return {
          ...cell,
          intensity: Number(Math.max(highRiskIntensity, totalEventIntensity * 0.35).toFixed(3)),
          threat_level: cell.high_risk_events > 0
            ? "High Risk"
            : cell.total_events > 0
              ? "Suspicious"
              : "Normal"
        };
      })
    };
  }

  async getLiveAttacks(limit = 10) {
    const snapshot = await this.getSnapshot();

    return snapshot.alerts
      .filter((alert) => alert.threat_level === "Suspicious" || alert.threat_level === "High Risk")
      .map((alert) => {
        const blockedRecord = containmentService.getRecord(alert);
        return {
          id: alert.id,
          user_id: alert.user_id,
          user_name: alert.user_name || alert.email || "Unknown User",
          email: alert.email || null,
          timestamp: alert.timestamp || alert.login_time || new Date().toISOString(),
          anomaly_score: this.deriveScore(alert),
          threat_level: alert.threat_level || "Suspicious",
          source: alert.source || "alerts-feed",
          blocked: Boolean(blockedRecord),
          blocked_record: blockedRecord,
          reasons: Array.isArray(alert.reasons) ? alert.reasons : []
        };
      })
      .sort((left, right) => new Date(right.timestamp) - new Date(left.timestamp))
      .slice(0, Math.max(0, Number(limit) || 0));
  }

  async getBlockedUsers(limit = 20) {
    await this.getSnapshot();
    return containmentService.getBlockedUsers(limit);
  }

  userKey(record = {}) {
    if (record.user_id != null && record.user_id !== "") {
      return `id:${record.user_id}`;
    }

    if (record.email) {
      return `email:${String(record.email).trim().toLowerCase()}`;
    }

    return `name:${String(record.user_name || "unknown").trim().toLowerCase()}`;
  }

  pickLatest(firstValue, secondValue) {
    return new Date(firstValue) > new Date(secondValue) ? firstValue : secondValue;
  }
}

module.exports = new IntelligenceService();

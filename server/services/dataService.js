const { seedUsers, seedActivities } = require("../data/seedData");
const containmentService = require("./containmentService");
const { getRiskSignals } = require("./threatService");
const realtimeService = require("./realtimeService");

class DataService {
  constructor() {
    this.useMysql = String(process.env.USE_MYSQL || "").toLowerCase() === "true";
    this.pool = null;
    this.eventsTable = "email_events_100";
  }

  async init(options = {}) {
    if (typeof options.useMySQL === "boolean") {
      this.useMysql = options.useMySQL;
    }

    if (!this.useMysql) return;

    try {
      await this.initMysql();
    } catch (err) {
      console.warn("⚠️ MySQL not available, falling back to demo data.");
      this.useMysql = false;
      this.pool = null;
    }
  }

  async initMysql() {
    const mysql = require("mysql2/promise");

    this.pool = mysql.createPool({
      host: process.env.MYSQL_HOST || "localhost",
      port: Number(process.env.MYSQL_PORT || 3306),
      user: process.env.MYSQL_USER || "root",
      password: process.env.MYSQL_PASSWORD || "root123#",
      database: process.env.MYSQL_DATABASE || "cognitoshield",
      waitForConnections: true,
      connectionLimit: 10
    });

    await this.pool.query("SELECT 1");
    console.log("✅ MySQL Connected");
    console.log(`✅ Using table: ${this.eventsTable}`);
  }

  // LOGIN USING DATASET EMAIL
  async login(email, password) {
    if (this.useMysql && this.pool) {
      const cleanedEmail = String(email || "").trim().toLowerCase();
      const cleanedPassword = String(password || "").trim();

      const [rows] = await this.pool.query(
        `
        SELECT DISTINCT
          user_id AS id,
          sender_email AS email
        FROM ${this.eventsTable}
        WHERE LOWER(TRIM(sender_email)) = ?
        LIMIT 1
        `,
        [cleanedEmail]
      );

      const user = rows[0];

      if (!user) {
        return null;
      }

      if (cleanedPassword !== "123456") {
        return null;
      }

      return {
        id: user.id,
        name: user.email,
        email: user.email
      };
    }

    const cleanedEmail = String(email || "").trim().toLowerCase();
    const cleanedPassword = String(password || "").trim();

    // Check if password matches demo credentials
    if (cleanedPassword !== "Shield@2026" && cleanedPassword !== "123456") {
      return null;
    }

    // Try to find user in seed data first
    const user = seedUsers.find(
      (u) => u.email.toLowerCase() === cleanedEmail
    );

    if (user) {
      return {
        id: user.id,
        name: user.name,
        email: user.email
      };
    }

    // In demo mode, allow any email with valid demo password
    return {
      id: Date.now(),
      name: cleanedEmail.split("@")[0].replace(/\./g, " "),
      email: cleanedEmail
    };
  }

  // USERS
  async getUsers() {
    if (this.useMysql && this.pool) {
      const [rows] = await this.pool.query(`
        SELECT DISTINCT
          user_id AS id,
          sender_email AS email
        FROM ${this.eventsTable}
        WHERE sender_email IS NOT NULL
          AND TRIM(sender_email) <> ''
        LIMIT 100
      `);

      return rows.map((u) => {
        const blockedRecord = containmentService.getRecord({ user_id: u.id, email: u.email });
        return {
          id: u.id,
          name: u.email,
          email: u.email,
          blocked: Boolean(blockedRecord),
          blocked_record: blockedRecord
        };
      });
    }

    return seedUsers.map((u) => {
      const blockedRecord = containmentService.getRecord({ user_id: u.id, email: u.email });
      return {
        id: u.id,
        name: u.name,
        email: u.email,
        blocked: Boolean(blockedRecord),
        blocked_record: blockedRecord
      };
    });
  }

  // ACTIVITIES
  async getActivities(filters = {}) {
    const search = String(filters.search || "").trim().toLowerCase();
    const device = String(filters.device || "").trim().toLowerCase();

    if (this.useMysql && this.pool) {
      const conditions = [];
      const params = [];

      if (search) {
        conditions.push(`(
          LOWER(COALESCE(sender_email, '')) LIKE ? OR
          LOWER(COALESCE(pc, '')) LIKE ? OR
          LOWER(COALESCE(content, '')) LIKE ?
        )`);
        params.push(`%${search}%`, `%${search}%`, `%${search}%`);
      }

      if (device) {
        conditions.push(`LOWER(COALESCE(pc, '')) LIKE ?`);
        params.push(`%${device}%`);
      }

      const whereClause = conditions.length ? `WHERE ${conditions.join(" AND ")}` : "";
      const [rows] = await this.pool.query(`
        SELECT
          event_id AS id,
          user_id,
          event_timestamp AS login_time,
          sender_email AS email,
          sender_email AS user_name,
          COALESCE(NULLIF(pc, ''), 'Unknown Endpoint') AS file_accessed,
          email_size AS data_transfer,
          pc AS device
        FROM ${this.eventsTable}
        ${whereClause}
        ORDER BY event_timestamp DESC
        LIMIT 100
      `, params);

      return rows.map((row) => {
        const risk = getRiskSignals(row, []);
        const blockedRecord = containmentService.getRecord(row);
        return {
          ...row,
          ...risk,
          blocked: Boolean(blockedRecord),
          blocked_record: blockedRecord
        };
      });
    }

    const userById = new Map(seedUsers.map((u) => [u.id, u]));

    return seedActivities.map((act) => {
      const user = userById.get(act.user_id);
      const enriched = {
        ...act,
        email: user?.email,
        user_name: user?.name
      };
      const matchesSearch = !search || [enriched.user_name, enriched.email, enriched.file_accessed]
        .some((value) => String(value || "").toLowerCase().includes(search));
      const matchesDevice = !device || String(enriched.device || "").toLowerCase().includes(device);

      if (!matchesSearch || !matchesDevice) {
        return null;
      }

      const blockedRecord = containmentService.getRecord(enriched);

      return {
        ...enriched,
        ...getRiskSignals(enriched, user?.knownDevices || []),
        blocked: Boolean(blockedRecord),
        blocked_record: blockedRecord
      };
    }).filter(Boolean);
  }

  // ALERTS
  async getAlerts() {
    const liveDetections = realtimeService.getRecentDetections(25).map((alert) => {
      const blockedRecord = containmentService.getRecord(alert);
      return {
        ...alert,
        blocked: Boolean(blockedRecord),
        blocked_record: blockedRecord
      };
    });

    if (this.useMysql && this.pool) {
      const [rows] = await this.pool.query(`
        SELECT
          event_id AS id,
          user_id,
          COALESCE(NULLIF(sender_email, ''), user_id) AS user_name,
          sender_email AS email,
          event_timestamp AS timestamp,
          CASE
            WHEN email_size >= 30000 THEN 85
            WHEN email_size >= 15000 THEN 65
            ELSE 40
          END AS anomaly_score,
          CASE
            WHEN email_size >= 30000 THEN 'High Risk'
            WHEN email_size >= 15000 THEN 'Suspicious'
            ELSE 'Normal'
          END AS threat_level
        FROM ${this.eventsTable}
        ORDER BY event_timestamp DESC
        LIMIT 100
      `);

      return [...liveDetections, ...rows.map((row) => {
        const blockedRecord = containmentService.getRecord(row);
        return {
          ...row,
          blocked: Boolean(blockedRecord),
          blocked_record: blockedRecord
        };
      })]
        .sort((left, right) => new Date(right.timestamp) - new Date(left.timestamp))
        .slice(0, 100);
    }

    return liveDetections;
  }

  async getRiskHeatmap() {
    if (this.useMysql && this.pool) {
      const [rows] = await this.pool.query(`
        SELECT 
          DAYNAME(event_timestamp) AS day,
          FLOOR(HOUR(event_timestamp) / 4) * 4 AS hour_block,
          COUNT(*) AS total_events,
          SUM(CASE WHEN email_size >= 30000 THEN 1 ELSE 0 END) AS high_risk_events
        FROM ${this.eventsTable}
        GROUP BY day, hour_block
      `);

      return rows;
    }

    const dayNames = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"];
    const heatmap = new Map();

    for (const activity of seedActivities) {
      const date = new Date(activity.login_time || Date.now());
      const day = dayNames[date.getDay()];
      const hourBlock = Math.floor(date.getHours() / 4) * 4;
      const key = `${day}-${hourBlock}`;
      const existing = heatmap.get(key) || {
        day,
        hour_block: hourBlock,
        total_events: 0,
        high_risk_events: 0
      };

      existing.total_events += 1;
      if (Number(activity.data_transfer || 0) >= 5000) {
        existing.high_risk_events += 1;
      }

      heatmap.set(key, existing);
    }

    return [...heatmap.values()];
  }

  // DETECT
  async detectThreat(activityPayload) {
    const analysis = getRiskSignals(activityPayload, []);
    const blockedRecord = containmentService.getRecord(activityPayload);

    return {
      activity_id: Date.now(),
      anomaly_score: analysis.anomaly_score,
      threat_level: analysis.threat_level,
      reasons: analysis.reasons,
      blocked: Boolean(blockedRecord),
      blocked_record: blockedRecord
    };
  }
}

module.exports = new DataService();

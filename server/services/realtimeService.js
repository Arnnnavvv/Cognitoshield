class RealtimeService {
  constructor() {
    this.clients = new Set();
    this.recentDetections = [];
    this.maxDetections = 50;
  }

  subscribe(res) {
    this.clients.add(res);

    res.writeHead(200, {
      "Content-Type": "text/event-stream",
      "Cache-Control": "no-cache",
      Connection: "keep-alive"
    });

    res.write(`event: ready\ndata: ${JSON.stringify({ ok: true })}\n\n`);

    const heartbeat = setInterval(() => {
      res.write(`event: heartbeat\ndata: ${JSON.stringify({ ts: Date.now() })}\n\n`);
    }, 25000);

    res.on("close", () => {
      clearInterval(heartbeat);
      this.clients.delete(res);
    });
  }

  broadcastEvent(eventName, payload) {
    const message = `event: ${eventName}\ndata: ${JSON.stringify(payload)}\n\n`;

    for (const client of this.clients) {
      client.write(message);
    }
  }

  broadcastDetection(payload) {
    this.recordDetection(payload);
    this.broadcastEvent("detection", payload);
  }

  broadcastContainment(payload) {
    this.broadcastEvent("containment", payload);
  }

  recordDetection(payload = {}) {
    const normalized = {
      id: payload.id || `live-${Date.now()}`,
      user_id: payload.user_id || null,
      user_name: payload.user_name || payload.email || "Unknown User",
      email: payload.email || "unknown@company.com",
      timestamp: payload.timestamp || new Date().toISOString(),
      anomaly_score: Number(payload.anomaly_score || 0),
      threat_level: payload.threat_level || "Suspicious",
      source: payload.source || "realtime-detection",
      reasons: Array.isArray(payload.reasons) ? payload.reasons : []
    };

    this.recentDetections = [normalized, ...this.recentDetections]
      .slice(0, this.maxDetections);

    return normalized;
  }

  getRecentDetections(limit = this.maxDetections) {
    return this.recentDetections.slice(0, Math.max(0, Number(limit) || 0));
  }
}

module.exports = new RealtimeService();

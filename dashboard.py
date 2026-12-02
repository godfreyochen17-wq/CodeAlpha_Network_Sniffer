"""
dashboard.py
------------
Flask web dashboard for live NIDS monitoring.
Serves a lightweight HTML UI and JSON API endpoints on http://127.0.0.1:5000.
"""

from flask import Flask, jsonify, render_template_string

from config import DASHBOARD_HOST, DASHBOARD_PORT
from logger import ALERT_HISTORY, _history_lock

app = Flask(__name__)

DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>CodeAlpha NIDS Dashboard</title>
  <style>
    :root {
      --bg: #0f172a;
      --card: #1e293b;
      --border: #334155;
      --text: #f8fafc;
      --muted: #94a3b8;
      --high: #ef4444;
      --medium: #f59e0b;
      --low: #38bdf8;
      --ok: #22c55e;
    }
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
      padding: 24px;
      line-height: 1.5;
    }
    header {
      display: flex;
      justify-content: space-between;
      align-items: center;
      margin-bottom: 24px;
      border-bottom: 1px solid var(--border);
      padding-bottom: 16px;
    }
    .status-pill {
      display: inline-flex;
      align-items: center;
      gap: 8px;
      background: rgba(34, 197, 94, 0.12);
      color: var(--ok);
      border: 1px solid rgba(34, 197, 94, 0.3);
      padding: 6px 12px;
      border-radius: 999px;
      font-size: 0.85rem;
      font-weight: 600;
    }
    .grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
      gap: 16px;
      margin-bottom: 24px;
    }
    .card {
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 16px;
    }
    .card .label { color: var(--muted); font-size: 0.85rem; }
    .card .value { font-size: 1.75rem; font-weight: 700; margin-top: 4px; }
    .panels {
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 20px;
    }
    @media (max-width: 900px) { .panels { grid-template-columns: 1fr; } }
    h2 { font-size: 1.1rem; margin-bottom: 12px; }
    table { width: 100%; border-collapse: collapse; font-size: 0.88rem; }
    th, td {
      text-align: left;
      padding: 8px 10px;
      border-bottom: 1px solid var(--border);
    }
    th { color: var(--muted); font-weight: 600; }
    .badge {
      padding: 2px 8px;
      border-radius: 6px;
      font-size: 0.75rem;
      font-weight: 700;
    }
    .HIGH { background: rgba(239, 68, 68, 0.2); color: var(--high); }
    .MEDIUM { background: rgba(245, 158, 11, 0.2); color: var(--medium); }
    .LOW { background: rgba(56, 189, 248, 0.2); color: var(--low); }
    .empty { color: var(--muted); padding: 16px 0; text-align: center; }
  </style>
</head>
<body>
  <header>
    <div>
      <h1>CodeAlpha Network Sniffer &amp; NIDS</h1>
      <p style="color: var(--muted); font-size: 0.9rem;">Live packet telemetry &amp; intrusion alerts</p>
    </div>
    <span class="status-pill">&#9679; Live Monitoring</span>
  </header>

  <section class="grid">
    <div class="card"><div class="label">Total Packets</div><div class="value" id="total-packets">0</div></div>
    <div class="card"><div class="label">Total Bytes</div><div class="value" id="total-bytes">0</div></div>
    <div class="card"><div class="label">Total Alerts</div><div class="value" id="total-alerts">0</div></div>
    <div class="card"><div class="label">TCP / UDP / ICMP</div><div class="value" id="proto-split">0 / 0 / 0</div></div>
  </section>

  <section class="panels">
    <div class="card">
      <h2>Recent Intrusion Alerts</h2>
      <table>
        <thead><tr><th>Time</th><th>Severity</th><th>Category</th><th>Source &rarr; Dest</th><th>Detail</th></tr></thead>
        <tbody id="alerts-body"><tr><td colspan="5" class="empty">No alerts detected yet.</td></tr></tbody>
      </table>
    </div>
    <div class="card">
      <h2>Recent Packets</h2>
      <table>
        <thead><tr><th>Time</th><th>Proto</th><th>Source</th><th>Destination</th><th>Size</th></tr></thead>
        <tbody id="packets-body"><tr><td colspan="5" class="empty">Waiting for packets...</td></tr></tbody>
      </table>
    </div>
  </section>

  <script>
    async function refresh() {
      try {
        const [statsRes, alertsRes] = await Promise.all([
          fetch('/api/stats'),
          fetch('/api/alerts')
        ]);
        const stats = await statsRes.json();
        const alerts = await alertsRes.json();

        document.getElementById('total-packets').textContent = stats.total_packets;
        document.getElementById('total-bytes').textContent = stats.total_bytes;
        document.getElementById('total-alerts').textContent = stats.total_alerts;
        const p = stats.protocol_counts || {};
        document.getElementById('proto-split').textContent = `${p.TCP || 0} / ${p.UDP || 0} / ${p.ICMP || 0}`;

        const alertsBody = document.getElementById('alerts-body');
        if (alerts.length === 0) {
          alertsBody.innerHTML = '<tr><td colspan="5" class="empty">No alerts detected yet.</td></tr>';
        } else {
          alertsBody.innerHTML = alerts.slice(0, 25).map(a => `
            <tr>
              <td>${a.timestamp.split(' ')[1] || a.timestamp}</td>
              <td><span class="badge ${a.severity}">${a.severity}</span></td>
              <td>${a.category}</td>
              <td>${a.src_ip} &rarr; ${a.dst_ip}</td>
              <td>${a.detail}</td>
            </tr>
          `).join('');
        }

        const packetsBody = document.getElementById('packets-body');
        const pkts = stats.recent_packets || [];
        if (pkts.length === 0) {
          packetsBody.innerHTML = '<tr><td colspan="5" class="empty">Waiting for packets...</td></tr>';
        } else {
          packetsBody.innerHTML = pkts.slice(0, 25).map(pkt => `
            <tr>
              <td>${pkt.timestamp}</td>
              <td>${pkt.protocol}</td>
              <td>${pkt.src}</td>
              <td>${pkt.dst}</td>
              <td>${pkt.size} B</td>
            </tr>
          `).join('');
        }
      } catch (err) {
        console.error('Dashboard refresh error:', err);
      }
    }
    refresh();
    setInterval(refresh, 2000);
  </script>
</body>
</html>
"""


@app.route("/")
def index():
    return render_template_string(DASHBOARD_HTML)


@app.route("/api/health")
def health():
    return jsonify({"status": "ok"})


@app.route("/api/stats")
def api_stats():
    detector = app.config.get("DETECTOR")
    if detector is None:
        return jsonify({"error": "Detector not initialized"}), 503
    return jsonify(detector.get_stats())


@app.route("/api/alerts")
def api_alerts():
    with _history_lock:
        return jsonify(list(reversed(ALERT_HISTORY)))


def run_dashboard(detector, host: str = DASHBOARD_HOST, port: int = DASHBOARD_PORT):
    """Start the Flask dashboard server (intended to run in a background thread)."""
    app.config["DETECTOR"] = detector
    app.run(host=host, port=port, debug=False, use_reloader=False)

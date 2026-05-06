# CyberShield - Web Dashboard
# By Astha Patel

from flask import Flask, render_template_string, jsonify
import sqlite3
import os
import sys
from datetime import datetime

sys.path.append(os.path.expanduser('~/cybershield'))
from threat_intel.database import get_connection, get_stats

app = Flask(__name__)

DASHBOARD_HTML = '''
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>CyberShield SOC Dashboard</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { background: #0a0e1a; color: #e0e6f0; font-family: 'Courier New', monospace; }
        
        .header {
            background: linear-gradient(135deg, #0d1b2a, #1a2f4a);
            padding: 20px 30px;
            border-bottom: 2px solid #00ff88;
            display: flex;
            justify-content: space-between;
            align-items: center;
        }
        .logo { font-size: 24px; font-weight: bold; color: #00ff88; letter-spacing: 3px; }
        .logo span { color: #ffffff; }
        .status { color: #00ff88; font-size: 13px; }
        .status-dot { display: inline-block; width: 8px; height: 8px; background: #00ff88; border-radius: 50%; margin-right: 6px; animation: pulse 1.5s infinite; }
        @keyframes pulse { 0%, 100% { opacity: 1; } 50% { opacity: 0.3; } }
        
        .main { padding: 25px 30px; }
        
        .stats-grid {
            display: grid;
            grid-template-columns: repeat(5, 1fr);
            gap: 15px;
            margin-bottom: 25px;
        }
        
        .stat-card {
            background: linear-gradient(135deg, #0d1b2a, #152236);
            border: 1px solid #1e3a5f;
            border-radius: 10px;
            padding: 20px;
            text-align: center;
            transition: border-color 0.3s;
        }
        .stat-card:hover { border-color: #00ff88; }
        .stat-number { font-size: 32px; font-weight: bold; margin-bottom: 5px; }
        .stat-label { font-size: 11px; color: #8899aa; text-transform: uppercase; letter-spacing: 1px; }
        .stat-red { color: #ff4444; }
        .stat-orange { color: #ff8800; }
        .stat-green { color: #00ff88; }
        .stat-blue { color: #4488ff; }
        .stat-yellow { color: #ffcc00; }
        
        .grid-2 { display: grid; grid-template-columns: 1fr 1fr; gap: 20px; margin-bottom: 20px; }
        .grid-3 { display: grid; grid-template-columns: 1fr 1fr 1fr; gap: 20px; }
        
        .panel {
            background: linear-gradient(135deg, #0d1b2a, #152236);
            border: 1px solid #1e3a5f;
            border-radius: 10px;
            padding: 20px;
        }
        .panel-title {
            font-size: 13px;
            color: #00ff88;
            text-transform: uppercase;
            letter-spacing: 2px;
            margin-bottom: 15px;
            padding-bottom: 10px;
            border-bottom: 1px solid #1e3a5f;
        }
        
        table { width: 100%; border-collapse: collapse; font-size: 12px; }
        th { color: #8899aa; text-align: left; padding: 8px; font-size: 11px; text-transform: uppercase; letter-spacing: 1px; border-bottom: 1px solid #1e3a5f; }
        td { padding: 8px; border-bottom: 1px solid #0f1e30; }
        tr:hover td { background: #0f1e30; }
        
        .badge {
            display: inline-block;
            padding: 2px 8px;
            border-radius: 4px;
            font-size: 10px;
            font-weight: bold;
            text-transform: uppercase;
        }
        .badge-critical { background: #3d0000; color: #ff4444; border: 1px solid #ff4444; }
        .badge-high { background: #2d1500; color: #ff8800; border: 1px solid #ff8800; }
        .badge-medium { background: #2d2500; color: #ffcc00; border: 1px solid #ffcc00; }
        .badge-open { background: #1a2d1a; color: #00ff88; border: 1px solid #00ff88; }
        .badge-ip { background: #1a1a3d; color: #4488ff; border: 1px solid #4488ff; }
        .badge-domain { background: #2d1a2d; color: #cc44ff; border: 1px solid #cc44ff; }
        
        .threat-row td:first-child { color: #ff6666; font-family: monospace; }
        
        .feed-item {
            display: flex;
            justify-content: space-between;
            align-items: center;
            padding: 8px 0;
            border-bottom: 1px solid #0f1e30;
            font-size: 12px;
        }
        .feed-name { color: #e0e6f0; }
        .feed-count { color: #00ff88; font-weight: bold; }
        
        .timestamp { color: #556677; font-size: 11px; }
        
        .footer {
            text-align: center;
            padding: 20px;
            color: #334455;
            font-size: 11px;
            border-top: 1px solid #1e3a5f;
            margin-top: 20px;
        }

        .refresh-btn {
            background: #00ff88;
            color: #0a0e1a;
            border: none;
            padding: 8px 16px;
            border-radius: 5px;
            cursor: pointer;
            font-size: 12px;
            font-weight: bold;
            letter-spacing: 1px;
        }
        .refresh-btn:hover { background: #00cc66; }
    </style>
</head>
<body>

<div class="header">
    <div>
        <div class="logo">CYBER<span>SHIELD</span></div>
        <div style="font-size:11px; color:#556677; margin-top:3px;">Security Operations Center Dashboard</div>
    </div>
    <div style="text-align:right;">
        <div class="status"><span class="status-dot"></span>SYSTEM OPERATIONAL</div>
        <div style="font-size:11px; color:#556677; margin-top:3px;" id="current-time"></div>
        <button class="refresh-btn" onclick="location.reload()" style="margin-top:8px;">↻ REFRESH</button>
    </div>
</div>

<div class="main">

    <div class="stats-grid">
        <div class="stat-card">
            <div class="stat-number stat-blue">{{ stats.total_indicators | default(0) | int | format_number }}</div>
            <div class="stat-label">Threat Indicators</div>
        </div>
        <div class="stat-card">
            <div class="stat-number stat-red">{{ stats.malicious_ips | default(0) | int | format_number }}</div>
            <div class="stat-label">Malicious IPs</div>
        </div>
        <div class="stat-card">
            <div class="stat-number stat-orange">{{ stats.malicious_domains | default(0) | int | format_number }}</div>
            <div class="stat-label">Malicious Domains</div>
        </div>
        <div class="stat-card">
            <div class="stat-number stat-yellow">{{ stats.total_incidents | default(0) }}</div>
            <div class="stat-label">Total Incidents</div>
        </div>
        <div class="stat-card">
            <div class="stat-number stat-red">{{ stats.blocked_ips | default(0) }}</div>
            <div class="stat-label">Blocked IPs</div>
        </div>
    </div>

    <div class="grid-2">
        <div class="panel">
            <div class="panel-title">⚠ Recent Incidents</div>
            <table>
                <tr>
                    <th>Incident ID</th>
                    <th>Source IP</th>
                    <th>Attack Type</th>
                    <th>Severity</th>
                    <th>Status</th>
                </tr>
                {% for inc in incidents %}
                <tr class="threat-row">
                    <td style="font-size:10px;">{{ inc.incident_id }}</td>
                    <td>{{ inc.source_ip }}</td>
                    <td style="color:#aabbcc; max-width:150px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">{{ inc.attack_type[:30] }}</td>
                    <td>
                        {% if inc.severity == 'CRITICAL' %}
                            <span class="badge badge-critical">CRITICAL</span>
                        {% elif inc.severity == 'HIGH' %}
                            <span class="badge badge-high">HIGH</span>
                        {% else %}
                            <span class="badge badge-medium">{{ inc.severity }}</span>
                        {% endif %}
                    </td>
                    <td><span class="badge badge-open">{{ inc.status }}</span></td>
                </tr>
                {% endfor %}
            </table>
        </div>

        <div class="panel">
            <div class="panel-title">🚫 Blocked IPs</div>
            <table>
                <tr>
                    <th>IP Address</th>
                    <th>Reason</th>
                    <th>Blocked At</th>
                </tr>
                {% for ip in blocked_ips %}
                <tr class="threat-row">
                    <td>{{ ip.ip_address }}</td>
                    <td style="color:#aabbcc; font-size:11px;">{{ ip.reason[:35] }}</td>
                    <td class="timestamp">{{ ip.blocked_at[:16] }}</td>
                </tr>
                {% endfor %}
            </table>
        </div>
    </div>

    <div class="grid-3">
        <div class="panel">
            <div class="panel-title">📡 Threat Feed Sources</div>
            {% for feed in feeds %}
            <div class="feed-item">
                <span class="feed-name">{{ feed.source }}</span>
                <span class="feed-count">{{ feed.count | int | format_number }}</span>
            </div>
            {% endfor %}
        </div>

        <div class="panel">
            <div class="panel-title">🔍 Latest Threat Indicators</div>
            <table>
                <tr>
                    <th>Indicator</th>
                    <th>Type</th>
                    <th>Severity</th>
                </tr>
                {% for ind in latest_indicators %}
                <tr>
                    <td style="font-size:10px; color:#ff8888;">{{ ind.indicator[:25] }}{% if ind.indicator|length > 25 %}...{% endif %}</td>
                    <td>
                        {% if ind.indicator_type == 'ip' %}
                            <span class="badge badge-ip">IP</span>
                        {% else %}
                            <span class="badge badge-domain">DOMAIN</span>
                        {% endif %}
                    </td>
                    <td>
                        {% if ind.severity == 'CRITICAL' %}
                            <span class="badge badge-critical">CRIT</span>
                        {% else %}
                            <span class="badge badge-high">HIGH</span>
                        {% endif %}
                    </td>
                </tr>
                {% endfor %}
            </table>
        </div>

        <div class="panel">
            <div class="panel-title">📊 Severity Breakdown</div>
            {% for sev in severity_breakdown %}
            <div class="feed-item">
                <span class="feed-name">
                    {% if sev.severity == 'CRITICAL' %}
                        <span style="color:#ff4444;">● CRITICAL</span>
                    {% elif sev.severity == 'HIGH' %}
                        <span style="color:#ff8800;">● HIGH</span>
                    {% elif sev.severity == 'MEDIUM' %}
                        <span style="color:#ffcc00;">● MEDIUM</span>
                    {% else %}
                        <span style="color:#00ff88;">● LOW</span>
                    {% endif %}
                </span>
                <span class="feed-count">{{ sev.count | int | format_number }}</span>
            </div>
            {% endfor %}
        </div>
    </div>

</div>

<div class="footer">
    CYBERSHIELD SOC PLATFORM v1.0 | Built by Astha Patel | Security Analyst | {{ current_time }}
</div>

<script>
    function updateTime() {
        document.getElementById('current-time').textContent = new Date().toLocaleString();
    }
    updateTime();
    setInterval(updateTime, 1000);
    setTimeout(() => location.reload(), 30000);
</script>

</body>
</html>
'''

@app.template_filter('format_number')
def format_number(value):
    try:
        return "{:,}".format(int(value))
    except:
        return value

@app.route('/')
def dashboard():
    stats = get_stats()
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT incident_id, source_ip, attack_type, severity, status, timestamp
        FROM incidents ORDER BY timestamp DESC LIMIT 10
    """)
    cols = ['incident_id', 'source_ip', 'attack_type', 'severity', 'status', 'timestamp']
    incidents = [dict(zip(cols, row)) for row in cursor.fetchall()]

    cursor.execute("""
        SELECT ip_address, reason, blocked_at
        FROM blocked_ips ORDER BY blocked_at DESC LIMIT 8
    """)
    cols = ['ip_address', 'reason', 'blocked_at']
    blocked_ips = [dict(zip(cols, row)) for row in cursor.fetchall()]

    cursor.execute("""
        SELECT source, COUNT(*) as count
        FROM threat_indicators GROUP BY source ORDER BY count DESC
    """)
    feeds = [{'source': row[0], 'count': row[1]} for row in cursor.fetchall()]

    cursor.execute("""
        SELECT indicator, indicator_type, severity
        FROM threat_indicators ORDER BY id DESC LIMIT 8
    """)
    cols = ['indicator', 'indicator_type', 'severity']
    latest_indicators = [dict(zip(cols, row)) for row in cursor.fetchall()]

    cursor.execute("""
        SELECT severity, COUNT(*) as count
        FROM threat_indicators GROUP BY severity ORDER BY count DESC
    """)
    severity_breakdown = [{'severity': row[0], 'count': row[1]} for row in cursor.fetchall()]

    conn.close()

    return render_template_string(
        DASHBOARD_HTML,
        stats=stats,
        incidents=incidents,
        blocked_ips=blocked_ips,
        feeds=feeds,
        latest_indicators=latest_indicators,
        severity_breakdown=severity_breakdown,
        current_time=datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    )

@app.route('/api/stats')
def api_stats():
    return jsonify(get_stats())

if __name__ == '__main__':
    print("\n" + "="*60)
    print("  CYBERSHIELD SOC DASHBOARD")
    print("  By Astha Patel | Security Analyst")
    print("="*60)
    print("\n  Dashboard: http://127.0.0.1:8080")
    print("  Press Ctrl+C to stop\n")
    app.run(debug=False, host='0.0.0.0', port=8080)

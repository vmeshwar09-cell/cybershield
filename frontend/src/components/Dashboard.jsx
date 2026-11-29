
import {
  ShieldAlert, Activity, Network,
  AlertTriangle
} from "lucide-react";

import {
  BarChart, Bar, XAxis,
  YAxis, Tooltip, ResponsiveContainer
} from "recharts";

const data = [
  { day: "Mon", alerts: 12 },
  { day: "Tue", alerts: 19 },
  { day: "Wed", alerts: 8 },
  { day: "Thu", alerts: 25 },
  { day: "Fri", alerts: 15 },
  { day: "Sat", alerts: 30 },
  { day: "Sun", alerts: 21 },
];

const recentAlerts = [
  ["Network Intrusion", "192.168.1.50", "HIGH"],
  ["Phishing Email", "attacker@example.com", "MEDIUM"],
  ["Malicious URL", "evil-example.com", "HIGH"],
  ["Suspicious Login", "10.0.0.25", "LOW"],
];

export default function Dashboard() {
  return (
    <div>

      <div className="welcome">
        <div>
          <h1>Security Overview</h1>
          <p>Monitor and investigate cybersecurity threats.</p>
        </div>
        <span className="live">● LIVE MONITORING</span>
      </div>

      <div className="stats-grid">

        <div className="stat-card">
          <Activity color="#00e5a8" />
          <p>Total Alerts</p>
          <h2>128</h2>
          <small>Security events detected</small>
        </div>

        <div className="stat-card">
          <ShieldAlert color="#ff5964" />
          <p>High Risk Alerts</p>
          <h2>24</h2>
          <small>Require investigation</small>
        </div>

        <div className="stat-card">
          <Network color="#7b9cff" />
          <p>Connected Indicators</p>
          <h2>86</h2>
          <small>Across security events</small>
        </div>

        <div className="stat-card">
          <AlertTriangle color="#ffb84d" />
          <p>Attack Campaigns</p>
          <h2>07</h2>
          <small>Potentially related groups</small>
        </div>

      </div>

      <div className="dashboard-grid">

        <div className="panel chart-panel">
          <h3>Threat Activity</h3>
          <p>Security alerts during the week</p>

          <ResponsiveContainer width="100%" height={270}>
            <BarChart data={data}>
              <XAxis dataKey="day" stroke="#8492a6" />
              <YAxis stroke="#8492a6" />
              <Tooltip />
              <Bar
                dataKey="alerts"
                fill="#00c99a"
                radius={[5, 5, 0, 0]}
              />
            </BarChart>
          </ResponsiveContainer>
        </div>

        <div className="panel">
          <h3>Threat Distribution</h3>

          <div className="threat-item">
            <span>Network Intrusion</span>
            <b>35%</b>
          </div>
          <div className="progress">
            <div style={{ width: "35%" }} />
          </div>

          <div className="threat-item">
            <span>Phishing</span>
            <b>25%</b>
          </div>
          <div className="progress">
            <div style={{ width: "25%" }} />
          </div>

          <div className="threat-item">
            <span>Malware</span>
            <b>20%</b>
          </div>
          <div className="progress">
            <div style={{ width: "20%" }} />
          </div>

          <div className="threat-item">
            <span>Suspicious Login</span>
            <b>20%</b>
          </div>
          <div className="progress">
            <div style={{ width: "20%" }} />
          </div>
        </div>

      </div>

      <div className="panel">
        <h3>Recent Security Alerts</h3>

        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Alert Type</th>
                <th>Indicator</th>
                <th>Risk Level</th>
              </tr>
            </thead>

            <tbody>
              {recentAlerts.map((alert, i) => (
                <tr key={i}>
                  <td>{alert[0]}</td>
                  <td>{alert[1]}</td>
                  <td>
                    <span className={`risk ${alert[2].toLowerCase()}`}>
                      {alert[2]}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

    </div>
  );
}

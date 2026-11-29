
import { useState } from "react";
import {
  Shield, LayoutDashboard, Bell,
  Search, Network, Settings, Menu
} from "lucide-react";

import Dashboard from "./components/Dashboard";
import Alerts from "./components/Alerts";
import Analyze from "./components/Analyze";

import "./App.css";

export default function App() {
  const [page, setPage] = useState("Dashboard");
  const [menuOpen, setMenuOpen] = useState(true);

  const navigation = [
    { name: "Dashboard", icon: LayoutDashboard },
    { name: "Security Alerts", icon: Bell },
    { name: "Threat Analysis", icon: Search },
  ];

  return (
    <div className="app">

      <aside className={`sidebar ${menuOpen ? "" : "closed"}`}>
        <div className="brand">
          <Shield size={30} color="#00e5a8" />
          <h2>CYBERSHIELD</h2>
        </div>

        <p className="menu-title">MAIN MENU</p>

        {navigation.map((item) => {
          const Icon = item.icon;

          return (
            <button
              key={item.name}
              className={`nav-item ${page === item.name ? "active" : ""}`}
              onClick={() => setPage(item.name)}
            >
              <Icon size={19} />
              <span>{item.name}</span>
            </button>
          );
        })}

        <div className="sidebar-bottom">
          <Network size={18} />
          <span>Threat Intelligence</span>
        </div>
      </aside>

      <main className="main">

        <header className="topbar">
          <button
            className="menu-btn"
            onClick={() => setMenuOpen(!menuOpen)}
          >
            <Menu />
          </button>

          <div>
            <h3>{page}</h3>
            <p>Unified Cyber Threat Intelligence Platform</p>
          </div>

          <div className="user">
            <span className="online"></span>
            SYSTEM ONLINE
          </div>
        </header>

        <div className="content">

          {page === "Dashboard" && <Dashboard />}
          {page === "Security Alerts" && <Alerts />}
          {page === "Threat Analysis" && <Analyze />}

        </div>

      </main>
    </div>
  );
}

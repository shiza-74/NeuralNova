import { useState } from "react";
import { NavLink } from "react-router-dom";
import { useAuth } from "../auth.jsx";
import { useLive } from "../live.jsx";
import Toasts from "./Toasts.jsx";

const LINKS = [
  ["/", "Overview"],
  ["/threats", "Threats"],
  ["/malware", "Malware Scanner"],
  ["/phishing", "Phishing Checker"],
  ["/blocked", "Blocked IPs"],
  ["/logs", "System Logs"],
];

function NotificationButton() {
  const supported = typeof Notification !== "undefined";
  const [permission, setPermission] = useState(supported ? Notification.permission : "denied");
  if (!supported || permission === "granted") return null;
  return (
    <button
      className="btn btn-ghost btn-small"
      title="Show a Windows notification for HIGH and CRITICAL threats"
      disabled={permission === "denied"}
      onClick={async () => setPermission(await Notification.requestPermission())}
    >
      {permission === "denied" ? "Notifications blocked" : "Enable notifications"}
    </button>
  );
}

export default function Layout({ children }) {
  const { user, logout } = useAuth();
  const { status, connected } = useLive();
  const running = status?.running;
  return (
    <div className="shell">
      <aside className="sidebar">
        <div className="brand">
          <img src="/favicon.svg" alt="" width="30" height="30" />
          <div>
            <strong>NeuralNova</strong>
            <span>Threat Detection</span>
          </div>
        </div>
        <nav>
          {LINKS.map(([to, label]) => (
            <NavLink key={to} to={to} end={to === "/"} className={({ isActive }) => (isActive ? "active" : "")}>
              {label}
            </NavLink>
          ))}
        </nav>
        <div className="sidebar-foot">IUB · BS IT Final Year Project</div>
      </aside>
      <div className="main">
        <header className="topbar">
          <div className="topbar-status">
            <span className={`dot ${running ? "dot-green" : "dot-grey"}`} />
            {running ? `Monitoring ${status.interface}` : "Monitoring stopped"}
            <span className={`pill ${connected ? "pill-ok" : "pill-warn"}`} title="Real-time alert connection">
              {connected ? "Live" : "Reconnecting..."}
            </span>
          </div>
          <div className="topbar-user">
            <NotificationButton />
            <span className="muted">{user}</span>
            <button className="btn btn-ghost btn-small" onClick={logout}>Log out</button>
          </div>
        </header>
        <main className="content">{children}</main>
      </div>
      <Toasts />
    </div>
  );
}

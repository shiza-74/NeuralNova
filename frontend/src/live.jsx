// Real-time connection to the backend (SDD 3.7: native WebSocket for push alerts).
// Keeps the latest monitoring status, the recent alerts and the toast messages.
import { createContext, useCallback, useContext, useEffect, useRef, useState } from "react";
import { tokens } from "./api.js";

const LiveContext = createContext(null);
const MAX_ALERTS = 50;
const TOAST_SECONDS = 8;

// The token is not put in the URL (URLs end up in server logs); it is the first message.
export function socketUrl(location = window.location) {
  const scheme = location.protocol === "https:" ? "wss" : "ws";
  return `${scheme}://${location.host}/ws/alerts`;
}

function notifyBrowser(title, body) {
  // Browser notification (SDD 3.7) only when the user allowed it
  if (typeof Notification !== "undefined" && Notification.permission === "granted") {
    try { new Notification(title, { body, icon: "/favicon.svg" }); } catch { /* not supported */ }
  }
}

export function LiveProvider({ children, enabled }) {
  const [status, setStatus] = useState(null);
  const [alerts, setAlerts] = useState([]);
  const [toasts, setToasts] = useState([]);
  const [connected, setConnected] = useState(false);
  const [blockedVersion, setBlockedVersion] = useState(0);
  const nextId = useRef(1);

  const removeToast = useCallback((id) => setToasts((t) => t.filter((x) => x.id !== id)), []);
  const addToast = useCallback((toast) => {
    const id = nextId.current++;
    setToasts((t) => [...t.slice(-4), { id, ...toast }]);
    setTimeout(() => removeToast(id), TOAST_SECONDS * 1000);
  }, [removeToast]);

  const handleMessage = useCallback((message) => {
    if (message.type === "status") {
      setStatus(message.data);
    } else if (message.type === "alert") {
      const a = message.data;
      setAlerts((list) => [a, ...list].slice(0, MAX_ALERTS));
      if (a.severity === "HIGH" || a.severity === "CRITICAL") {
        const title = `${a.severity}: ${a.threat_type} detected`;
        const body = `From ${a.source_ip} to ${a.dest_ip}` + (a.count > 1 ? ` (${a.count} times)` : "");
        addToast({ kind: a.severity === "CRITICAL" ? "critical" : "high", title, body });
        notifyBrowser(title, body);
      }
    } else if (message.type === "ip_blocked") {
      const title = `IP blocked: ${message.data.ip_address}`;
      addToast({ kind: "critical", title, body: `Reason: ${message.data.reason}` });
      notifyBrowser(title, `Reason: ${message.data.reason}`);
      setBlockedVersion((v) => v + 1);
    } else if (message.type === "ip_unblocked") {
      addToast({ kind: "info", title: `IP unblocked: ${message.data.ip_address}` });
      setBlockedVersion((v) => v + 1);
    }
  }, [addToast]);

  useEffect(() => {
    if (!enabled) return undefined;
    let socket;
    let retryTimer;
    let pingTimer;
    let stopped = false;
    let delay = 1000;

    const connect = () => {
      if (stopped || !tokens.access) return;
      socket = new WebSocket(socketUrl());
      socket.onopen = () => {
        socket.send(JSON.stringify({ type: "auth", token: tokens.access }));
        setConnected(true);
        delay = 1000;
        pingTimer = setInterval(() => socket.readyState === 1 && socket.send("ping"), 25000);
      };
      socket.onmessage = (event) => {
        try { handleMessage(JSON.parse(event.data)); } catch { /* ignore broken message */ }
      };
      socket.onclose = () => {
        setConnected(false);
        clearInterval(pingTimer);
        if (!stopped) {
          retryTimer = setTimeout(connect, delay);     // backend restarted: try again
          delay = Math.min(delay * 2, 15000);
        }
      };
    };
    connect();
    return () => {
      stopped = true;
      clearTimeout(retryTimer);
      clearInterval(pingTimer);
      if (socket) socket.close();
    };
  }, [enabled, handleMessage]);

  const value = { status, setStatus, alerts, toasts, addToast, removeToast, connected, blockedVersion };
  return <LiveContext.Provider value={value}>{children}</LiveContext.Provider>;
}

export const useLive = () => useContext(LiveContext);

// Small helpers for showing values in the dashboard.

export const THREAT_TYPES = ["DoS", "DDoS", "Port Scan", "Brute Force", "Malware"];
export const SEVERITIES = ["LOW", "MEDIUM", "HIGH", "CRITICAL"];

// Same colour for the same threat type / severity everywhere (charts, badges, tables)
export const TYPE_COLORS = {
  Normal: "#64748b",
  DoS: "#f59e0b",
  DDoS: "#dc2626",
  "Port Scan": "#3b82f6",
  "Brute Force": "#a855f7",
  Malware: "#ec4899",
};
export const SEVERITY_COLORS = { LOW: "#22c55e", MEDIUM: "#eab308", HIGH: "#f97316", CRITICAL: "#dc2626" };

export function formatTime(iso, withDate = false) {
  if (!iso) return "-";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "-";
  const time = d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
  if (!withDate) return time;
  return `${d.toLocaleDateString([], { day: "2-digit", month: "short" })} ${time}`;
}

/** "14:05" (24-hour clock, used on chart axes so 1 PM and 1 AM are never mixed up) */
export function formatMinute(iso) {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "-";
  return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false });
}

export function percent(value, digits = 1) {
  if (value === null || value === undefined || Number.isNaN(Number(value))) return "-";
  return `${(Number(value) * 100).toFixed(digits)}%`;
}

export function number(value) {
  if (value === null || value === undefined) return "-";
  return Number(value).toLocaleString("en-US");
}

export function bytes(n) {
  if (!n && n !== 0) return "-";
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}

const PROTOCOLS = { 6: "TCP", 17: "UDP", 1: "ICMP" };
export function protocolName(p) {
  return PROTOCOLS[p] || (p === undefined || p === null ? "-" : `IP ${p}`);
}

export function endpoint(ip, port) {
  if (!ip) return "-";
  return port || port === 0 ? `${ip}:${port}` : ip;
}

export const ACTION_LABELS = { alert_sent: "Alert sent", ip_blocked: "IP blocked", logged_only: "Logged" };

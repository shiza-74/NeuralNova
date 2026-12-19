import { useState } from "react";
import { api } from "../api.js";
import { usePolling } from "../usePolling.js";
import { formatTime } from "../format.js";
import { Card, Empty, ErrorBox } from "../components/Common.jsx";

function detailsText(details) {
  if (!details) return "";
  return Object.entries(details).map(([k, v]) => `${k}: ${typeof v === "object" ? JSON.stringify(v) : v}`).join(" · ");
}

export default function Logs() {
  const [level, setLevel] = useState("");
  const logs = usePolling(() => api.logs({ limit: 200, ...(level ? { level } : {}) }), [level]);
  return (
    <div className="page">
      <div className="page-head"><h1>System Logs</h1><span className="muted">Start/stop, logins, scans, blocks and errors</span></div>
      <Card actions={
        <select aria-label="Level" value={level} onChange={(e) => setLevel(e.target.value)}>
          <option value="">All levels</option><option>INFO</option><option>WARNING</option><option>ERROR</option>
        </select>
      }>
        <ErrorBox message={logs.error} />
        {logs.data?.length ? (
          <div className="table-wrap">
            <table className="table compact">
              <thead><tr><th>Time</th><th>Level</th><th>Event</th><th>Message</th><th>Details</th></tr></thead>
              <tbody>
                {logs.data.map((l) => (
                  <tr key={l.id}>
                    <td>{formatTime(l.timestamp, true)}</td>
                    <td><span className={`level level-${l.level.toLowerCase()}`}>{l.level}</span></td>
                    <td className="mono">{l.event}</td>
                    <td>{l.message}</td>
                    <td className="muted small ellipsis" title={detailsText(l.details)}>{detailsText(l.details)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : <Empty>No log entries.</Empty>}
      </Card>
    </div>
  );
}

import { useEffect, useState } from "react";
import { api, errorMessage } from "../api.js";
import { useLive } from "../live.jsx";
import { usePolling } from "../usePolling.js";
import { ACTION_LABELS, endpoint, formatTime, number, percent } from "../format.js";
import { Card, Empty, ErrorBox, Stat } from "../components/Common.jsx";
import { SeverityBadge, TypeBadge } from "../components/Badges.jsx";
import { SeverityChart, TrafficChart, TypeChart } from "../components/Charts.jsx";

const PERIODS = [[1, "1 hour"], [6, "6 hours"], [24, "24 hours"], [168, "7 days"]];

function MonitoringControl({ status, onChange }) {
  const [interfaces, setInterfaces] = useState([]);
  const [chosen, setChosen] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);

  useEffect(() => {
    api.interfaces().then(setInterfaces).catch(() => setInterfaces([]));
  }, []);

  const run = async (action) => {
    setBusy(true);
    setError(null);
    try {
      onChange(action === "start" ? await api.start(chosen) : await api.stop());
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  const running = status?.running;
  return (
    <Card title="Monitoring" className="control-card">
      <div className="control-row">
        <div className={`big-status ${running ? "on" : "off"}`}>
          <span className={`dot ${running ? "dot-green" : "dot-grey"}`} />
          {running ? "Running" : "Stopped"}
        </div>
        {!running && (
          <select value={chosen} onChange={(e) => setChosen(e.target.value)} aria-label="Network interface">
            <option value="">Default network ({interfaces.find((i) => i.default)?.name || "automatic"})</option>
            {interfaces.map((i) => (
              <option key={i.name} value={i.name}>{i.name}{i.ip ? ` (${i.ip})` : ""}</option>
            ))}
          </select>
        )}
        {running
          ? <button className="btn btn-danger" disabled={busy} onClick={() => run("stop")}>{busy ? "Stopping..." : "Stop Monitoring"}</button>
          : <button className="btn btn-primary" disabled={busy || status?.models !== "ready"} onClick={() => run("start")}>
              {busy ? "Starting..." : "Start Monitoring"}
            </button>}
      </div>
      {status?.models && status.models !== "ready" && (
        <p className="muted">AI models: {status.models === "loading" ? "loading, please wait..." : status.models}</p>
      )}
      <ErrorBox message={error || status?.error} />
      {running && (
        <div className="mini-stats">
          <span>Interface <b>{status.interface}</b></span>
          <span>Since <b>{formatTime(status.started_at)}</b></span>
          <span>Packets captured <b>{number(status.packets_captured)}</b></span>
          <span>Dropped <b>{number(status.packets_dropped)}</b></span>
          <span>Flows checked <b>{number(status.flows_classified)}</b></span>
          <span>Open flows <b>{number(status.open_flows)}</b></span>
          <span>Auto-block <b>{status.auto_block ? "on" : "off"}</b></span>
        </div>
      )}
    </Card>
  );
}

function RecentAlerts({ alerts }) {
  if (!alerts.length) return <Empty>No alerts since this page was opened.</Empty>;
  return (
    <ul className="alert-list">
      {alerts.slice(0, 8).map((a, i) => (
        <li key={`${a.id}-${i}`}>
          <SeverityBadge severity={a.severity} />
          <TypeBadge type={a.threat_type} />
          <span className="mono">{endpoint(a.source_ip, a.source_port)} → {endpoint(a.dest_ip, a.dest_port)}</span>
          <span className="muted">{percent(a.confidence)} · {ACTION_LABELS[a.action_taken] || a.action_taken}
            {a.count > 1 ? ` · ×${a.count}` : ""}</span>
          <span className="muted right">{formatTime(a.timestamp)}</span>
        </li>
      ))}
    </ul>
  );
}

export default function Overview() {
  const { status, setStatus, alerts, connected } = useLive();
  const [hours, setHours] = useState(24);
  const stats = usePolling(() => api.stats(hours), [hours]);
  const data = stats.data;

  // /api/stats also contains the monitoring status: keep the top bar up to date. While
  // monitoring runs, the WebSocket pushes newer counters every second, so those are kept.
  useEffect(() => {
    if (!data?.monitoring) return;
    if (connected && data.monitoring.running && status?.running) return;
    setStatus(data.monitoring);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [data, setStatus]);
  const current = status || data?.monitoring;

  return (
    <div className="page">
      <div className="page-head">
        <h1>Overview</h1>
        <div className="segmented" role="group" aria-label="Period">
          {PERIODS.map(([h, label]) => (
            <button key={h} className={h === hours ? "active" : ""} onClick={() => setHours(h)}>{label}</button>
          ))}
        </div>
      </div>

      <MonitoringControl status={current} onChange={(s) => { setStatus(s); stats.reload(); }} />
      <ErrorBox message={stats.error} />

      <div className="stats-row">
        <Stat label="Threats detected" value={number(data?.total_threats)} tone={data?.total_threats ? "bad" : undefined} />
        {/* Flows are counted when they finish (connection closed or 120 s, as in CICFlowMeter),
            so while monitoring runs the live numbers are shown underneath. */}
        <Stat label="Flows analysed" value={number(data?.total_flows)}
          hint={current?.running ? `+${number(current.open_flows)} open now (counted when they end)` : "finished flows"} />
        <Stat label="Packets" value={number(data?.total_packets)}
          hint={current?.running ? `live: ${number(current.packets_captured)} captured this session` : "in finished flows"} />
        <Stat label="Suspicious flows" value={number(data?.suspicious_flows)} hint="model unsure (< 50%)" />
        <Stat label="IPs blocked" value={number(data?.blocked_ips_active)} tone={data?.blocked_ips_active ? "warn" : undefined} />
      </div>

      <div className="grid-2-1">
        <Card title="Network traffic">
          {data?.traffic_timeline?.length
            ? <TrafficChart timeline={data.traffic_timeline} />
            : <div className="chart chart-empty">No traffic recorded yet. Start monitoring.</div>}
        </Card>
        <Card title="Threat types"><TypeChart byType={data?.threats_by_type} /></Card>
      </div>

      <div className="grid-1-1-1">
        <Card title="Severity"><SeverityChart bySeverity={data?.threats_by_severity} /></Card>
        <Card title="Top attacking IPs">
          {data?.top_source_ips?.length ? (
            <table className="table compact">
              <tbody>
                {data.top_source_ips.slice(0, 6).map((s) => (
                  <tr key={s.ip}><td className="mono">{s.ip}</td><td className="right">{number(s.count)}</td></tr>
                ))}
              </tbody>
            </table>
          ) : <Empty>No attacks in this period.</Empty>}
        </Card>
        <Card title="Live alerts"><RecentAlerts alerts={alerts} /></Card>
      </div>
    </div>
  );
}

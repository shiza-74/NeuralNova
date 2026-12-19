import { useEffect, useState } from "react";
import { api, errorMessage } from "../api.js";
import { usePolling } from "../usePolling.js";
import { ACTION_LABELS, SEVERITIES, THREAT_TYPES, TYPE_COLORS, endpoint, formatTime, number, percent, protocolName } from "../format.js";
import { Card, Empty, ErrorBox } from "../components/Common.jsx";
import { SeverityBadge, TypeBadge } from "../components/Badges.jsx";

const PAGE_SIZE = 25;

export function ThreatDetails({ id, onClose }) {
  const [threat, setThreat] = useState(null);
  const [error, setError] = useState(null);
  const [showFeatures, setShowFeatures] = useState(false);

  useEffect(() => {
    api.threat(id).then(setThreat).catch((e) => setError(errorMessage(e)));
  }, [id]);

  useEffect(() => {
    const onKey = (e) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);

  const probs = Object.entries(threat?.probabilities || {}).sort((a, b) => b[1] - a[1]);
  const rule = threat?.model_used === "Rule";        // rule-based check (port scan or flood), not one flow
  const ruleText = threat?.threat_type === "DoS"
    ? "Rule: a flood of connection requests to one computer in a short time"
    : "Rule: connection requests to many ports of one computer in a short time";
  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal" role="dialog" aria-label="Threat details" onClick={(e) => e.stopPropagation()}>
        <div className="card-head">
          <h2>Threat details</h2>
          <button className="btn btn-ghost btn-small" onClick={onClose}>Close</button>
        </div>
        <ErrorBox message={error} />
        {!threat && !error && <p className="muted">Loading...</p>}
        {threat && (
          <>
            <dl className="details">
              <dt>Type</dt><dd><TypeBadge type={threat.threat_type} /> <SeverityBadge severity={threat.severity} /></dd>
              <dt>Time</dt><dd>{formatTime(threat.timestamp, true)}</dd>
              <dt>Source</dt><dd className="mono">{endpoint(threat.source_ip, threat.source_port)}</dd>
              <dt>Destination</dt><dd className="mono">{endpoint(threat.dest_ip, threat.dest_port)}</dd>
              <dt>Protocol</dt><dd>{protocolName(threat.protocol)} · {number(threat.packets)} {rule ? "connection requests" : "packets"}</dd>
              <dt>Confidence</dt><dd>{percent(threat.confidence)} ({threat.model_used})</dd>
              <dt>Result</dt><dd>{rule ? ruleText
                : threat.final ? "Final (flow finished)" : "Early check (flow still open)"}
                {threat.suspicious ? " · suspicious" : ""}</dd>
              <dt>Action</dt><dd>{ACTION_LABELS[threat.action_taken] || threat.action_taken}</dd>
              <dt>Flow ID</dt><dd className="mono small">{threat.flow_id}</dd>
            </dl>
            <h3>{rule ? "Rule result" : "Model probabilities"}</h3>
            <div className="prob-list">
              {probs.map(([cls, p]) => (
                <div key={cls} className="prob">
                  <span>{cls}</span>
                  <div className="prob-bar"><div style={{ width: `${p * 100}%`, background: TYPE_COLORS[cls] || "#64748b" }} /></div>
                  <span className="right">{percent(p)}</span>
                </div>
              ))}
            </div>
            {threat.raw_features && (
              <>
                <button className="btn btn-ghost btn-small" onClick={() => setShowFeatures((v) => !v)}>
                  {showFeatures ? "Hide" : "Show"} {rule ? "the rule details" : `the ${Object.keys(threat.raw_features).length} flow features`}
                </button>
                {showFeatures && (
                  <table className="table compact features">
                    <tbody>
                      {Object.entries(threat.raw_features).map(([k, v]) => (
                        <tr key={k}><td>{k}</td><td className="right mono">{typeof v === "number" ? Number(v.toFixed(4)) : String(v)}</td></tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </>
            )}
          </>
        )}
      </div>
    </div>
  );
}

export default function Threats() {
  const [filters, setFilters] = useState({ threat_type: "", severity: "", source_ip: "", hours: "" });
  const [ipInput, setIpInput] = useState("");
  const [page, setPage] = useState(1);
  const [selected, setSelected] = useState(null);

  const params = { page, page_size: PAGE_SIZE };
  Object.entries(filters).forEach(([k, v]) => { if (v) params[k] = v; });
  const { data, error, loading } = usePolling(() => api.threats(params), [JSON.stringify(params)]);

  const setFilter = (key, value) => { setFilters((f) => ({ ...f, [key]: value })); setPage(1); };
  const pages = data ? Math.max(1, Math.ceil(data.total / PAGE_SIZE)) : 1;

  return (
    <div className="page">
      <div className="page-head"><h1>Threats</h1><span className="muted">Updates every 5 seconds</span></div>
      <Card>
        <div className="filters">
          <select aria-label="Threat type" value={filters.threat_type} onChange={(e) => setFilter("threat_type", e.target.value)}>
            <option value="">All attack types</option>
            {THREAT_TYPES.map((t) => <option key={t}>{t}</option>)}
          </select>
          <select aria-label="Severity" value={filters.severity} onChange={(e) => setFilter("severity", e.target.value)}>
            <option value="">All severities</option>
            {SEVERITIES.map((s) => <option key={s}>{s}</option>)}
          </select>
          <select aria-label="Period" value={filters.hours} onChange={(e) => setFilter("hours", e.target.value)}>
            <option value="">All time</option>
            <option value="1">Last hour</option>
            <option value="24">Last 24 hours</option>
            <option value="168">Last 7 days</option>
          </select>
          <form onSubmit={(e) => { e.preventDefault(); setFilter("source_ip", ipInput.trim()); }}>
            <input placeholder="Source IP" value={ipInput} onChange={(e) => setIpInput(e.target.value)} aria-label="Source IP" />
            <button className="btn btn-ghost btn-small" type="submit">Filter</button>
          </form>
          {data && <span className="muted right">{number(data.total)} found</span>}
        </div>
        <ErrorBox message={error} />
        {!loading && data && !data.items.length ? <Empty>No threats match these filters.</Empty> : (
          <div className="table-wrap">
            <table className="table clickable">
              <thead>
                <tr><th>Time</th><th>Type</th><th>Severity</th><th>Confidence</th><th>Source</th><th>Destination</th>
                  <th>Protocol</th><th>Model</th><th>Action</th></tr>
              </thead>
              <tbody>
                {(data?.items || []).map((t) => (
                  <tr key={t.id} onClick={() => setSelected(t.id)} title="Click for details">
                    <td>{formatTime(t.timestamp, true)}{!t.final && <span className="tag">early</span>}</td>
                    <td><TypeBadge type={t.threat_type} /></td>
                    <td><SeverityBadge severity={t.severity} />{t.suspicious && <span className="tag">unsure</span>}</td>
                    <td>{percent(t.confidence)}</td>
                    <td className="mono">{endpoint(t.source_ip, t.source_port)}</td>
                    <td className="mono">{endpoint(t.dest_ip, t.dest_port)}</td>
                    <td>{protocolName(t.protocol)}</td>
                    <td>{t.model_used}</td>
                    <td>{ACTION_LABELS[t.action_taken] || t.action_taken}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <div className="pager">
          <button className="btn btn-ghost btn-small" disabled={page <= 1} onClick={() => setPage((p) => p - 1)}>Previous</button>
          <span>Page {page} of {pages}</span>
          <button className="btn btn-ghost btn-small" disabled={page >= pages} onClick={() => setPage((p) => p + 1)}>Next</button>
        </div>
      </Card>
      {selected && <ThreatDetails id={selected} onClose={() => setSelected(null)} />}
    </div>
  );
}

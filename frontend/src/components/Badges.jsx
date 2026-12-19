import { SEVERITY_COLORS, TYPE_COLORS } from "../format.js";

export function SeverityBadge({ severity }) {
  if (!severity) return null;
  return <span className="badge" style={{ background: SEVERITY_COLORS[severity] }}>{severity}</span>;
}

export function TypeBadge({ type }) {
  return (
    <span className="type-badge">
      <span className="swatch" style={{ background: TYPE_COLORS[type] || "#64748b" }} />
      {type}
    </span>
  );
}

const VERDICT_CLASS = {
  Malicious: "verdict-bad", Phishing: "verdict-bad", Suspicious: "verdict-warn",
  Clean: "verdict-ok", Safe: "verdict-ok", Unknown: "verdict-grey", Pending: "verdict-grey",
};
export function VerdictBadge({ verdict }) {
  return <span className={`verdict ${VERDICT_CLASS[verdict] || "verdict-grey"}`}>{verdict}</span>;
}

// Chart.js charts (SDD 3.7): traffic volume, threat type distribution, timeline
import {
  ArcElement, BarElement, CategoryScale, Chart as ChartJS, Filler, Legend, LinearScale, LineElement,
  PointElement, Tooltip,
} from "chart.js";
import { Bar, Doughnut, Line } from "react-chartjs-2";
import { SEVERITIES, SEVERITY_COLORS, THREAT_TYPES, TYPE_COLORS, formatMinute, withGaps } from "../format.js";

ChartJS.register(ArcElement, BarElement, CategoryScale, Filler, Legend, LinearScale, LineElement, PointElement, Tooltip);
ChartJS.defaults.color = "#94a3b8";
ChartJS.defaults.borderColor = "rgba(148,163,184,0.15)";
ChartJS.defaults.font.family = "Segoe UI, system-ui, sans-serif";

const base = { responsive: true, maintainAspectRatio: false, animation: false };

export function TrafficChart({ timeline: raw }) {
  const timeline = withGaps(raw);
  const first = raw[0] && new Date(raw[0].minute).toDateString();
  const manyDays = raw.some((p) => new Date(p.minute).toDateString() !== first);
  const labels = timeline.map((p) => (p.gap ? "…" : formatMinute(p.minute, manyDays)));
  // a minute with a break on both sides has no line, so it is drawn as a dot
  const alone = (ctx) => {
    const i = ctx.dataIndex;
    return (i === 0 || timeline[i - 1].gap) && (i === timeline.length - 1 || timeline[i + 1].gap) ? 3 : 0;
  };
  const attacks = timeline.map((p) => (p.gap ? null :
    Object.entries(p.by_type || {}).reduce((sum, [type, n]) => (type === "Normal" ? sum : sum + n), 0)));
  const data = {
    labels,
    datasets: [
      { label: "Flows per minute", data: timeline.map((p) => (p.gap ? null : p.flows)), borderColor: "#14b8a6",
        backgroundColor: "rgba(20,184,166,0.15)", fill: true, tension: 0.3, pointRadius: alone,
        pointBackgroundColor: "#14b8a6", yAxisID: "y" },
      { label: "Attack flows", data: attacks, borderColor: "#dc2626", backgroundColor: "#dc2626",
        tension: 0.3, pointRadius: 2, yAxisID: "y" },
    ],
  };
  const options = { ...base, interaction: { mode: "index", intersect: false },
    scales: { y: { beginAtZero: true, ticks: { precision: 0 } }, x: { ticks: { maxTicksLimit: 12 } } } };
  return <div className="chart"><Line data={data} options={options} /></div>;
}

export function TypeChart({ byType }) {
  const total = THREAT_TYPES.reduce((s, t) => s + (byType?.[t] || 0), 0);
  if (!total) return <div className="chart chart-empty">No attacks in this period</div>;
  const data = {
    labels: THREAT_TYPES,
    datasets: [{ data: THREAT_TYPES.map((t) => byType[t] || 0),
      backgroundColor: THREAT_TYPES.map((t) => TYPE_COLORS[t]), borderWidth: 0 }],
  };
  return (
    <div className="chart">
      <Doughnut data={data} options={{ ...base, cutout: "62%", plugins: { legend: { position: "right" } } }} />
    </div>
  );
}

export function SeverityChart({ bySeverity }) {
  const data = {
    labels: SEVERITIES,
    datasets: [{ label: "Threats", data: SEVERITIES.map((s) => bySeverity?.[s] || 0),
      backgroundColor: SEVERITIES.map((s) => SEVERITY_COLORS[s]), borderRadius: 4 }],
  };
  const options = { ...base, plugins: { legend: { display: false } },
    scales: { y: { beginAtZero: true, ticks: { precision: 0 } } } };
  return <div className="chart"><Bar data={data} options={options} /></div>;
}

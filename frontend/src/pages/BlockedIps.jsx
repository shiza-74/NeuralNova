import { useState } from "react";
import { api, errorMessage } from "../api.js";
import { useLive } from "../live.jsx";
import { usePolling } from "../usePolling.js";
import { formatTime } from "../format.js";
import { Card, Empty, ErrorBox } from "../components/Common.jsx";

export default function BlockedIps() {
  const { blockedVersion, addToast } = useLive();
  const [history, setHistory] = useState(false);
  const [error, setError] = useState(null);
  const [busyIp, setBusyIp] = useState(null);
  const list = usePolling(() => api.blockedIps(history), [history, blockedVersion]);

  const unblock = async (ip) => {
    if (!window.confirm(`Remove the firewall block for ${ip}?`)) return;
    setBusyIp(ip); setError(null);
    try {
      await api.unblock(ip);
      addToast({ kind: "info", title: `IP unblocked: ${ip}` });
      list.reload();
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusyIp(null);
    }
  };

  return (
    <div className="page">
      <div className="page-head"><h1>Blocked IPs</h1><span className="muted">Blocked in Windows Firewall by the automatic response (FR008)</span></div>
      <Card actions={
        <label className="check"><input type="checkbox" checked={history} onChange={(e) => setHistory(e.target.checked)} /> Show unblocked too</label>
      }>
        <ErrorBox message={error || list.error} />
        {list.data?.length ? (
          <table className="table">
            <thead><tr><th>IP address</th><th>Reason</th><th>Blocked at</th><th>Status</th><th /></tr></thead>
            <tbody>
              {list.data.map((b) => (
                <tr key={b.id}>
                  <td className="mono">{b.ip_address}</td>
                  <td>{b.reason}</td>
                  <td>{formatTime(b.blocked_at, true)}</td>
                  <td>{b.is_active ? <span className="pill pill-bad">Blocked</span> : <span className="pill">Unblocked {formatTime(b.unblocked_at, true)}</span>}</td>
                  <td className="right">{b.is_active && (
                    <button className="btn btn-ghost btn-small" disabled={busyIp === b.ip_address} onClick={() => unblock(b.ip_address)}>
                      {busyIp === b.ip_address ? "Unblocking..." : "Unblock"}
                    </button>)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : <Empty>{history ? "No IP has been blocked yet." : "No IP is blocked at the moment."}</Empty>}
      </Card>
    </div>
  );
}

import { useState } from "react";
import { api, errorMessage } from "../api.js";
import { usePolling } from "../usePolling.js";
import { formatTime, percent } from "../format.js";
import { Card, Empty, ErrorBox } from "../components/Common.jsx";
import { VerdictBadge } from "../components/Badges.jsx";

const SOURCES = {
  NLP_Fallback: "NLP model (URL text analysis)",
  Allowlist: "Official domain of a well-known service",
  PhishTank: "PhishTank database of verified phishing sites",
};

export default function PhishingChecker() {
  const [url, setUrl] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const [result, setResult] = useState(null);
  const history = usePolling(api.urlChecks, [], 0);

  const check = async (e) => {
    e.preventDefault();
    if (!url.trim()) return;
    setBusy(true); setError(null); setResult(null);
    try {
      setResult(await api.scanUrl(url.trim()));
      history.reload();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="page">
      <div className="page-head"><h1>Phishing Checker</h1><span className="muted">Never open a link you are not sure about: paste it here instead</span></div>
      <div className="grid-1-1">
        <Card title="Check a link">
          <form className="form inline" onSubmit={check}>
            <input value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://example.com/login" aria-label="URL to check" />
            <button className="btn btn-primary" type="submit" disabled={busy || !url.trim()}>{busy ? "Checking..." : "Check"}</button>
          </form>
          <ErrorBox message={error} />
          {result && (
            <div className={`result result-${result.verdict.toLowerCase()}`}>
              <div className="result-head">
                <VerdictBadge verdict={result.verdict} />
                <strong className="ellipsis">{result.url}</strong>
              </div>
              <p>{result.verdict === "Phishing" ? "Do not open this link or enter any password on it." : "No signs of phishing were found."}
                {" "}Confidence {percent(result.confidence)}.</p>
              <dl className="details">
                <dt>Checked by</dt><dd>{SOURCES[result.source] || result.source}</dd>
                {result.details?.domain && (<><dt>Domain</dt><dd className="mono">{result.details.domain}</dd></>)}
                {result.details?.note && result.details.note !== (SOURCES[result.source] || result.source) && (<><dt>Note</dt><dd>{result.details.note}</dd></>)}
              </dl>
              {result.details?.signals?.length > 0 && (
                <>
                  <h3>Warning signs</h3>
                  <ul className="signals">{result.details.signals.map((s) => <li key={s}>{s}</li>)}</ul>
                </>
              )}
            </div>
          )}
        </Card>
        <Card title="Recent checks">
          <ErrorBox message={history.error} />
          {history.data?.length ? (
            <div className="table-wrap"><table className="table compact">
              <thead><tr><th>Time</th><th>URL</th><th>Verdict</th><th>Confidence</th></tr></thead>
              <tbody>
                {history.data.map((u) => (
                  <tr key={u.id}>
                    <td>{formatTime(u.timestamp, true)}</td>
                    <td className="ellipsis mono" title={u.url}>{u.url}</td>
                    <td><VerdictBadge verdict={u.verdict} /></td>
                    <td>{percent(u.confidence)}</td>
                  </tr>
                ))}
              </tbody>
            </table></div>
          ) : <Empty>No links checked yet.</Empty>}
        </Card>
      </div>
    </div>
  );
}

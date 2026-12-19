import { useLive } from "../live.jsx";

// In-app toast alerts for HIGH / CRITICAL threats and blocked IPs (SDD 3.7)
export default function Toasts() {
  const { toasts, removeToast } = useLive();
  return (
    <div className="toasts" role="status" aria-live="polite">
      {toasts.map((t) => (
        <div key={t.id} className={`toast toast-${t.kind}`}>
          <div>
            <strong>{t.title}</strong>
            {t.body && <p>{t.body}</p>}
          </div>
          <button className="toast-close" aria-label="Close" onClick={() => removeToast(t.id)}>×</button>
        </div>
      ))}
    </div>
  );
}

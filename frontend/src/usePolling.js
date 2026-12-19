import { useCallback, useEffect, useRef, useState } from "react";
import { errorMessage } from "./api.js";

export const REFRESH_MS = 5000; // SDD 3.7: auto-refresh every 5 seconds

/** Calls `load` now and every `interval` ms; returns {data, error, loading, reload}. */
export function usePolling(load, deps = [], interval = REFRESH_MS) {
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(true);
  const loadRef = useRef(load);
  loadRef.current = load;

  const reload = useCallback(async () => {
    try {
      setData(await loadRef.current());
      setError(null);
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    setLoading(true);
    reload();
    if (!interval) return undefined;
    const timer = setInterval(() => {
      if (!document.hidden) reload();          // no calls while the tab is hidden
    }, interval);
    return () => clearInterval(timer);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [reload, interval, ...deps]);

  return { data, error, loading, reload };
}

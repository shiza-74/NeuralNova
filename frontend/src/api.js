// REST client (SDD 3.7: Axios). Every backend answer has the shape
// {status, data, timestamp, error_code, message?}; api calls return `data`.
import axios from "axios";

const ACCESS = "nn_access";
const REFRESH = "nn_refresh";
const USER = "nn_user";

// sessionStorage: the login ends when the browser tab is closed
export const tokens = {
  get access() { return sessionStorage.getItem(ACCESS); },
  get refresh() { return sessionStorage.getItem(REFRESH); },
  get user() { return sessionStorage.getItem(USER); },
  save({ access_token, refresh_token, username }) {
    if (access_token) sessionStorage.setItem(ACCESS, access_token);
    if (refresh_token) sessionStorage.setItem(REFRESH, refresh_token);
    if (username) sessionStorage.setItem(USER, username);
  },
  clear() { [ACCESS, REFRESH, USER].forEach((k) => sessionStorage.removeItem(k)); },
};

export const http = axios.create({ baseURL: "/", timeout: 120000 });

let onLoggedOut = () => {};
export function setLoggedOutHandler(fn) { onLoggedOut = fn; }

http.interceptors.request.use((config) => {
  if (tokens.access && !config.url.startsWith("/api/auth/login")) {
    config.headers.Authorization = `Bearer ${tokens.access}`;
  }
  return config;
});

let refreshing = null;
http.interceptors.response.use(
  (response) => response,
  async (error) => {
    const { config, response } = error;
    const code = response?.data?.error_code;
    // an expired access token is renewed once with the refresh token, then the call is repeated
    if (response?.status === 401 && code === "TOKEN_EXPIRED" && tokens.refresh && !config._retried) {
      config._retried = true;
      try {
        refreshing = refreshing || axios.post("/api/auth/refresh", { refresh_token: tokens.refresh });
        const { data } = await refreshing;
        tokens.save(data.data);
        return http(config);
      } catch {
        tokens.clear();
        onLoggedOut();
      } finally {
        refreshing = null;
      }
    } else if (response?.status === 401 && !config.url.startsWith("/api/auth/login")) {
      tokens.clear();
      onLoggedOut();
    }
    return Promise.reject(error);
  },
);

/** Readable message for any failed call. */
export function errorMessage(error) {
  const body = error?.response?.data;
  if (body?.message) return body.message;
  if (error?.code === "ECONNABORTED") return "The backend took too long to answer.";
  if (!error?.response) return "Cannot reach the backend. Is uvicorn running?";
  return `Error ${error.response.status}`;
}

const get = (url, params) => http.get(url, { params }).then((r) => r.data.data);
const post = (url, body, config) => http.post(url, body, config).then((r) => r.data.data);

export const api = {
  login: (username, password) => post("/api/auth/login", { username, password }),
  health: () => get("/api/health"),
  status: () => get("/api/monitoring/status"),
  interfaces: () => get("/api/monitoring/interfaces"),
  start: (iface) => post("/api/monitoring/start", iface ? { interface: iface } : {}),
  stop: () => post("/api/monitoring/stop"),
  stats: (hours) => get("/api/stats", { hours }),
  threats: (params) => get("/api/threats", params),
  threat: (id) => get(`/api/threats/${encodeURIComponent(id)}`),
  blockedIps: (includeHistory) => get("/api/blocked-ips", { include_history: includeHistory }),
  unblock: (ip) => http.delete(`/api/blocked-ips/${encodeURIComponent(ip)}`).then((r) => r.data.data),
  logs: (params) => get("/api/logs", params),
  scanUrl: (url) => post("/api/scan/url", { url }),
  scanFile: (file, uploadUnknown) => {
    const form = new FormData();
    form.append("file", file);
    form.append("upload_unknown", uploadUnknown ? "true" : "false");
    return post("/api/scan/file", form, { timeout: 300000 });
  },
  fileScans: () => get("/api/scan/files"),
  urlChecks: () => get("/api/scan/urls"),
};

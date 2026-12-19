import { act, render, screen } from "@testing-library/react";
import { tokens } from "../api.js";
import { LiveProvider, useLive } from "../live.jsx";
import Toasts from "../components/Toasts.jsx";

// Fake browser WebSocket: lets the test "send" messages from the backend
class FakeSocket {
  static last = null;
  constructor(url) { this.url = url; this.readyState = 1; this.sent = []; FakeSocket.last = this; setTimeout(() => this.onopen?.(), 0); }
  send(text) { this.sent.push(text); }
  close() { this.readyState = 3; }
  receive(message) { this.onmessage?.({ data: JSON.stringify(message) }); }
}

function Show() {
  const { status, alerts, connected } = useLive();
  return <div>
    <span data-testid="connected">{String(connected)}</span>
    <span data-testid="status">{status ? (status.running ? "running" : "stopped") : "none"}</span>
    <span data-testid="alerts">{alerts.length}</span>
  </div>;
}

beforeEach(() => { globalThis.WebSocket = FakeSocket; tokens.save({ access_token: "tok", username: "admin" }); });

test("WebSocket messages update status, alerts and toasts", async () => {
  render(<LiveProvider enabled><Show /><Toasts /></LiveProvider>);
  await act(() => new Promise((r) => setTimeout(r, 5)));
  expect(FakeSocket.last.url).toMatch(/\/ws\/alerts$/);          // no token in the URL
  expect(JSON.parse(FakeSocket.last.sent[0])).toEqual({ type: "auth", token: "tok" });
  expect(screen.getByTestId("connected")).toHaveTextContent("true");

  act(() => FakeSocket.last.receive({ type: "status", data: { running: true } }));
  expect(screen.getByTestId("status")).toHaveTextContent("running");

  // MEDIUM: kept in the list, no pop-up
  act(() => FakeSocket.last.receive({ type: "alert", data: { severity: "MEDIUM", threat_type: "Port Scan", source_ip: "1.1.1.1", dest_ip: "2.2.2.2", count: 1 } }));
  expect(screen.getByTestId("alerts")).toHaveTextContent("1");
  expect(screen.queryByText(/Port Scan detected/)).not.toBeInTheDocument();

  // HIGH / CRITICAL: pop-up toast (SDD 3.7)
  act(() => FakeSocket.last.receive({ type: "alert", data: { severity: "CRITICAL", threat_type: "DDoS", source_ip: "6.6.6.6", dest_ip: "2.2.2.2", count: 3 } }));
  expect(screen.getByText("CRITICAL: DDoS detected")).toBeInTheDocument();
  expect(screen.getByText("From 6.6.6.6 to 2.2.2.2 (3 times)")).toBeInTheDocument();

  act(() => FakeSocket.last.receive({ type: "ip_blocked", data: { ip_address: "6.6.6.6", reason: "DDoS" } }));
  expect(screen.getByText("IP blocked: 6.6.6.6")).toBeInTheDocument();
});

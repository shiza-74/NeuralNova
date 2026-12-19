import { render, screen, waitFor, act, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";

vi.mock("../api.js", async (original) => {
  const real = await original();
  return {
    ...real,
    api: {
      login: vi.fn(),
      scanUrl: vi.fn(),
      urlChecks: vi.fn().mockResolvedValue([]),
      scanFile: vi.fn(),
      fileScans: vi.fn().mockResolvedValue([]),
      threats: vi.fn(),
      threat: vi.fn(),
      blockedIps: vi.fn().mockResolvedValue([]),
      unblock: vi.fn(),
    },
  };
});

import { api } from "../api.js";
import { AuthProvider } from "../auth.jsx";
import { LiveProvider, useLive } from "../live.jsx";
import Login from "../pages/Login.jsx";
import PhishingChecker from "../pages/PhishingChecker.jsx";
import MalwareScanner from "../pages/MalwareScanner.jsx";
import Threats from "../pages/Threats.jsx";
import Toasts from "../components/Toasts.jsx";

function withProviders(ui) {
  return render(
    <AuthProvider>
      <LiveProvider enabled={false}>
        <MemoryRouter>{ui}</MemoryRouter>
      </LiveProvider>
    </AuthProvider>,
  );
}

beforeEach(() => vi.clearAllMocks());

test("login shows the backend error message", async () => {
  api.login.mockRejectedValue({ response: { status: 401, data: { message: "Wrong username or password." } } });
  withProviders(<Login />);
  await userEvent.type(screen.getByLabelText("Password"), "nope12345");
  await userEvent.click(screen.getByRole("button", { name: "Sign in" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("Wrong username or password.");
  expect(api.login).toHaveBeenCalledWith("admin", "nope12345");
});

test("phishing checker shows verdict, confidence and warning signs", async () => {
  api.scanUrl.mockResolvedValue({
    url: "http://meezan-bank-online-verify.com/update/account", verdict: "Phishing", confidence: 0.97,
    phishing_probability: 0.97, source: "NLP_Fallback",
    details: { domain: "meezan-bank-online-verify.com", signals: ["Contains words often used in phishing: verify"] },
  });
  withProviders(<PhishingChecker />);
  await userEvent.type(screen.getByLabelText("URL to check"), "meezan-bank-online-verify.com/update/account");
  await userEvent.click(screen.getByRole("button", { name: "Check" }));
  expect(await screen.findByText("Phishing")).toBeInTheDocument();
  expect(screen.getByText(/Confidence 97.0%/)).toBeInTheDocument();
  expect(screen.getByText(/Contains words often used in phishing/)).toBeInTheDocument();
  expect(screen.getByText("NLP model (URL text analysis)")).toBeInTheDocument();
});

test("malware scanner sends the file and the upload choice", async () => {
  api.scanFile.mockResolvedValue({
    file_name: "notepad.exe", sha256: "da58", md5: "6f51", size: 200704, verdict: "Clean", engine_hits: 0,
    suspicious_hits: 0, total_engines: 69, vt_report_url: "https://www.virustotal.com/gui/file/da58",
    source: "VirusTotal", details: { type: "Win32 EXE" },
  });
  withProviders(<MalwareScanner />);
  const file = new File(["MZ"], "notepad.exe", { type: "application/octet-stream" });
  await userEvent.upload(screen.getByLabelText("File to scan"), file);
  await userEvent.click(screen.getByRole("button", { name: "Scan file" }));
  expect(await screen.findByText("Clean")).toBeInTheDocument();
  expect(screen.getByText(/antivirus engines report this file as malicious/)).toHaveTextContent("0 of 69");
  expect(api.scanFile).toHaveBeenCalledWith(file, false);
});

test("threat table lists threats and opens the details", async () => {
  api.threats.mockResolvedValue({ total: 1, page: 1, page_size: 25, items: [{
    id: "t1", timestamp: "2026-12-19T09:00:00+00:00", threat_type: "Port Scan", severity: "MEDIUM", confidence: 0.98,
    model_used: "RF", source_ip: "205.174.165.73", source_port: 45000, dest_ip: "192.168.10.50", dest_port: 22,
    protocol: 6, action_taken: "logged_only", final: true, suspicious: false }] });
  api.threat.mockResolvedValue({ id: "t1", threat_type: "Port Scan", severity: "MEDIUM", confidence: 0.98,
    model_used: "RF", source_ip: "205.174.165.73", dest_ip: "192.168.10.50", protocol: 6, packets: 2, final: true,
    probabilities: { "Port Scan": 0.98, Normal: 0.02 }, raw_features: { "Flow Duration": 51 } });
  withProviders(<Threats />);
  const row = await screen.findByText("205.174.165.73:45000");
  expect(within(row.closest("tr")).getByText("MEDIUM")).toBeInTheDocument();
  await userEvent.click(row);
  expect(await screen.findByRole("dialog", { name: "Threat details" })).toBeInTheDocument();
  await waitFor(() => expect(screen.getByText("Show the 1 flow features")).toBeInTheDocument());
});

test("toasts appear and can be closed", async () => {
  let live;
  function Grab() { live = useLive(); return null; }
  render(<LiveProvider enabled={false}><Grab /><Toasts /></LiveProvider>);
  act(() => live.addToast({ kind: "critical", title: "CRITICAL: DDoS detected", body: "From 1.2.3.4" }));
  expect(screen.getByText("CRITICAL: DDoS detected")).toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "Close" }));
  expect(screen.queryByText("CRITICAL: DDoS detected")).not.toBeInTheDocument();
});

test("a rule result shows the IP only and the rule details", async () => {
  api.threats.mockResolvedValue({ total: 1, page: 1, page_size: 25, items: [{
    id: "r1", timestamp: "2026-12-19T09:00:00+00:00", threat_type: "Port Scan", severity: "MEDIUM", confidence: 1,
    model_used: "Rule", source_ip: "192.168.1.7", source_port: null, dest_ip: "192.168.1.10", dest_port: null,
    protocol: 6, action_taken: "logged_only", final: true, suspicious: false }] });
  api.threat.mockResolvedValue({ id: "r1", threat_type: "Port Scan", severity: "MEDIUM", confidence: 1,
    model_used: "Rule", source_ip: "192.168.1.7", source_port: null, dest_ip: "192.168.1.10", dest_port: null,
    protocol: 6, packets: 30, final: true, probabilities: { "Port Scan": 1 },
    raw_features: { "Different ports": 20, "Connection requests (SYN)": 30 } });
  withProviders(<Threats />);
  const row = await screen.findByText("192.168.1.7");                  // no ":0" or ":null"
  await userEvent.click(row);
  expect(await screen.findByText("Rule result")).toBeInTheDocument();
  expect(screen.getByText("Show the rule details")).toBeInTheDocument();
  expect(screen.getByText(/30 connection requests/)).toBeInTheDocument();
});

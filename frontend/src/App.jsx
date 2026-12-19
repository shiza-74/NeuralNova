import { HashRouter, Navigate, Route, Routes } from "react-router-dom";
import { AuthProvider, useAuth } from "./auth.jsx";
import { LiveProvider } from "./live.jsx";
import Layout from "./components/Layout.jsx";
import Login from "./pages/Login.jsx";
import Overview from "./pages/Overview.jsx";
import Threats from "./pages/Threats.jsx";
import MalwareScanner from "./pages/MalwareScanner.jsx";
import PhishingChecker from "./pages/PhishingChecker.jsx";
import BlockedIps from "./pages/BlockedIps.jsx";
import Logs from "./pages/Logs.jsx";

function Routed() {
  const { user } = useAuth();
  if (!user) return <Login />;
  return (
    <LiveProvider enabled={Boolean(user)}>
      <Layout>
        <Routes>
          <Route path="/" element={<Overview />} />
          <Route path="/threats" element={<Threats />} />
          <Route path="/malware" element={<MalwareScanner />} />
          <Route path="/phishing" element={<PhishingChecker />} />
          <Route path="/blocked" element={<BlockedIps />} />
          <Route path="/logs" element={<Logs />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </Layout>
    </LiveProvider>
  );
}

// HashRouter (#/threats): the pages also work when FastAPI serves the built dashboard
export default function App() {
  return (
    <AuthProvider>
      <HashRouter>
        <Routed />
      </HashRouter>
    </AuthProvider>
  );
}

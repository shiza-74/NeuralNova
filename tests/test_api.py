"""Step 7 tests: FastAPI backend (MOD-06), monitoring service and auto-block (FR001-FR010).

The real backend is started with a separate test database, the real AI models
and a fake packet sniffer that "captures" an nmap-like port scan. Firewall
rules are only simulated (dry run), so nothing on this computer is blocked.

Run from the project root (with venv active):
    pytest -v
"""
import json
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone

import bcrypt
import jwt
import pytest
from fastapi.testclient import TestClient
from scapy.all import IP, TCP, Ether
from starlette.websockets import WebSocketDisconnect

import config
from main import create_app
from modules.capture import CaptureError, PacketParser
from modules.database import Database, DatabaseError
from modules.detector import Detection
from modules.features import FEATURE_NAMES
from modules.firewall import Firewall, is_special_address
from modules import monitor as monitor_module
from modules.monitor import MonitoringService
from routers.common import limiter

PASSWORD = "Test-Password-123"
ATTACKER, VICTIM = "205.174.165.73", "192.168.10.50"


@pytest.fixture(scope="module", autouse=True)
def settings():
    mp = pytest.MonkeyPatch()
    mp.setattr(config, "ADMIN_USERNAME", "admin")
    mp.setattr(config, "ADMIN_PASSWORD_HASH", bcrypt.hashpw(PASSWORD.encode(), bcrypt.gensalt(4)).decode())
    mp.setattr(config, "JWT_SECRET_KEY", "x" * 64)
    mp.setattr(config, "AUTO_BLOCK_ENABLED", True)
    mp.setattr(config, "AUTO_BLOCK_MIN_CONFIDENCE", 0.9)
    mp.setattr(config, "PROTECTED_IPS", ["10.10.10.10"])
    mp.setattr(config, "NETWORK_INTERFACE", "")
    yield
    mp.undo()


def port_scan_packets(ports=100):
    parser, now, out = PacketParser(), time.time(), []
    for i, port in enumerate(range(1, ports + 1)):
        t = now + i * 0.0003
        out.append(parser.parse(bytes(Ether() / IP(src=ATTACKER, dst=VICTIM) / TCP(
            sport=45000, dport=port, flags="S", window=1024, options=[("MSS", 1460)])), int(t * 1e6)))
        out.append(parser.parse(bytes(Ether() / IP(src=VICTIM, dst=ATTACKER) / TCP(
            sport=port, dport=45000, flags="RA", window=0)), int((t + 0.00005) * 1e6)))
    return out


class FakeSniffer:
    """Behaves like PacketSniffer but replays a port scan instead of reading the network card."""

    fail_with: Exception | None = None

    def __init__(self, queue, interface):
        self.queue, self.interface = queue, interface
        self.packets_seen, self.error, self._thread = 0, None, None

    def start(self):
        if FakeSniffer.fail_with:
            raise FakeSniffer.fail_with

        def feed():
            for p in port_scan_packets():
                self.queue.put(p)
                self.packets_seen += 1
        self._thread = threading.Thread(target=feed, daemon=True)
        self._thread.start()

    def stop(self):
        if self._thread:
            self._thread.join(5)


def make_monitor(db, hub):
    return MonitoringService(db, hub, firewall=Firewall(dry_run=True), sniffer_factory=FakeSniffer,
                             engine_options={"early_check_idle_us": 300_000, "check_interval_s": 0.2})


@pytest.fixture(scope="module")
def db():
    database = Database(db_name=f"neuralnova_test_{uuid.uuid4().hex[:8]}")
    try:
        database.connect()
    except DatabaseError as exc:
        pytest.fail(f"MongoDB is not running. Start it, then run the tests again.\n{exc}")
    yield database
    database.drop_all()
    database.close()


@pytest.fixture(scope="module")
def client(db, model_bundle):
    # The real background loading runs, but returns the models already loaded for the tests
    mp = pytest.MonkeyPatch()
    mp.setattr(monitor_module, "ModelBundle", lambda *args, **kwargs: model_bundle)
    app = create_app(db=db, monitor_factory=make_monitor)
    with TestClient(app) as c:
        deadline = time.time() + 120
        while app.state.monitor.models_status == "loading" and time.time() < deadline:
            time.sleep(0.2)
        assert app.state.monitor.models_status == "ready"
        yield c
    mp.undo()


@pytest.fixture(autouse=True)
def fresh_state(db):
    limiter.reset()
    FakeSniffer.fail_with = None
    for name in ("threats", "system_logs", "blocked_ips", "traffic_stats"):
        db.db[name].delete_many({})


def login(client, password=PASSWORD, username="admin"):
    return client.post("/api/auth/login", json={"username": username, "password": password})


@pytest.fixture
def token(client):
    return login(client).json()["data"]["access_token"]


def auth(token):
    return {"Authorization": f"Bearer {token}"}


def assert_format(body, status="ok"):
    assert set(body) >= {"status", "data", "timestamp", "error_code"}
    assert body["status"] == status
    if status == "error":
        assert body["error_code"] and body["message"]


# ---- health and authentication --------------------------------------------------------------
def test_health_without_login(client):
    body = client.get("/api/health").json()
    assert_format(body)
    assert body["data"]["database"] == "connected"
    assert body["data"]["models"] == "ready"


def test_login_and_tokens(client):
    bad = login(client, "wrong-password")
    assert bad.status_code == 401
    assert_format(bad.json(), "error")
    assert bad.json()["error_code"] == "INVALID_CREDENTIALS"
    assert login(client, username="root").json()["error_code"] == "INVALID_CREDENTIALS"

    body = login(client).json()
    assert_format(body)
    data = body["data"]
    assert data["token_type"] == "bearer" and data["expires_in"] == 8 * 3600
    me = client.get("/api/auth/me", headers=auth(data["access_token"]))
    assert me.status_code == 200 and me.json()["data"]["username"] == "admin"

    refreshed = client.post("/api/auth/refresh", json={"refresh_token": data["refresh_token"]})
    assert refreshed.status_code == 200
    assert client.get("/api/auth/me", headers=auth(refreshed.json()["data"]["access_token"])).status_code == 200
    # the two kinds of token cannot be swapped
    assert client.get("/api/auth/me", headers=auth(data["refresh_token"])).status_code == 401
    assert client.post("/api/auth/refresh", json={"refresh_token": data["access_token"]}).status_code == 401



def test_failed_login_is_logged_without_password(client, db):
    assert login(client, "a-wrong-password-999").status_code == 401
    entry = db.system_logs.find_one({"event": "login_failed"}, sort=[("timestamp", -1)])
    assert entry is not None and entry["level"] == "WARNING"
    assert "admin" in entry["message"]
    assert "a-wrong-password-999" not in str(entry)
    assert login(client).status_code == 200
    assert db.system_logs.find_one({"event": "login"}, sort=[("timestamp", -1)]) is not None

@pytest.mark.parametrize("headers, code", [
    ({}, "NOT_AUTHENTICATED"),
    ({"Authorization": "Bearer not-a-token"}, "INVALID_TOKEN"),
])
def test_rejected_tokens(client, headers, code):
    r = client.get("/api/threats", headers=headers)
    assert r.status_code == 401 and r.json()["error_code"] == code


def test_expired_and_forged_tokens(client):
    past = datetime.now(timezone.utc) - timedelta(hours=9)
    expired = jwt.encode({"sub": "admin", "type": "access", "iat": past, "exp": past + timedelta(hours=8)},
                         config.JWT_SECRET_KEY, algorithm="HS256")
    r = client.get("/api/auth/me", headers=auth(expired))
    assert r.status_code == 401 and r.json()["error_code"] == "TOKEN_EXPIRED"
    forged = jwt.encode({"sub": "admin", "type": "access", "exp": datetime.now(timezone.utc) + timedelta(hours=1)},
                        "another-secret-key-that-is-long-enough-000000000", algorithm="HS256")
    assert client.get("/api/auth/me", headers=auth(forged)).json()["error_code"] == "INVALID_TOKEN"


def test_login_not_configured(client, monkeypatch):
    monkeypatch.setattr(config, "JWT_SECRET_KEY", "change-me")
    r = login(client)
    assert r.status_code == 503 and r.json()["error_code"] == "AUTH_NOT_CONFIGURED"


def test_login_rate_limit(client):
    codes = [login(client, "wrong").status_code for _ in range(11)]
    assert codes[:10] == [401] * 10 and codes[10] == 429
    assert login(client).json()["error_code"] == "RATE_LIMITED"


@pytest.mark.parametrize("method, path", [
    ("post", "/api/monitoring/start"), ("post", "/api/monitoring/stop"), ("get", "/api/monitoring/status"),
    ("get", "/api/monitoring/interfaces"), ("get", "/api/threats"), ("get", "/api/threats/abc"),
    ("get", "/api/stats"), ("get", "/api/blocked-ips"), ("delete", "/api/blocked-ips/1.2.3.4"),
    ("get", "/api/logs"),
])
def test_every_endpoint_needs_login(client, method, path):
    r = getattr(client, method)(path)
    assert r.status_code == 401 and r.json()["error_code"] == "NOT_AUTHENTICATED"


# ---- monitoring: fake capture -> real models -> MongoDB -> WebSocket ------------------------
def test_full_monitoring_cycle(client, token, db):
    with client.websocket_connect("/ws/alerts") as ws:
        ws.send_json({"type": "auth", "token": token})
        assert ws.receive_json()["type"] == "status"
        started = client.post("/api/monitoring/start", headers=auth(token), json={})
        assert started.status_code == 200, started.json()
        assert started.json()["data"]["running"] is True
        assert ws.receive_json() == {"type": "status", "data": started.json()["data"]}

        alert = ws.receive_json()                       # early check after 0.3 s of silence
        while alert["type"] == "status":                # live counters pushed every second
            assert alert["data"]["running"] is True
            alert = ws.receive_json()
        assert alert["type"] == "alert"
        a = alert["data"]
        assert (a["threat_type"], a["source_ip"], a["severity"]) == ("Port Scan", ATTACKER, "MEDIUM")
        assert a["action_taken"] == "logged_only"         # MEDIUM: no auto-block

        status = client.get("/api/monitoring/status", headers=auth(token)).json()["data"]
        assert status["packets_processed"] == 200
        tick = ws.receive_json()                        # the 1-second live push
        while tick["type"] != "status":
            tick = ws.receive_json()
        assert tick["data"]["running"] is True and tick["data"]["packets_processed"] == 200
        stopped = client.post("/api/monitoring/stop", headers=auth(token)).json()["data"]
        assert stopped["running"] is False

    threats = client.get("/api/threats?page_size=500", headers=auth(token)).json()["data"]
    # 100 flows classified by the models + 1 result of the port scan rule (100 ports in < 10 s)
    assert threats["total"] == 101
    assert {t["threat_type"] for t in threats["items"]} == {"Port Scan"}
    assert all(t["final"] for t in threats["items"])           # early results were made final on stop
    by_model = [t for t in threats["items"] if t["model_used"] != "Rule"]
    rule = [t for t in threats["items"] if t["model_used"] == "Rule"]
    assert len(by_model) == 100 and len(rule) == 1 and rule[0]["source_ip"] == ATTACKER
    one = client.get(f"/api/threats/{by_model[0]['id']}", headers=auth(token)).json()["data"]
    assert list(one["raw_features"]) == FEATURE_NAMES

    stats = client.get("/api/stats", headers=auth(token)).json()["data"]
    # the rule result is a threat, but not a flow: the traffic counts stay at 100
    assert stats["threats_by_type"]["Port Scan"] == 101 and stats["total_flows"] == 100
    assert stats["top_source_ips"][0] == {"ip": ATTACKER, "count": 101}
    events = [e["event"] for e in client.get("/api/logs", headers=auth(token)).json()["data"]]
    assert "monitoring_started" in events and "monitoring_stopped" in events
    assert db.get_blocked_ips() == []


def test_start_twice_and_stop_twice_are_safe(client, token):
    first = client.post("/api/monitoring/start", headers=auth(token)).json()["data"]
    second = client.post("/api/monitoring/start", headers=auth(token)).json()["data"]
    assert first["running"] and second["running"] and first["started_at"] == second["started_at"]
    assert client.post("/api/monitoring/stop", headers=auth(token)).json()["data"]["running"] is False
    assert client.post("/api/monitoring/stop", headers=auth(token)).json()["data"]["running"] is False


def test_capture_failure_is_reported(client, token, db):
    FakeSniffer.fail_with = CaptureError("Permission denied: run the backend as administrator (root).")
    r = client.post("/api/monitoring/start", headers=auth(token))
    assert r.status_code == 500 and r.json()["error_code"] == "CAPTURE_FAILED"
    assert "administrator" in r.json()["message"]
    assert db.get_logs(level="ERROR")[0]["event"] == "capture_error"


def test_unknown_interface(client, token):
    r = client.post("/api/monitoring/start", headers=auth(token), json={"interface": "no-such-card-xyz"})
    assert r.status_code == 400 and r.json()["error_code"] == "INTERFACE_NOT_FOUND"


def test_interfaces_list(client, token):
    items = client.get("/api/monitoring/interfaces", headers=auth(token)).json()["data"]
    assert items and {"name", "description", "ip", "default"} <= set(items[0])


def test_models_still_loading(db, token):
    app = create_app(db=db, monitor_factory=make_monitor, load_models=False)
    with TestClient(app) as c:
        r = c.post("/api/monitoring/start", headers=auth(token))
        assert r.status_code == 503 and r.json()["error_code"] == "MODELS_LOADING"
        assert c.get("/api/health").json()["data"]["models"] == "loading"


@pytest.mark.parametrize("first", [
    {"type": "auth", "token": "bad"},
    {"type": "ping"},
    "not json",
])
def test_websocket_needs_token(client, first):
    with pytest.raises(WebSocketDisconnect) as closed:
        with client.websocket_connect("/ws/alerts") as ws:
            ws.send_text(first if isinstance(first, str) else json.dumps(first))
            ws.receive_json()
    assert closed.value.code == 1008


def test_websocket_token_not_in_url(client, token):
    # an old-style URL token alone is not enough: the auth message is required
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect(f"/ws/alerts?token={token}") as ws:
            ws.send_text("ping")
            ws.receive_json()


# ---- auto-block (FR008) -----------------------------------------------------------------------
def detection(ip, threat="DDoS", confidence=0.99, severity="CRITICAL", final=True, suspicious=False, n=0):
    now = datetime.now(timezone.utc)
    return Detection(timestamp=now, threat_type=threat, confidence=confidence, model_used="RF",
                     severity=severity, suspicious=suspicious, final=final, flow_id=f"{ip}-x-{n}-80-6",
                     source_ip=ip, dest_ip=VICTIM, source_port=1000 + n, dest_port=80, protocol=6,
                     packets=20, flow_start=now, flow_start_us=int(now.timestamp() * 1e6) + n,
                     probabilities={threat: confidence}, raw_features={k: 0.0 for k in FEATURE_NAMES})


def test_auto_block_rules(client, token, db):
    monitor = client.app.state.monitor
    monitor.handle_detections([
        detection("198.51.100.1", n=1),                                       # sure CRITICAL -> block
        detection("198.51.100.1", n=2),                                       # same IP -> once
        detection("198.51.100.2", "DoS", 0.80, "HIGH", n=3),                  # not sure enough
        detection("198.51.100.3", "DoS", 0.99, "HIGH", final=False, n=4),     # early check only
        detection("198.51.100.4", "Port Scan", 0.99, "MEDIUM", n=5),          # MEDIUM
        detection("10.10.10.10", n=6),                                        # PROTECTED_IPS
        detection("127.0.0.1", n=7),                                          # special address
    ])
    blocked = client.get("/api/blocked-ips", headers=auth(token)).json()["data"]
    assert [b["ip_address"] for b in blocked] == ["198.51.100.1"]
    assert blocked[0]["reason"] == "DDoS" and blocked[0]["threat_id"]
    actions = {(t["source_ip"], t["source_port"]): t["action_taken"]
               for t in db.get_threats(page_size=50)["items"]}
    assert actions[("198.51.100.1", 1001)] == actions[("198.51.100.1", 1002)] == "ip_blocked"
    assert actions[("198.51.100.2", 1003)] == "alert_sent"
    assert actions[("198.51.100.3", 1004)] == "alert_sent"
    assert actions[("198.51.100.4", 1005)] == "logged_only"
    assert actions[("10.10.10.10", 1006)] == "alert_sent"
    assert actions[("127.0.0.1", 1007)] == "alert_sent"

    r = client.delete("/api/blocked-ips/198.51.100.1", headers=auth(token))
    assert r.status_code == 200 and r.json()["data"]["is_active"] is False
    assert client.get("/api/blocked-ips", headers=auth(token)).json()["data"] == []
    assert client.delete("/api/blocked-ips/198.51.100.1", headers=auth(token)).json()["error_code"] == "NOT_FOUND"
    assert client.delete("/api/blocked-ips/not-an-ip", headers=auth(token)).json()["error_code"] == "INVALID_IP"


def test_auto_block_can_be_switched_off(client, db, monkeypatch):
    monkeypatch.setattr(config, "AUTO_BLOCK_ENABLED", False)
    client.app.state.monitor.handle_detections([detection("198.51.100.9")])
    assert db.get_blocked_ips() == []


def test_firewall_safety_and_commands():
    fw = Firewall(protected_ips=["192.168.1.1"], dry_run=True, system="Windows")
    for ip in ("127.0.0.1", "0.0.0.0", "255.255.255.255", "224.0.0.251", "169.254.1.1", "nonsense"):
        assert is_special_address(ip) and not fw.can_block(ip)[0]
    assert not fw.can_block("192.168.1.1")[0]
    assert fw.can_block("192.168.1.66")[0]
    add = fw.commands("192.168.1.66", block=True)
    assert add[0][:5] == ["netsh", "advfirewall", "firewall", "add", "rule"]
    assert "name=NeuralNova-Block-192.168.1.66" in add[0] and "remoteip=192.168.1.66" in add[0]
    assert {c[6] for c in add} == {"dir=in", "dir=out"}
    assert fw.commands("192.168.1.66", block=False) == [
        ["netsh", "advfirewall", "firewall", "delete", "rule", "name=NeuralNova-Block-192.168.1.66"]]


# ---- input checks and database problems -------------------------------------------------------
def test_input_validation(client, token):
    r = client.get("/api/threats?page=0", headers=auth(token))
    assert r.status_code == 422 and r.json()["error_code"] == "VALIDATION_ERROR"
    r = client.get("/api/threats?threat_type=Virus", headers=auth(token))
    assert r.status_code == 400 and r.json()["error_code"] == "INVALID_FILTER"
    assert client.get("/api/threats/123", headers=auth(token)).json()["error_code"] == "NOT_FOUND"
    assert client.get("/api/nothing-here").json()["error_code"] == "NOT_FOUND"


def test_database_down(token):
    down = Database(uri="mongodb://127.0.0.1:1", db_name="x", timeout_ms=300)
    app = create_app(db=down, monitor_factory=make_monitor, load_models=False)
    with TestClient(app) as c:
        assert c.get("/api/health").json()["data"]["database"] == "unavailable"
        r = c.get("/api/threats", headers=auth(token))
        assert r.status_code == 503 and r.json()["error_code"] == "DATABASE_UNAVAILABLE"

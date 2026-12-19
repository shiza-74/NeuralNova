"""Step 8 tests: malware file scan (MOD-04, FR006) and phishing URL check (MOD-05, FR007).

VirusTotal and PhishTank are NOT called: a fake web session answers like the real APIs
(answers copied from the VirusTotal v3 documentation), so the tests need no API key and
no internet. The phishing model is the real trained file models/phishing_model.joblib.

Run from the project root (with venv active):
    pytest tests/test_scans.py -v
"""
import io
import json
import uuid
from pathlib import Path

import bcrypt
import pytest
from fastapi.testclient import TestClient

import config
from main import create_app
from modules.database import Database, DatabaseError
from modules.malware import (MAX_FILE_BYTES, VT_GUI, MalwareError, MalwareScanner, VirusTotalClient,
                             check_file, file_hashes, verdict_from_stats)
from modules.monitor import MonitoringService
from modules.phishing import (FEATURE_NAMES, MODEL_PATH, PhishingDetector, PhishingError, PhishingModel,
                              PhishTankClient, is_trusted, lexical_features, parse_url,
                              registered_domain)
from routers.common import limiter

PASSWORD = "Test-Password-123"
# EICAR: the harmless standard test file that every antivirus reports as a "virus". It is joined
# from two parts so that Windows Defender does not quarantine this test file; it is never written to disk.
EICAR = rb"X5O!P%@AP[4\PZX54(P^)7CC)7}$" + b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
REPORT = json.loads((Path(__file__).parent.parent / "reports" / "phishing_results.json").read_text())


# ---- fake web session ---------------------------------------------------------------------------
class FakeResponse:
    def __init__(self, status, payload=None):
        self.status_code = status
        self._payload = payload or {}

    def json(self):
        return self._payload


class FakeSession:
    """Answers queued per (method, path start). Records every call."""

    def __init__(self, answers=None, error=None):
        self.answers = answers or {}
        self.error = error
        self.calls = []

    def request(self, method, url, headers=None, timeout=None, **kwargs):
        self.calls.append((method, url, headers, kwargs))
        if self.error:
            raise self.error
        for (m, part), queue in self.answers.items():
            if m == method and part in url:
                return queue.pop(0) if len(queue) > 1 else queue[0]
        return FakeResponse(404, {"error": {"code": "NotFoundError"}})

    def post(self, url, data=None, headers=None, timeout=None):
        return self.request("POST", url, headers=headers, data=data)


def vt_file(stats, **extra):
    attrs = {"last_analysis_stats": stats, "type_description": "Win32 EXE", "names": ["setup.exe"],
             "last_analysis_results": {"EngineA": {"category": "malicious", "result": "Trojan.Gen"},
                                       "EngineB": {"category": "undetected", "result": None}}, **extra}
    return FakeResponse(200, {"data": {"type": "file", "attributes": attrs}})


CLEAN = {"malicious": 0, "suspicious": 0, "undetected": 60, "harmless": 0, "type-unsupported": 10}
INFECTED = {"malicious": 55, "suspicious": 1, "undetected": 10, "harmless": 0}


def scanner_with(answers=None, error=None, db=None, **kw):
    session = FakeSession(answers, error)
    client = VirusTotalClient("test-key", session=session, sleep=lambda s: None, backoff_s=0.01)
    scanner = MalwareScanner(db=db, client=client, sleep=lambda s: None, poll_interval_s=1, poll_timeout_s=3, **kw)
    return scanner, session


# ---- MOD-04: checks before calling VirusTotal ---------------------------------------------------
def test_file_hashes_known_values():
    sha256, md5 = file_hashes(EICAR)
    assert sha256 == "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
    assert md5 == "44d88612fea8a8f36de82e1278abb02f"


@pytest.mark.parametrize("name, content, code", [
    ("a.exe", b"", "FILE_EMPTY"),
    ("a.exe", b"x" * (MAX_FILE_BYTES + 1), "FILE_TOO_LARGE"),
    ("notes.xyz", b"x", "FILE_TYPE_NOT_ALLOWED"),
    ("noextension", b"x", "FILE_TYPE_NOT_ALLOWED"),
])
def test_check_file_rejects(name, content, code):
    with pytest.raises(MalwareError) as err:
        check_file(name, content)
    assert err.value.code == code


def test_check_file_keeps_only_the_name():
    assert check_file(r"C:\Users\me\..\Downloads\Setup.EXE", b"x") == "Setup.EXE"
    assert check_file("../../etc/report.pdf", b"x") == "report.pdf"


@pytest.mark.parametrize("stats, verdict", [
    ({"malicious": 0, "suspicious": 0, "undetected": 70}, "Clean"),
    ({"malicious": 1, "undetected": 69}, "Suspicious"),
    ({"malicious": 2, "undetected": 68}, "Suspicious"),
    ({"malicious": 0, "suspicious": 1, "undetected": 69}, "Suspicious"),
    ({"malicious": 3, "undetected": 67}, "Malicious"),
    ({"malicious": 60, "undetected": 10}, "Malicious"),
])
def test_verdict_rule(stats, verdict):
    assert verdict_from_stats(stats)[0] == verdict


def test_total_engines_ignores_unsupported():
    assert verdict_from_stats(CLEAN) == ("Clean", 0, 0, 60)


# ---- MOD-04: VirusTotal flow --------------------------------------------------------------------
def test_known_malicious_file():
    scanner, session = scanner_with({("GET", "/files/"): [vt_file(INFECTED, popular_threat_classification={
        "suggested_threat_label": "trojan.gen"})]})
    result = scanner.scan("eicar.com", EICAR)
    assert result.verdict == "Malicious" and result.engine_hits == 55 and result.total_engines == 66
    assert result.vt_report_url == VT_GUI + result.sha256
    assert result.details["threat_label"] == "trojan.gen" and "Trojan.Gen" in result.details["detections"]
    method, url, headers, _ = session.calls[0]
    assert method == "GET" and url.endswith("/files/" + result.sha256) and headers["x-apikey"] == "test-key"


def test_unknown_file_is_not_uploaded_by_default():
    scanner, session = scanner_with()
    result = scanner.scan("new.pdf", b"%PDF-1.7 never seen")
    assert result.verdict == "Unknown" and len(session.calls) == 1        # only the lookup, no upload


def test_unknown_file_uploaded_and_polled():
    scanner, session = scanner_with({
        ("POST", "/files"): [FakeResponse(200, {"data": {"type": "analysis", "id": "an-1"}})],
        ("GET", "/analyses/an-1"): [FakeResponse(200, {"data": {"attributes": {"status": "queued"}}}),
                                    FakeResponse(200, {"data": {"attributes": {"status": "completed",
                                                                               "stats": CLEAN}}})]})
    result = scanner.scan("new.pdf", b"%PDF-1.7 new", upload_unknown=True)
    assert result.verdict == "Clean" and result.source == "VirusTotal_Upload"
    assert [c[0] for c in session.calls] == ["GET", "POST", "GET", "GET"]
    assert "files" in session.calls[1][3]                                   # the file was sent


def test_upload_still_running_gives_pending():
    scanner, _ = scanner_with({
        ("POST", "/files"): [FakeResponse(200, {"data": {"id": "an-2"}})],
        ("GET", "/analyses/an-2"): [FakeResponse(200, {"data": {"attributes": {"status": "queued"}}})]})
    assert scanner.scan("big.zip", b"PK new", upload_unknown=True).verdict == "Pending"


def test_rate_limit_is_retried_with_back_off():
    sleeps = []
    session = FakeSession({("GET", "/files/"): [FakeResponse(429), FakeResponse(429), vt_file(CLEAN)]})
    client = VirusTotalClient("k", session=session, sleep=sleeps.append, backoff_s=15)
    assert MalwareScanner(client=client).scan("a.exe", b"abc").verdict == "Clean"
    assert sleeps == [15, 30]                                               # exponential back-off


@pytest.mark.parametrize("answer, error, code", [
    (FakeResponse(429), None, "QUOTA_EXCEEDED"),
    (FakeResponse(401), None, "INVALID_API_KEY"),
    (FakeResponse(500), None, "VIRUSTOTAL_UNAVAILABLE"),
    (None, TimeoutError("timed out"), "VIRUSTOTAL_UNAVAILABLE"),
])
def test_virustotal_errors(answer, error, code):
    scanner, _ = scanner_with({("GET", "/files/"): [answer]} if answer else None, error=error)
    with pytest.raises(MalwareError) as err:
        scanner.scan("a.exe", b"abc")
    assert err.value.code == code


def test_missing_api_key(monkeypatch):
    monkeypatch.setattr(config, "VIRUSTOTAL_API_KEY", "")
    with pytest.raises(MalwareError) as err:
        MalwareScanner().scan("a.exe", b"abc")
    assert err.value.code == "NO_API_KEY"


# ---- MOD-05: URL checks -------------------------------------------------------------------------
@pytest.mark.parametrize("url", ["", "   ", "not a url", "ftp://files.example.com/a", "javascript:alert(1)",
                                 "http://", "http://localhost/admin", "http://exa mple.com",
                                 "http://example.com:99999/", "x" * 3000])
def test_invalid_urls(url):
    with pytest.raises(PhishingError) as err:
        parse_url(url)
    assert err.value.code == "INVALID_URL"


def test_url_normalisation():
    a = parse_url("HTTPS://WWW.Example.com/Login/")
    b = parse_url("example.com/login")
    assert a.text == b.text == "example.com/login" and a.host == "example.com"
    assert parse_url("http://10.0.0.5:8080/a?x=1").text == "10.0.0.5/a?x=1"


@pytest.mark.parametrize("host, domain", [("mail.google.com", "google.com"), ("www.bbc.co.uk", "bbc.co.uk"),
                                          ("portal.iub.edu.pk", "iub.edu.pk"), ("1.2.3.4", "1.2.3.4")])
def test_registered_domain(host, domain):
    assert registered_domain(host) == domain


def test_lexical_features_match_names():
    features = lexical_features(parse_url("http://192.168.1.5/secure/login.php?user=1&x=2"))
    values = dict(zip(FEATURE_NAMES, features))
    assert len(features) == len(FEATURE_NAMES)
    assert values["host_is_ip"] == 1 and values["query_params"] == 2 and values["suspicious_words"] >= 2


@pytest.fixture(scope="module")
def phishing_model():
    return PhishingModel(MODEL_PATH)


def test_saved_model_results():
    """Test part = websites never seen in training (scripts/train_phishing.py writes this report).
    SDD 3.5 target F1 > 0.92: met by the complete detector (allowlist + model); the model alone is 0.91."""
    assert REPORT["test_with_allowlist"]["f1"] > 0.92
    assert REPORT["test"]["f1"] > 0.90 and REPORT["test"]["roc_auc"] > 0.98


def test_model_matches_training_report(phishing_model):
    urls = [s["url"] for s in REPORT["sanity_check"]]
    prob = phishing_model.probability(urls)
    for expected, p in zip(REPORT["sanity_check"], prob):
        assert abs(p - expected["phishing_probability"]) < 1e-3


@pytest.mark.parametrize("url, verdict", [
    ("https://www.google.com/search?q=intrusion+detection", "Safe"),
    ("https://github.com/shiza-74/NeuralNova", "Safe"),
    ("https://en.wikipedia.org/wiki/Phishing", "Safe"),
    ("http://paypal.com.account-verify-login.xyz/signin/", "Phishing"),
    ("http://192.168.12.45/secure/bank/login.php", "Phishing"),
    ("http://secure-login-microsoft365.web.app/office/auth", "Phishing"),
])
def test_clear_examples(phishing_model, url, verdict):
    result = PhishingDetector(model=phishing_model).check(url)
    assert result.verdict == verdict and 0.5 <= result.confidence <= 1
    assert result.source == ("Allowlist" if verdict == "Safe" else "NLP_Fallback")


@pytest.mark.parametrize("url, trusted", [
    ("https://outlook.office.com/mail/inbox", True),
    ("https://login.microsoftonline.com/common/oauth2", True),
    ("https://www.paypal.com/signin", True),
    ("https://portal.iub.edu.pk/login", True),
    ("http://paypal.com.account-verify-login.xyz/signin/", False),     # look-alike: real domain is .xyz
    ("https://docs.google.com/forms/d/e/1FAIpQL/viewform", False),     # anybody can make a Google Form
    ("https://sites.google.com/view/office365-verify", False),
    ("https://contoso.sharepoint.com/sites/x", False),
    ("http://203.0.113.9/paypal.com/", False),
])
def test_allowlist(url, trusted):
    assert is_trusted(parse_url(url)) is trusted


def test_allowlisted_site_skips_the_model(phishing_model):
    result = PhishingDetector(model=phishing_model).check("https://outlook.office.com/mail/inbox")
    assert result.verdict == "Safe" and result.source == "Allowlist"


def test_phishtank_known_url_wins(phishing_model):
    session = FakeSession({("POST", "phishtank"): [FakeResponse(200, {"results": {
        "in_database": True, "valid": True, "verified": True}})]})
    result = PhishingDetector(phishing_model, PhishTankClient("key", session=session)).check("https://github.com/x")
    assert result.verdict == "Phishing" and result.source == "PhishTank" and result.confidence == 1.0
    assert session.calls[0][3]["data"]["app_key"] == "key"


@pytest.mark.parametrize("session", [
    FakeSession({("POST", "phishtank"): [FakeResponse(200, {"results": {"in_database": False}})]}),
    FakeSession(error=TimeoutError("timed out")),
    FakeSession({("POST", "phishtank"): [FakeResponse(509)]}),
])
def test_phishtank_unknown_or_down_falls_back_to_nlp(phishing_model, session):
    result = PhishingDetector(phishing_model, PhishTankClient("key", session=session)).check("https://github.com/x")
    assert result.source == "Allowlist" and result.verdict == "Safe"          # not from PhishTank


# ---- REST API -----------------------------------------------------------------------------------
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
def client(db, phishing_model):
    mp = pytest.MonkeyPatch()
    mp.setattr(config, "ADMIN_USERNAME", "admin")
    mp.setattr(config, "ADMIN_PASSWORD_HASH", bcrypt.hashpw(PASSWORD.encode(), bcrypt.gensalt(4)).decode())
    mp.setattr(config, "JWT_SECRET_KEY", "x" * 64)
    scanner, _ = scanner_with({("GET", "/files/" + file_hashes(EICAR)[0]): [vt_file(INFECTED)]}, db=db)
    app = create_app(db=db, monitor_factory=lambda d, h: MonitoringService(d, h), load_models=False,
                     malware_scanner=scanner, phishing_detector=PhishingDetector(model=phishing_model))
    with TestClient(app) as c:
        login = c.post("/api/auth/login", json={"username": "admin", "password": PASSWORD})
        token = login.json()["data"]["access_token"]
        c.headers["Authorization"] = f"Bearer {token}"
        yield c
    mp.undo()


@pytest.fixture(autouse=True)
def fresh_limits():
    limiter.reset()


def upload(client, name, content, **form):
    return client.post("/api/scan/file", files={"file": (name, io.BytesIO(content))}, data=form)


def test_scan_endpoints_need_login(client):
    no_auth = {"Authorization": ""}
    assert client.post("/api/scan/url", json={"url": "example.com"}, headers=no_auth).status_code == 401
    assert client.post("/api/scan/file", files={"file": ("a.exe", b"x")}, headers=no_auth).status_code == 401


def test_api_file_scan_saved_and_cached(client, db):
    first = upload(client, "eicar.com", EICAR).json()
    assert first["status"] == "ok" and first["data"]["verdict"] == "Malicious"
    assert first["data"]["source"] == "VirusTotal" and first["data"]["engine_hits"] == 55
    second = upload(client, "copy-of-eicar.com", EICAR).json()["data"]
    assert second["source"] == "Cache" and second["verdict"] == "Malicious"      # no second API call
    saved = client.get("/api/scan/files").json()["data"]
    assert [s["source"] for s in saved[:2]] == ["Cache", "VirusTotal"] and saved[1]["total_engines"] == 66
    assert db.get_logs()[0]["event"] == "file_scanned" and db.get_logs()[0]["level"] == "WARNING"


def test_api_unknown_file(client):
    data = upload(client, "report.pdf", b"%PDF never seen").json()["data"]
    assert data["verdict"] == "Unknown" and data["source"] == "VirusTotal"


@pytest.mark.parametrize("name, content, status, code", [
    ("big.exe", b"x" * (MAX_FILE_BYTES + 10), 413, "FILE_TOO_LARGE"),
    ("empty.exe", b"", 400, "FILE_EMPTY"),
    ("music.mp3", b"ID3", 415, "FILE_TYPE_NOT_ALLOWED"),
])
def test_api_file_errors(client, name, content, status, code):
    response = upload(client, name, content)
    assert response.status_code == status and response.json()["error_code"] == code


def test_api_url_check_saved(client, db):
    body = client.post("/api/scan/url", json={"url": "http://paypal.com.account-verify-login.xyz/signin/"}).json()
    assert body["status"] == "ok" and body["data"]["verdict"] == "Phishing"
    assert body["data"]["source"] == "NLP_Fallback" and body["data"]["details"]["signals"]
    safe = client.post("/api/scan/url", json={"url": "https://github.com/shiza-74/NeuralNova"}).json()["data"]
    assert safe["verdict"] == "Safe"
    history = client.get("/api/scan/urls").json()["data"]
    assert [h["verdict"] for h in history[:2]] == ["Safe", "Phishing"]
    assert history[1]["confidence"] == pytest.approx(body["data"]["confidence"], abs=1e-4)


@pytest.mark.parametrize("payload, status, code", [
    ({"url": "ftp://x.com/a"}, 400, "INVALID_URL"),
    ({"url": "hello world"}, 400, "INVALID_URL"),
    ({"url": ""}, 422, "VALIDATION_ERROR"),
    ({}, 422, "VALIDATION_ERROR"),
])
def test_api_url_errors(client, payload, status, code):
    response = client.post("/api/scan/url", json=payload)
    assert response.status_code == status and response.json()["error_code"] == code


def test_api_rate_limit_100_per_minute(client):
    for _ in range(100):
        assert client.post("/api/scan/url", json={"url": "hello world"}).status_code == 400
    response = client.post("/api/scan/url", json={"url": "example.com"})
    assert response.status_code == 429 and response.json()["error_code"] == "RATE_LIMITED"


def test_health_shows_api_keys(client, monkeypatch):
    monkeypatch.setattr(config, "VIRUSTOTAL_API_KEY", "abc")
    data = client.get("/api/health").json()["data"]
    assert data["virustotal_key"] is True and isinstance(data["phishtank_key"], bool)

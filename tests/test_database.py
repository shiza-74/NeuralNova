"""Step 6 tests: MOD-08 MongoDB data layer (modules/database.py).

These tests need a running MongoDB server (the MONGO_URI of your .env, by
default mongodb://localhost:27017). They use a separate database called
"neuralnova_test_<random>" and delete it at the end, so your real data in
neuralnova_db is never touched.

Run from the project root (with venv active):
    pytest -v
"""
import json
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from scapy.all import IP, TCP, Ether

import config
from modules.capture import PacketParser
from modules.database import Database, DatabaseError, default_action, to_object_id, utc_now
from modules.detector import Detection, DetectionEngine, ThreatDetector
from modules.features import FEATURE_NAMES


@pytest.fixture(scope="module")
def db():
    database = Database(db_name=f"neuralnova_test_{uuid.uuid4().hex[:8]}", timeout_ms=5000)
    try:
        database.connect()
    except DatabaseError as exc:
        pytest.fail(f"MongoDB is not running. Start it, then run the tests again.\n{exc}")
    yield database
    database.drop_all()
    database.close()


@pytest.fixture(autouse=True)
def empty_collections(db):
    for name in ("threats", "scans", "urls", "system_logs", "blocked_ips", "traffic_stats"):
        db.db[name].delete_many({})


def detection(threat="DoS", confidence=0.95, severity="HIGH", final=True, suspicious=False,
              src="10.0.0.66", start_us=1_700_000_000_123_456, flow="10.0.0.66-10.0.0.1-5000-80-6",
              packets=10, when=None):
    when = when or datetime.now(timezone.utc)
    return Detection(
        timestamp=when, threat_type=threat, confidence=confidence, model_used="RF", severity=severity,
        suspicious=suspicious, final=final, flow_id=flow, source_ip=src, dest_ip="10.0.0.1",
        source_port=5000, dest_port=80, protocol=6, packets=packets,
        flow_start=datetime.fromtimestamp(start_us / 1e6, timezone.utc), flow_start_us=start_us,
        probabilities={"Normal": 1 - confidence, threat: confidence},
        raw_features={name: 1.0 for name in FEATURE_NAMES})


# ---- connection and indexes -------------------------------------------------------------------
def test_connection_and_indexes(db):
    assert db.ping()
    threats = db.threats.index_information()
    assert threats["timestamp_desc_ttl"]["key"] == [("timestamp", -1)]
    assert threats["timestamp_desc_ttl"]["expireAfterSeconds"] == config.DATA_RETENTION_DAYS * 86400
    assert db.scans.index_information()["timestamp_-1"]["key"] == [("timestamp", -1)]
    assert db.blocked_ips.index_information()["one_active_block_per_ip"]["unique"]


def test_retention_can_be_changed(db):
    other = Database(db_name=db.db_name, retention_days=30)
    other.ensure_indexes()
    assert db.threats.index_information()["timestamp_desc_ttl"]["expireAfterSeconds"] == 30 * 86400
    db.ensure_indexes()                               # back to the default
    assert db.threats.index_information()["timestamp_desc_ttl"]["expireAfterSeconds"] == \
        config.DATA_RETENTION_DAYS * 86400
    other.close()


def test_clear_error_when_mongodb_is_not_reachable():
    bad = Database(uri="mongodb://user:secret@127.0.0.1:1", db_name="x", timeout_ms=300)
    with pytest.raises(DatabaseError) as info:
        bad.connect()
    assert "secret" not in str(info.value)            # the password is never shown
    assert "MongoDB" in str(info.value)
    bad.close()


# ---- threats ---------------------------------------------------------------------------------
def test_attacks_are_stored_normal_flows_are_only_counted(db):
    result = db.save_detections([
        detection("DoS"),
        detection("Normal", 0.99, "LOW", flow="a-b-1-2-6"),
        detection("Normal", 0.45, "LOW", suspicious=True, flow="c-d-1-2-6"),
    ])
    assert result["saved"] == 2 and len(result["ids"]) == 2
    docs = list(db.threats.find())
    assert sorted(d["threat_type"] for d in docs) == ["DoS", "Normal"]
    dos = db.get_threat(result["ids"][0])
    assert dos["threat_type"] == "DoS" and dos["action_taken"] == "alert_sent"
    for field in ("timestamp", "threat_type", "source_ip", "dest_ip", "confidence", "model_used",
                  "action_taken", "severity", "raw_features"):            # SDD 4.2
        assert field in dos
    assert dos["timestamp"].tzinfo is not None
    traffic = db.traffic_stats.find_one()
    assert traffic["flows"] == 3 and traffic["packets"] == 30
    assert traffic["by_type"] == {"DoS": 1, "Normal": 2}


def test_early_check_and_final_result_are_one_document(db):
    db.save_detections([detection("Port Scan", 0.9, "MEDIUM", final=False, packets=2)])
    db.save_detections([detection("Port Scan", 0.97, "MEDIUM", final=True, packets=3)])
    docs = list(db.threats.find())
    assert len(docs) == 1
    assert docs[0]["final"] is True and docs[0]["packets"] == 3 and docs[0]["confidence"] == 0.97
    assert db.traffic_stats.find_one()["flows"] == 1   # early checks are not counted as traffic


def test_final_normal_replaces_early_alarm(db):
    db.save_detections([detection("DoS", final=False)])
    db.save_detections([detection("Normal", 0.99, "LOW", final=True)])
    doc = db.threats.find_one()
    assert doc["threat_type"] == "Normal" and doc["final"] is True
    assert db.get_threats()["total"] == 0              # no longer listed as a threat


def test_get_threats_pagination_and_filters(db):
    now = datetime.now(timezone.utc)
    batch = [detection("DoS", flow=f"f{i}", when=now - timedelta(seconds=i)) for i in range(25)]
    batch += [detection("DDoS", 0.99, "CRITICAL", src="10.9.9.9", flow=f"g{i}") for i in range(5)]
    db.save_detections(batch)
    first = db.get_threats(page=1, page_size=10)
    assert first["total"] == 30 and len(first["items"]) == 10
    times = [item["timestamp"] for item in first["items"]]
    assert times == sorted(times, reverse=True)          # newest first
    assert "raw_features" not in first["items"][0]
    assert len(db.get_threats(page=3, page_size=10)["items"]) == 10
    assert db.get_threats(threat_type="DDoS")["total"] == 5
    assert db.get_threats(severity="CRITICAL")["total"] == 5
    assert db.get_threats(source_ip="10.9.9.9")["total"] == 5
    assert db.get_threat("not-an-id") is None
    assert db.get_threat("0123456789ab0123456789ab") is None
    json.dumps(first, default=str)                        # ready for the API


def test_stats(db):
    db.save_detections([detection("DoS", flow="1"), detection("DoS", flow="2"),
                        detection("DDoS", 0.99, "CRITICAL", src="10.9.9.9", flow="3"),
                        detection("Normal", 0.99, "LOW", flow="4")])
    db.block_ip("10.9.9.9", "DDoS")
    stats = db.get_stats(hours=24)
    assert stats["total_threats"] == 3
    assert stats["threats_by_type"]["DoS"] == 2 and stats["threats_by_type"]["Port Scan"] == 0
    assert stats["threats_by_severity"]["CRITICAL"] == 1
    assert stats["top_source_ips"][0] == {"ip": "10.0.0.66", "count": 2}
    assert stats["total_flows"] == 4
    assert stats["blocked_ips_active"] == 1
    json.dumps(stats, default=str)


def test_set_threat_action(db):
    threat_id = db.save_detections([detection("DDoS", 0.99, "CRITICAL")])["ids"][0]
    db.set_threat_action(threat_id, "ip_blocked")
    assert db.get_threat(threat_id)["action_taken"] == "ip_blocked"
    with pytest.raises(ValueError):
        db.set_threat_action(threat_id, "deleted")


@pytest.mark.parametrize("severity, action", [("LOW", "logged_only"), ("MEDIUM", "logged_only"),
                                              ("HIGH", "alert_sent"), ("CRITICAL", "alert_sent")])
def test_default_action(severity, action):
    assert default_action(severity) == action


# ---- scans, urls, logs -------------------------------------------------------------------------
def test_scans_urls_and_logs(db):
    scan_id = db.save_scan("test.exe", "AB" * 32, "Malicious", 52, 70, "https://www.virustotal.com/gui/file/x")
    assert db.get_scans()[0]["id"] == scan_id and db.get_scans()[0]["sha256"] == "ab" * 32
    with pytest.raises(ValueError):
        db.save_scan("a", "b", "Maybe", 0, 0, "")
    # cache: only a final verdict of the same file is returned
    assert db.find_recent_scan("ab" * 32, 7)["verdict"] == "Malicious"
    db.save_scan("new.exe", "cd" * 32, "Unknown", 0, 0, "")
    assert db.find_recent_scan("cd" * 32, 7) is None
    db.scans.update_one({"_id": to_object_id(scan_id)},
                        {"$set": {"timestamp": utc_now() - timedelta(days=8)}})
    assert db.find_recent_scan("ab" * 32, 7) is None
    db.save_url_check("http://example.com", "Safe", 0.93, "NLP_Fallback")
    assert db.get_url_checks()[0]["verdict"] == "Safe"
    with pytest.raises(ValueError):
        db.save_url_check("http://x", "Maybe", 0.5, "NLP_Fallback")
    db.log_event("monitoring_started", "Monitoring started on Wi-Fi", interface="Wi-Fi")
    db.log_event("capture_error", "Npcap missing", level="ERROR")
    assert [log["event"] for log in db.get_logs()] == ["capture_error", "monitoring_started"]
    assert len(db.get_logs(level="ERROR")) == 1


# ---- blocked IPs ---------------------------------------------------------------------------------
def test_block_and_unblock_ip(db):
    threat_id = db.save_detections([detection("DDoS", 0.99, "CRITICAL")])["ids"][0]
    doc, created = db.block_ip("10.0.0.66", "DDoS", threat_id)
    assert created and doc["is_active"] and doc["threat_id"] == threat_id
    again, created = db.block_ip("10.0.0.66", "DDoS")
    assert not created and again["id"] == doc["id"]          # blocked only once
    assert db.is_blocked("10.0.0.66") and len(db.get_blocked_ips()) == 1
    assert db.unblock_ip("10.0.0.66") is True
    assert not db.is_blocked("10.0.0.66") and db.get_blocked_ips() == []
    assert db.unblock_ip("10.0.0.66") is False
    assert len(db.get_blocked_ips(active_only=False)) == 1   # history is kept
    _, created = db.block_ip("10.0.0.66", "DoS")              # can be blocked again later
    assert created


# ---- whole chain: packets -> detection -> MongoDB --------------------------------------------
def test_detection_engine_saves_to_mongodb(db, model_bundle):
    parser = PacketParser()
    attacker, victim = "205.174.165.73", "192.168.10.50"
    packets, t = [], 1000.0
    for port in range(1, 101):                                   # nmap-like SYN scan
        packets.append(parser.parse(bytes(Ether() / IP(src=attacker, dst=victim) /
                                          TCP(sport=45000, dport=port, flags="S", window=1024,
                                              options=[("MSS", 1460)])), int(t * 1e6)))
        packets.append(parser.parse(bytes(Ether() / IP(src=victim, dst=attacker) /
                                          TCP(sport=port, dport=45000, flags="RA", window=0)),
                                    int((t + 0.00005) * 1e6)))
        t += 0.0003
    engine = DetectionEngine(ThreatDetector(model_bundle), on_detections=db.save_detections, scan_rule=None)
    engine.process_packets(packets)
    stats = db.get_stats()
    assert stats["threats_by_type"]["Port Scan"] == 100
    assert stats["top_source_ips"][0] == {"ip": attacker, "count": 100}
    assert stats["total_flows"] == 100

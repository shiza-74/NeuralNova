"""Step 5 tests: MOD-03 AI threat detection engine (modules/detector.py).

1. The hybrid rule is checked with small fake models, so every branch is tested.
2. The real models are loaded and checked on real CICIDS2017 flows.
3. The whole chain packets -> flows -> detection is run on saved and synthetic
   traffic, offline and with the live background thread.

Run from the project root (with venv active):
    pytest -v
"""
import gzip
import json
import time
from pathlib import Path

import numpy as np
import pytest

from modules.capture import PacketParser, PacketQueue
from modules.detector import (
    DetectionEngine, ModelBundle, ThreatDetector, flow_id, severity_for,
)
from modules.features import ACK, FIN, SYN, FEATURE_NAMES, FlowAggregator, PacketInfo

ROOT = Path(__file__).resolve().parent.parent
CLASSES = ["Normal", "DoS", "DDoS", "Port Scan", "Brute Force", "Malware"]
SAMPLES = json.loads((ROOT / "tests" / "fixtures" / "sample_windows.json").read_text())
with gzip.open(ROOT / "tests" / "fixtures" / "java_reference_flows.json.gz", "rt", encoding="utf-8") as fh:
    REFERENCE = json.load(fh)


# ---------------------------------------------------------------------------------------------
# 1. Hybrid rule with fake models
# ---------------------------------------------------------------------------------------------
class FakeModel:
    def __init__(self, fn):
        self.fn = fn

    def predict_proba(self, x):
        return np.array([self.fn(row) for row in x])


class FakeBundle:
    """Feature 0 of a row selects what the fake RF says; XGB and LSTM always say fixed values."""

    classes = CLASSES
    sequence_length = 50
    rf_threshold = 0.7

    def __init__(self):
        self.rf = FakeModel(lambda row: [0.9, 0.1, 0, 0, 0, 0] if row[0] > 0 else [0.5, 0.4, 0.1, 0, 0, 0])
        self.xgb = FakeModel(lambda row: [0.0, 1.0, 0, 0, 0, 0])
        self.lstm_windows = []

    def lstm_proba(self, windows):
        self.lstm_windows.append(windows.copy())
        return np.tile([0.0, 0.0, 1.0, 0, 0, 0], (len(windows), 1))


def rows(*values):
    x = np.zeros((len(values), 78), dtype=np.float32)
    x[:, 0] = values
    x[:, 1] = np.arange(len(values))     # makes every row different
    return x


def test_confident_rf_is_final():
    det = ThreatDetector(FakeBundle())
    proba, used = det.hybrid_proba(rows(1), det.history.previous(), update_history=True)
    assert list(used) == ["RF"]
    assert np.allclose(proba[0], [0.9, 0.1, 0, 0, 0, 0])


def test_borderline_without_history_averages_rf_and_xgb():
    det = ThreatDetector(FakeBundle())
    proba, used = det.hybrid_proba(rows(-1), det.history.previous(), update_history=True)
    assert list(used) == ["Ensemble"]
    assert np.allclose(proba[0], [0.25, 0.7, 0.05, 0, 0, 0])
    assert det.models.lstm_windows == []


def test_borderline_with_50_flows_averages_all_three_models():
    bundle = FakeBundle()
    det = ThreatDetector(bundle)
    first = rows(*[1] * 49)
    det.hybrid_proba(first, det.history.previous(), update_history=True)
    proba, used = det.hybrid_proba(rows(-1), det.history.previous(), update_history=True)
    assert list(used) == ["Ensemble"]
    assert np.allclose(proba[0], [(0.5 + 0 + 0) / 3, (0.4 + 1 + 0) / 3, (0.1 + 0 + 1) / 3, 0, 0, 0])
    window = bundle.lstm_windows[0][0]                 # the 49 earlier flows + this flow
    assert window.shape == (50, 78)
    assert np.array_equal(window[:49], first)
    assert window[49, 0] == -1


def test_lstm_window_inside_one_batch():
    bundle = FakeBundle()
    det = ThreatDetector(bundle)
    batch = rows(*([1] * 60 + [-1]))                   # 61 flows finished together
    det.hybrid_proba(batch, det.history.previous(), update_history=True)
    assert np.array_equal(bundle.lstm_windows[0][0], batch[11:61])


def test_early_checks_do_not_enter_history():
    det = ThreatDetector(FakeBundle())
    det.hybrid_proba(rows(1, 1), det.history.previous(), update_history=False)
    assert len(det.history) == 0
    det.hybrid_proba(rows(1, 1), det.history.previous(), update_history=True)
    assert len(det.history) == 2


def test_history_keeps_49_flows():
    det = ThreatDetector(FakeBundle())
    det.hybrid_proba(rows(*[1] * 120), det.history.previous(), update_history=True)
    assert det.history.previous().shape == (49, 78)
    det.reset()
    assert len(det.history) == 0


@pytest.mark.parametrize("threat, confidence, expected", [
    ("Normal", 0.99, "LOW"), ("Normal", 0.30, "LOW"),
    ("Port Scan", 0.95, "MEDIUM"), ("Port Scan", 0.60, "LOW"),
    ("Brute Force", 0.95, "HIGH"), ("DoS", 0.95, "HIGH"), ("Malware", 0.95, "HIGH"),
    ("DoS", 0.69, "MEDIUM"),
    ("DDoS", 0.95, "CRITICAL"), ("DDoS", 0.55, "HIGH"),
])
def test_severity(threat, confidence, expected):
    assert severity_for(threat, confidence) == expected


# ---------------------------------------------------------------------------------------------
# 2. Real models
# ---------------------------------------------------------------------------------------------
@pytest.fixture(scope="module")
def bundle(model_bundle):
    return model_bundle


@pytest.mark.parametrize("sample", SAMPLES["windows"], ids=[w["label"] for w in SAMPLES["windows"]])
def test_real_cicids_flows(bundle, sample):
    det = ThreatDetector(bundle)
    xs = bundle.normalizer.transform(np.array(sample["flows"], dtype=np.float64))
    proba, _ = det.hybrid_proba(xs, det.history.previous(), update_history=True)
    assert CLASSES[int(proba[-1].argmax())] == sample["label"]


def test_detection_speed(bundle):
    """NFR001: a batch of 200 flows (several need the LSTM) is classified in well under 1 second."""
    det = ThreatDetector(bundle)
    packets = [PacketInfo(*row) for row in REFERENCE["scenarios"]["small"]["packets"]]
    agg = FlowAggregator()
    flows = [f for p in packets for f in agg.add_packet(p)] + agg.flush()
    det.detect(flows[:60])                               # fill the history
    started = time.perf_counter()
    results = det.detect(flows[60:])
    assert time.perf_counter() - started < 1.0
    assert len(results) == len(flows) - 60


# ---------------------------------------------------------------------------------------------
# 3. Packets -> flows -> detections
# ---------------------------------------------------------------------------------------------
def test_engine_on_saved_traffic(bundle):
    data = REFERENCE["scenarios"]["small"]
    engine = DetectionEngine(ThreatDetector(bundle))
    detections = engine.process_packets(PacketInfo(*row) for row in data["packets"])
    final = [d for d in detections if d.final]
    assert len(final) == len(data["flows"]) == engine.flows_classified
    for d in final:
        assert d.threat_type in CLASSES
        assert 0.0 <= d.confidence <= 1.0
        assert abs(sum(d.probabilities.values()) - 1) < 1e-3
        assert d.model_used in ("RF", "Ensemble")
        assert d.severity in ("LOW", "MEDIUM", "HIGH", "CRITICAL")
        assert list(d.raw_features) == FEATURE_NAMES
    json.dumps([d.to_dict() for d in detections], default=str)   # ready for MongoDB / the API


def scapy_packets(specs):
    from scapy.all import IP, TCP, Ether

    parser = PacketParser()
    return [parser.parse(bytes(Ether() / IP(src=s, dst=d) /
                               TCP(sport=sp, dport=dp, flags=fl, window=w, options=opts)), int(t * 1e6))
            for t, s, d, sp, dp, fl, w, opts in specs]


def test_port_scan_is_detected_end_to_end(bundle):
    """Synthetic SYN scan like nmap -sS: every probe flow must be reported as Port Scan.

    Like real nmap, each SYN carries the MSS option (24-byte TCP header). CICIDS2017 was
    attacked with nmap, so the models learned this; without the option they answer Normal.
    """
    attacker, victim = "205.174.165.73", "192.168.10.50"
    specs, t = [], 1000.0
    for port in range(1, 201):
        specs.append((t, attacker, victim, 45000, port, "S", 1024, [("MSS", 1460)]))
        specs.append((t + 0.00005, victim, attacker, port, 45000, "RA", 0, []))
        t += 0.0003
    # models only (the port scan rule is tested in tests/test_scan_rule.py)
    detections = DetectionEngine(ThreatDetector(bundle), scan_rule=None).process_packets(scapy_packets(specs))
    assert len(detections) == 200
    assert {d.threat_type for d in detections} == {"Port Scan"}
    assert {d.source_ip for d in detections} == {attacker}
    assert all(d.severity in ("MEDIUM", "LOW") for d in detections)


def test_quiet_flow_gets_early_check_then_final_result(bundle):
    a, b = "10.0.0.1", "10.0.0.2"
    packets = [
        PacketInfo(0, a, b, 5000, 80, 6, 6, 20, 1000, SYN),
        PacketInfo(1_000, b, a, 80, 5000, 6, 6, 20, 2000, SYN | ACK),
        PacketInfo(9_000_000, "10.9.9.9", "10.9.9.8", 1, 2, 6, 6, 20, 1, ACK),   # clock moves on
        PacketInfo(9_500_000, a, b, 5000, 80, 6, 6, 20, 1000, FIN | ACK),
    ]
    detections = DetectionEngine(ThreatDetector(bundle)).process_packets(packets)
    mine = [d for d in detections if d.source_ip == a]
    assert [d.final for d in mine] == [False, True]       # early check, then the real end (FIN)
    assert mine[0].flow_id == mine[1].flow_id
    assert (mine[0].packets, mine[1].packets) == (2, 3)


def test_live_engine_thread(bundle):
    q = PacketQueue()
    received = []
    engine = DetectionEngine(ThreatDetector(bundle), q, on_detections=received.extend)
    engine.start()
    assert engine.running
    a, b = "10.0.0.1", "10.0.0.2"
    now = int(time.time() * 1e6)
    for i in range(5):                                    # five short connections, each ends with FIN
        q.put(PacketInfo(now + i, a, b, 6000 + i, 80, 6, 6, 20, 1000, SYN))
        q.put(PacketInfo(now + i + 10, b, a, 80, 6000 + i, 6, 6, 20, 1000, SYN | ACK))
        q.put(PacketInfo(now + i + 20, a, b, 6000 + i, 80, 6, 6, 20, 1000, FIN | ACK))
    deadline = time.time() + 10
    while len(received) < 5 and time.time() < deadline:
        time.sleep(0.05)
    q.put(PacketInfo(now + 100, a, b, 7000, 80, 6, 6, 20, 1000, SYN))
    q.put(PacketInfo(now + 110, b, a, 80, 7000, 6, 6, 20, 1000, SYN | ACK))   # still open
    time.sleep(0.5)
    rest = engine.stop()                                  # open flow is classified on stop
    assert not engine.running and engine.error is None
    assert len(received) >= 5 and all(d.final for d in received[:5])
    assert sum(d.source_port == 7000 for d in received) == 1
    assert len(rest) == 1 and rest[0].source_port == 7000


def test_flow_id_format():
    agg = FlowAggregator()
    agg.add_packet(PacketInfo(0, "192.168.10.5", "8.8.8.8", 50000, 443, 6, 0, 20))
    flow = next(iter(agg.flows.values()))
    assert flow_id(flow) == "192.168.10.5-8.8.8.8-50000-443-6"

"""Step 4 tests: MOD-02 feature extraction (modules/features.py).

The main test runs the same packets through our FlowAggregator and compares
every flow and all 78 features with the output of the ORIGINAL Java
CICFlowMeter code (BasicFlow + FlowGenerator, the program that made
CICIDS2017). That Java output is stored in
tests/fixtures/java_reference_flows.json.gz, so Java is not needed here.

Run from the project root (with venv active):
    pytest -v
"""
import gzip
import json
import math
from pathlib import Path

import joblib
import numpy as np
import pytest

from modules.features import (
    ACK, FIN, PSH, SYN, FEATURE_NAMES, FeatureExtractor, FeatureNormalizer, FlowAggregator,
    PacketInfo, RunningStats, flow_key,
)

ROOT = Path(__file__).resolve().parent.parent
with gzip.open(ROOT / "tests" / "fixtures" / "java_reference_flows.json.gz", "rt", encoding="utf-8") as fh:
    REFERENCE = json.load(fh)


def run(packets):
    agg = FlowAggregator()
    flows = []
    for p in packets:
        flows += agg.add_packet(p)
    return flows + agg.flush()


def same(a: float, b: float) -> bool:
    if math.isnan(a) or math.isnan(b):
        return math.isnan(a) and math.isnan(b)
    if math.isinf(a) or math.isinf(b):
        return a == b
    return abs(a - b) <= 1e-9 * max(1.0, abs(b))


def test_feature_names_match_trained_models():
    meta = json.loads((ROOT / "models" / "model_meta.json").read_text())
    assert FEATURE_NAMES == meta["features"]
    assert REFERENCE["feature_names"] == FEATURE_NAMES


@pytest.mark.parametrize("scenario", ["synth", "small"])
def test_matches_original_java_cicflowmeter(scenario):
    data = REFERENCE["scenarios"][scenario]
    packets = [PacketInfo(*row) for row in data["packets"]]
    ours = {}
    for flow in run(packets):
        key = (flow.src_ip, flow.src_port, flow.dst_ip, flow.dst_port, flow.protocol, flow.start)
        assert key not in ours
        ours[key] = list(flow.features().values())

    java = {tuple(f["key"]): [float(v) for v in f["features"]] for f in data["flows"]}
    assert set(ours) == set(java), "different flows than CICFlowMeter"

    wrong = []
    for key, expected in java.items():
        for name, a, b in zip(FEATURE_NAMES, ours[key], expected):
            if not same(float(a), b):
                wrong.append((key, name, a, b))
    assert not wrong, f"{len(wrong)} values differ, first: {wrong[:3]}"


def test_flow_key_is_bidirectional_and_uses_java_signed_bytes():
    a = PacketInfo(0, "192.168.10.5", "10.0.0.1", 50000, 80, 6, 0, 20)
    b = PacketInfo(0, "10.0.0.1", "192.168.10.5", 80, 50000, 6, 0, 20)
    assert flow_key(a) == flow_key(b)
    # Java bytes are signed: 192 -> -64 is smaller than 10, so 192.168.10.5 comes first
    assert flow_key(a)[0] == "192.168.10.5"


def test_running_stats_use_sample_variance():
    values = [6, 0, 1460, 517, 30, 30, 1]
    stats = RunningStats()
    for v in values:
        stats.add(v)
    assert stats.n == len(values)
    assert stats.mean == pytest.approx(np.mean(values))
    assert stats.variance == pytest.approx(np.var(values, ddof=1))
    assert stats.std == pytest.approx(np.std(values, ddof=1))
    assert (stats.min, stats.max) == (0, 1460)


def tcp(t, src, dst, sport, dport, payload=0, flags=ACK, window=1000):
    return PacketInfo(t, src, dst, sport, dport, 6, payload, 20, window, flags)


def test_simple_tcp_flow_values():
    c, s = "192.168.10.5", "205.174.165.73"
    packets = [
        tcp(1_000_000, c, s, 50000, 80, 0, SYN, 8192),
        tcp(1_010_000, s, c, 80, 50000, 0, SYN | ACK, 29200),
        tcp(1_020_000, c, s, 50000, 80, 300, PSH | ACK, 256),
        tcp(1_030_000, s, c, 80, 50000, 1000, ACK, 235),
        tcp(1_040_000, c, s, 50000, 80, 0, FIN | ACK, 256),
    ]
    flows = run(packets)
    assert len(flows) == 1                       # FIN ends the flow
    f = flows[0].features()
    assert f["Destination Port"] == 80
    assert f["Flow Duration"] == 40_000
    assert (f["Total Fwd Packets"], f["Total Backward Packets"]) == (3, 2)
    assert (f["Total Length of Fwd Packets"], f["Total Length of Bwd Packets"]) == (300, 1000)
    assert f["Init_Win_bytes_forward"] == 8192
    assert f["Init_Win_bytes_backward"] == 235   # window of the LAST backward packet
    assert f["PSH Flag Count"] == 1              # column holds SYN of the first packet
    assert f["SYN Flag Count"] == 0              # column holds PSH of the first packet
    assert f["Fwd Header Length"] == f["Fwd Header Length.1"] == 60
    assert f["Subflow Fwd Bytes"] == 300
    assert f["Down/Up Ratio"] == 0               # integer division 2 // 3


def test_single_packet_flows_are_never_reported():
    agg = FlowAggregator()
    assert agg.add_packet(tcp(0, "10.1.1.1", "10.1.1.2", 1, 2, 0, SYN)) == []
    assert agg.flush() == []


def test_expire_reports_idle_and_old_flows():
    agg = FlowAggregator()
    agg.add_packet(tcp(0, "10.0.0.1", "10.0.0.2", 1000, 80))
    agg.add_packet(tcp(1000, "10.0.0.2", "10.0.0.1", 80, 1000))
    assert agg.expire(now_us=2_000_000) == []                              # still active
    assert len(agg.expire(now_us=2_000_000, idle_timeout_us=1_000_000)) == 1  # idle > 1 s
    assert len(agg) == 0

    agg.add_packet(tcp(0, "10.0.0.1", "10.0.0.2", 1000, 80))
    agg.add_packet(tcp(1000, "10.0.0.2", "10.0.0.1", 80, 1000))
    assert len(agg.expire(now_us=121_000_000)) == 1                         # flow timeout 120 s


def test_max_flows_memory_guard():
    agg = FlowAggregator(max_flows=10)
    for i in range(50):
        agg.add_packet(tcp(i, "10.0.0.1", "10.0.0.2", 1000 + i, 80))
    assert len(agg) == 10


def test_feature_matrix_and_normalizer():
    data = REFERENCE["scenarios"]["small"]
    flows = run(PacketInfo(*row) for row in data["packets"])
    matrix = FeatureExtractor.to_matrix(flows)
    assert matrix.shape == (len(data["flows"]), 78)
    assert FeatureExtractor.to_matrix([]).shape == (0, 78)

    scaler = joblib.load(ROOT / "models" / "scaler.pkl")
    x = FeatureNormalizer(scaler).transform(matrix)
    assert x.shape == matrix.shape and x.dtype == np.float32
    assert np.isfinite(x).all()                  # Infinity/NaN from zero-length flows are handled


def test_normalizer_matches_training_preprocessing():
    scaler = joblib.load(ROOT / "models" / "scaler.pkl")
    row = np.zeros((1, 78))
    row[0, 14] = np.inf                          # Flow Bytes/s of a zero-duration flow
    row[0, 15] = np.nan
    expected = scaler.transform(np.zeros((1, 78), dtype=np.float32))
    assert np.allclose(FeatureNormalizer(scaler).transform(row), expected)

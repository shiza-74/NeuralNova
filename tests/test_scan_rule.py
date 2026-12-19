"""Tests of the rule-based checks (modules/scan_rule.py): PortScanRule and FloodRule.

The case they exist for: attacks the AI models cannot see. A firewall drops the probes, so
every probe is one SYN with no answer, and MOD-02 (like CICFlowMeter) drops such 1-packet
flows; and a plain flood may not match the CICIDS2017 training flows.
"""
from modules.detector import DetectionEngine
from modules.features import ACK, FIN, SYN, PacketInfo
from modules.scan_rule import (
    FLOOD_MIN_CONNECTIONS, PORTSCAN_MIN_PORTS, FloodRule, PortScanRule,
)

ATTACKER, VICTIM = "192.168.1.7", "192.168.1.10"


def syn(t_s, port, src=ATTACKER, dst=VICTIM, flags=SYN, proto=6, sport=40000):
    return PacketInfo(int(t_s * 1_000_000), src, dst, sport, port, proto, 0, 24, 1024, flags)


def run(rule, packets):
    return [d for d in (rule.add(p) for p in packets) if d is not None]


def test_unanswered_scan_is_reported_once_with_details():
    rule = PortScanRule()
    hits = run(rule, [syn(i * 0.1, 1000 + i) for i in range(30)])     # 30 ports in 3 s
    assert len(hits) == 1
    d = hits[0]
    assert (d.threat_type, d.model_used, d.source_ip, d.dest_ip) == ("Port Scan", "Rule", ATTACKER, VICTIM)
    assert d.severity == "MEDIUM" and d.final and not d.suspicious and d.confidence == 1.0
    assert d.raw_features["Different ports"] == PORTSCAN_MIN_PORTS          # reported at the 20th port
    assert d.raw_features["Lowest port"] == 1000 and d.raw_features["Highest port"] == 1019
    assert d.probabilities == {"Port Scan": 1.0}


def test_long_scan_is_reported_again_after_60_seconds():
    rule = PortScanRule()
    hits = run(rule, [syn(i * 0.5, i + 1) for i in range(200)])         # 200 ports in 100 s
    assert len(hits) == 2                                                # at ~10 s and ~70 s
    assert hits[1].flow_start_us > hits[0].flow_start_us                 # separate database entries
    assert hits[0].flow_id != hits[1].flow_id


def test_normal_traffic_is_not_a_scan():
    rule = PortScanRule()
    browsing = [syn(i * 0.05, 443, dst=f"142.250.0.{i}") for i in range(100)]   # many sites, one port
    one_site = [syn(i * 0.05, port, dst="93.184.216.34") for i, port in enumerate([80, 443] * 50)]
    few_ports = [syn(i * 0.1, 2000 + i, dst="10.0.0.99") for i in range(PORTSCAN_MIN_PORTS - 1)]
    assert run(rule, browsing + one_site + few_ports) == []


def test_only_first_packets_of_tcp_connections_count():
    rule = PortScanRule()
    answers = [syn(i * 0.1, 3000 + i, flags=SYN | ACK) for i in range(50)]
    acks = [syn(i * 0.1, 4000 + i, flags=ACK) for i in range(50)]
    fins = [syn(i * 0.1, 5000 + i, flags=FIN | ACK) for i in range(50)]
    udp = [syn(i * 0.1, 6000 + i, flags=0, proto=17) for i in range(50)]
    assert run(rule, answers + acks + fins + udp) == []
    assert rule.syn_packets == 0


def test_slow_scan_outside_the_window_is_not_reported():
    # 20 ports, one every 0.6 s = 11.4 s: never 20 inside 10 s (a known limit of the rule)
    rule = PortScanRule()
    assert run(rule, [syn(i * 0.6, 7000 + i) for i in range(20)]) == []


def test_memory_guard_forgets_the_oldest_pairs():
    rule = PortScanRule(max_pairs=5)
    run(rule, [syn(0.01 * i, 80, dst=f"10.1.0.{i}") for i in range(50)])
    assert len(rule._syns) == 5


class NoModels:
    """The engine calls detect() for flows; this test only needs the rule."""

    def detect(self, flows, final=True):
        return []


def test_engine_reports_a_scan_the_models_never_see():
    packets = [syn(1000 + i * 0.01, 1 + i) for i in range(100)]          # SYNs only, no answers
    engine = DetectionEngine(NoModels())
    detections = engine.process_packets(packets)
    assert engine.flows_classified == 0                                  # 1-packet flows are dropped
    assert [(d.threat_type, d.model_used) for d in detections] == [("Port Scan", "Rule")]
    assert DetectionEngine(NoModels(), rules=[]).process_packets(packets) == []


# ---- FloodRule (DoS) ----------------------------------------------------------------------
def flood(n, port=80, over_s=2.0, src=ATTACKER, dst=VICTIM):
    """n connection requests to one port, spread over over_s seconds."""
    step = over_s / n
    return [syn(i * step, port, src=src, dst=dst, sport=40000 + (i % 5000)) for i in range(n)]


def test_flood_on_one_port_is_reported_as_dos_high():
    rule = FloodRule()
    hits = run(rule, flood(FLOOD_MIN_CONNECTIONS, port=80, over_s=2.0))
    assert len(hits) == 1
    d = hits[0]
    assert (d.threat_type, d.model_used, d.severity) == ("DoS", "Rule", "HIGH")
    assert d.source_ip == ATTACKER and d.dest_ip == VICTIM and d.dest_port == 80
    assert d.confidence == 1.0 and d.final and not d.suspicious
    assert d.raw_features["Connection requests (SYN)"] >= FLOOD_MIN_CONNECTIONS
    assert d.raw_features["Target port(s)"] == "80"
    assert d.probabilities == {"DoS": 1.0}


def test_flood_on_a_couple_of_ports_still_counts():
    rule = FloodRule()
    pkts = [syn(i * 0.004, 80 if i % 2 else 443) for i in range(FLOOD_MIN_CONNECTIONS + 20)]
    hits = run(rule, pkts)
    assert len(hits) == 1 and hits[0].threat_type == "DoS"
    assert hits[0].raw_features["Target port(s)"] == "80, 443"


def test_a_port_scan_is_not_a_flood():
    # many ports, one packet each: FloodRule must ignore it (PortScanRule handles scans)
    rule = FloodRule()
    assert run(rule, [syn(i * 0.004, 1000 + i) for i in range(FLOOD_MIN_CONNECTIONS + 50)]) == []


def test_slow_connections_are_not_a_flood():
    # enough connections but spread over 30 s: never MIN inside the 5 s window
    rule = FloodRule()
    assert run(rule, flood(FLOOD_MIN_CONNECTIONS, port=80, over_s=30.0)) == []


def test_flood_reported_again_after_the_repeat_time():
    rule = FloodRule()
    pkts = flood(FLOOD_MIN_CONNECTIONS, port=80, over_s=2.0)
    pkts += [syn(40 + i * 0.004, 80) for i in range(FLOOD_MIN_CONNECTIONS)]   # a second burst, >30 s later
    hits = run(rule, pkts)
    assert len(hits) == 2 and hits[0].flow_id != hits[1].flow_id


def test_scan_and_flood_rules_separate_in_the_engine():
    # a flood to one port -> DoS only (not a Port Scan)
    engine = DetectionEngine(NoModels())
    hits = engine.process_packets(flood(FLOOD_MIN_CONNECTIONS, port=80, over_s=2.0))
    assert [(d.threat_type, d.model_used) for d in hits] == [("DoS", "Rule")]

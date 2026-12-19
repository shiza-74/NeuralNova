"""Rule-based Port Scan check (works next to the AI models of MOD-03).

Why a rule? The models learned from CICFlowMeter flows, and CICFlowMeter (like
MOD-02) only reports flows with 2 or more packets. When a firewall drops the
probes silently (Windows Firewall does this by default), every probe is a single
SYN packet with no answer: such flows never reach the models, so the scan would
not be seen at all. Real IDS tools (Snort sfPortscan, Suricata) catch these
scans with the same kind of rule.

The rule: one source sends connection requests (TCP SYN without ACK) to at least
PORTSCAN_MIN_PORTS different ports of ONE destination within PORTSCAN_WINDOW_S
seconds. Normal programs connect to many addresses but to one or two ports of each
(80/443), so they stay far below the limit.

Results are Detections with model_used "Rule" and threat_type "Port Scan", so they
go through the same alert / database / dashboard path as the model results.
"""
from __future__ import annotations

from collections import OrderedDict, deque
from datetime import datetime, timezone

from modules.detector import Detection, severity_for
from modules.features import ACK, SYN, PacketInfo

PORTSCAN_WINDOW_S = 10          # look at the last 10 seconds
PORTSCAN_MIN_PORTS = 20         # different destination ports in that time
PORTSCAN_REPEAT_S = 60          # the same source -> destination is reported again after 60 s
MAX_TRACKED_PAIRS = 10_000      # memory guard during floods
RULE_NAME = "Rule"
PORT_SCAN = "Port Scan"


class PortScanRule:
    """Feed every captured packet to add(); it returns a Detection when a scan is seen."""

    def __init__(self, window_s: float = PORTSCAN_WINDOW_S, min_ports: int = PORTSCAN_MIN_PORTS,
                 repeat_s: float = PORTSCAN_REPEAT_S, max_pairs: int = MAX_TRACKED_PAIRS):
        self.window_us = int(window_s * 1_000_000)
        self.min_ports = min_ports
        self.repeat_us = int(repeat_s * 1_000_000)
        self.max_pairs = max_pairs
        # (src, dst) -> deque of (time, port) for SYNs inside the window
        self._syns: OrderedDict[tuple[str, str], deque] = OrderedDict()
        self._reported: dict[tuple[str, str], int] = {}   # (src, dst) -> time of the last report
        self.syn_packets = 0

    def add(self, p: PacketInfo) -> Detection | None:
        if p.protocol != 6 or not p.has(SYN) or p.has(ACK):
            return None                          # only the first packet of a TCP connection
        self.syn_packets += 1
        pair = (p.src_ip, p.dst_ip)
        probes = self._syns.get(pair)
        if probes is None:
            if len(self._syns) >= self.max_pairs:
                old, _ = self._syns.popitem(last=False)
                self._reported.pop(old, None)
            probes = self._syns[pair] = deque()
        else:
            self._syns.move_to_end(pair)
        probes.append((p.timestamp_us, p.dst_port))
        while probes and p.timestamp_us - probes[0][0] > self.window_us:
            probes.popleft()

        ports = {port for _, port in probes}
        if len(ports) < self.min_ports:
            return None
        last = self._reported.get(pair)
        if last is not None and p.timestamp_us - last < self.repeat_us:
            return None
        self._reported[pair] = p.timestamp_us
        return self._detection(p, probes, ports)

    def _detection(self, p: PacketInfo, probes: deque, ports: set[int]) -> Detection:
        first_us = probes[0][0]
        seconds = max((p.timestamp_us - first_us) / 1_000_000, 0.0)
        confidence = 1.0
        return Detection(
            timestamp=datetime.now(timezone.utc),
            threat_type=PORT_SCAN,
            confidence=confidence,
            model_used=RULE_NAME,
            severity=severity_for(PORT_SCAN, confidence),
            suspicious=False,
            final=True,
            flow_id=f"scan-{p.src_ip}-{p.dst_ip}-{first_us}",
            source_ip=p.src_ip, dest_ip=p.dst_ip,
            source_port=None, dest_port=None, protocol=6,   # many ports: none is shown
            packets=len(probes),
            flow_start=datetime.fromtimestamp(first_us / 1e6, timezone.utc),
            flow_start_us=first_us,
            probabilities={PORT_SCAN: 1.0},
            # shown in the dashboard instead of the 78 flow features
            raw_features={
                "Rule": f"{self.min_ports}+ ports in {self.window_us // 1_000_000} s",
                "Different ports": len(ports),
                "Connection requests (SYN)": len(probes),
                "Seconds": round(seconds, 2),
                "Lowest port": min(ports),
                "Highest port": max(ports),
            },
        )

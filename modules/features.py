"""MOD-02: Feature Extraction Module.

Groups captured packets into bidirectional flows and computes the 78 flow
features of the CICIDS2017 dataset, so that live traffic is described in
exactly the same way as the data the models were trained on (SDD 3.2).

Key classes (SDD 3.2): FlowAggregator, FeatureExtractor, FeatureNormalizer.

How CICIDS2017 computed its features
------------------------------------
CICIDS2017 was generated with CICFlowMeter V3 (2017). Its source code is not
public, so the rules below come from the oldest public CICFlowMeter source
(February 2018) and were checked against the 2.8 million rows of the dataset.
CICFlowMeter V3 has several bugs. They are copied on purpose, because the
models learned from data that contains them:

* Flags (FIN/SYN/...) and the Fwd/Bwd PSH/URG counts use the FIRST packet only.
* The 8 flag count columns are written in Java HashMap order, so the column
  names do not match their contents (see FLAG_COLUMNS below).
* The payload of the first packet is counted twice in "Packet Length
  Mean/Std/Variance/Min/Max" and in "Average Packet Size".
* Subflow features equal the totals; bulk features are always 0.
* "Fwd Header Length" appears twice ("Fwd Header Length.1").
* UDP packets get the header length of the last TCP packet seen.
* Payload length includes Ethernet padding (frames are at least 60 bytes).
* "Init_Win_bytes_backward" is the window of the LAST backward packet;
  both Init_Win values are -1 when there is no TCP packet in that direction.
* "act_data_pkt_fwd" does not count the first packet.
* A flow ends at the first FIN packet or 120 s after it started; packets
  more than 5 s apart separate "active" and "idle" periods.
"""
from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Iterable

import numpy as np

FLOW_TIMEOUT_US = 120_000_000      # 120 s, CICFlowMeter default
ACTIVITY_TIMEOUT_US = 5_000_000    # 5 s, CICFlowMeter default

# TCP flag bits (same values as in the TCP header)
FIN, SYN, RST, PSH, ACK, URG, ECE, CWR = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80

# Dataset column -> flag whose count it really contains (Java HashMap order:
# RST, PSH, ECE, SYN, ACK, FIN, URG, CWR). Verified on CICIDS2017: the column
# "SYN Flag Count" equals "Fwd PSH Flags" in 100 % of the 2,830,743 rows.
FLAG_COLUMNS = {
    "FIN Flag Count": RST,
    "SYN Flag Count": PSH,
    "RST Flag Count": ECE,
    "PSH Flag Count": SYN,
    "ACK Flag Count": ACK,
    "URG Flag Count": FIN,
    "CWE Flag Count": URG,
    "ECE Flag Count": CWR,
}

# The 78 features in the exact order of models/model_meta.json
FEATURE_NAMES = [
    "Destination Port", "Flow Duration", "Total Fwd Packets", "Total Backward Packets",
    "Total Length of Fwd Packets", "Total Length of Bwd Packets",
    "Fwd Packet Length Max", "Fwd Packet Length Min", "Fwd Packet Length Mean", "Fwd Packet Length Std",
    "Bwd Packet Length Max", "Bwd Packet Length Min", "Bwd Packet Length Mean", "Bwd Packet Length Std",
    "Flow Bytes/s", "Flow Packets/s", "Flow IAT Mean", "Flow IAT Std", "Flow IAT Max", "Flow IAT Min",
    "Fwd IAT Total", "Fwd IAT Mean", "Fwd IAT Std", "Fwd IAT Max", "Fwd IAT Min",
    "Bwd IAT Total", "Bwd IAT Mean", "Bwd IAT Std", "Bwd IAT Max", "Bwd IAT Min",
    "Fwd PSH Flags", "Bwd PSH Flags", "Fwd URG Flags", "Bwd URG Flags",
    "Fwd Header Length", "Bwd Header Length", "Fwd Packets/s", "Bwd Packets/s",
    "Min Packet Length", "Max Packet Length", "Packet Length Mean", "Packet Length Std",
    "Packet Length Variance",
    "FIN Flag Count", "SYN Flag Count", "RST Flag Count", "PSH Flag Count", "ACK Flag Count",
    "URG Flag Count", "CWE Flag Count", "ECE Flag Count",
    "Down/Up Ratio", "Average Packet Size", "Avg Fwd Segment Size", "Avg Bwd Segment Size",
    "Fwd Header Length.1",
    "Fwd Avg Bytes/Bulk", "Fwd Avg Packets/Bulk", "Fwd Avg Bulk Rate",
    "Bwd Avg Bytes/Bulk", "Bwd Avg Packets/Bulk", "Bwd Avg Bulk Rate",
    "Subflow Fwd Packets", "Subflow Fwd Bytes", "Subflow Bwd Packets", "Subflow Bwd Bytes",
    "Init_Win_bytes_forward", "Init_Win_bytes_backward", "act_data_pkt_fwd", "min_seg_size_forward",
    "Active Mean", "Active Std", "Active Max", "Active Min",
    "Idle Mean", "Idle Std", "Idle Max", "Idle Min",
]
assert len(FEATURE_NAMES) == 78


@dataclass(slots=True)
class PacketInfo:
    """One parsed IPv4 packet (produced by MOD-01)."""

    timestamp_us: int      # capture time in microseconds
    src_ip: str
    dst_ip: str
    src_port: int          # 0 if not TCP/UDP
    dst_port: int          # 0 if not TCP/UDP
    protocol: int          # 6 = TCP, 17 = UDP, 0 = other (as in CICFlowMeter)
    payload_bytes: int
    header_bytes: int
    tcp_window: int = -1   # -1 if not TCP
    flags: int = 0         # TCP flag bits

    def has(self, flag: int) -> bool:
        return bool(self.flags & flag)


def _java_signed_bytes(ip: str) -> list[int]:
    return [b - 256 if b > 127 else b for b in (int(x) for x in ip.split("."))]


def flow_key(p: PacketInfo) -> tuple:
    """Bidirectional flow id, computed exactly like CICFlowMeter's generateFlowId().

    The direction is decided by comparing the IP addresses byte by byte as signed
    Java bytes; both directions of a connection get the same key.
    """
    forward = True
    for a, b in zip(_java_signed_bytes(p.src_ip), _java_signed_bytes(p.dst_ip)):
        if a != b:
            forward = a < b
            break
    if forward:
        return (p.src_ip, p.dst_ip, p.src_port, p.dst_port, p.protocol)
    return (p.dst_ip, p.src_ip, p.dst_port, p.src_port, p.protocol)


class RunningStats:
    """Running statistics that behave like Apache commons-math SummaryStatistics.

    Standard deviation and variance are sample values (divided by n - 1);
    they are 0 for a single value.
    """

    __slots__ = ("n", "total", "mean", "m2", "min", "max")

    def __init__(self) -> None:
        self.n = 0
        self.total = 0.0
        self.mean = 0.0
        self.m2 = 0.0
        self.min = math.nan
        self.max = math.nan

    def add(self, x: float) -> None:
        self.n += 1
        self.total += x
        delta = x - self.mean
        self.mean += delta / self.n
        self.m2 += delta * (x - self.mean)
        if self.n == 1:
            self.min = self.max = x
        else:
            self.min = min(self.min, x)
            self.max = max(self.max, x)

    @property
    def variance(self) -> float:
        if self.n == 0:
            return math.nan
        return 0.0 if self.n == 1 else self.m2 / (self.n - 1)

    @property
    def std(self) -> float:
        return math.sqrt(self.variance)


class Flow:
    """One bidirectional flow (a copy of CICFlowMeter's BasicFlow)."""

    def __init__(self, first: PacketInfo, orientation: PacketInfo | None = None):
        self.fwd_stats = RunningStats()
        self.bwd_stats = RunningStats()
        self.length_stats = RunningStats()
        self.flow_iat = RunningStats()
        self.fwd_iat = RunningStats()
        self.bwd_iat = RunningStats()
        self.active = RunningStats()
        self.idle = RunningStats()
        self.fwd_count = 0
        self.bwd_count = 0
        self.fwd_bytes = 0
        self.bwd_bytes = 0
        self.fwd_header = 0
        self.bwd_header = 0
        self.act_data_pkt_fwd = 0
        self.min_seg_size_forward = 0
        self.init_win_fwd = -1
        self.init_win_bwd = -1
        self.fwd_psh = self.fwd_urg = 0
        self.first_flags = first.flags
        self.packets_since_first = 0

        # The first packet is always treated as forward
        self.src_ip, self.dst_ip = first.src_ip, first.dst_ip
        self.src_port, self.dst_port = first.src_port, first.dst_port
        self.protocol = first.protocol
        self.start = self.last_seen = first.timestamp_us
        self.start_active = self.end_active = first.timestamp_us
        self.fwd_last_seen = first.timestamp_us

        self.length_stats.add(first.payload_bytes)   # bug copied: first payload is added twice
        self.length_stats.add(first.payload_bytes)
        self.fwd_stats.add(first.payload_bytes)
        self.fwd_count = 1
        self.fwd_bytes = first.payload_bytes
        self.fwd_header = first.header_bytes
        self.min_seg_size_forward = first.header_bytes
        self.init_win_fwd = first.tcp_window
        if first.has(PSH):
            self.fwd_psh = 1
        if first.has(URG):
            self.fwd_urg = 1

        # A flow restarted after a timeout keeps the direction of the old flow
        if orientation is not None:
            self.src_ip, self.dst_ip = orientation.src_ip, orientation.dst_ip
            self.src_port, self.dst_port = orientation.src_port, orientation.dst_port

    @property
    def packet_count(self) -> int:
        return self.fwd_count + self.bwd_count

    def is_forward(self, p: PacketInfo) -> bool:
        return p.src_ip == self.src_ip

    def update_active_idle(self, now_us: int, threshold_us: int = ACTIVITY_TIMEOUT_US) -> None:
        if now_us - self.end_active > threshold_us:
            if self.end_active - self.start_active > 0:
                self.active.add(self.end_active - self.start_active)
            self.idle.add(now_us - self.end_active)
            self.start_active = self.end_active = now_us
        else:
            self.end_active = now_us

    def add_packet(self, p: PacketInfo) -> None:
        ts = p.timestamp_us
        self.length_stats.add(p.payload_bytes)
        if self.is_forward(p):
            if p.payload_bytes >= 1:
                self.act_data_pkt_fwd += 1
            self.fwd_stats.add(p.payload_bytes)
            self.fwd_header += p.header_bytes
            self.fwd_count += 1
            self.fwd_bytes += p.payload_bytes
            if self.fwd_count > 1:
                self.fwd_iat.add(ts - self.fwd_last_seen)
            self.fwd_last_seen = ts
            self.min_seg_size_forward = min(p.header_bytes, self.min_seg_size_forward)
        else:
            self.bwd_stats.add(p.payload_bytes)
            self.init_win_bwd = p.tcp_window
            self.bwd_header += p.header_bytes
            self.bwd_count += 1
            self.bwd_bytes += p.payload_bytes
            if self.bwd_count > 1:
                self.bwd_iat.add(ts - self.bwd_last_seen)
            self.bwd_last_seen = ts
        self.flow_iat.add(ts - self.last_seen)
        self.last_seen = ts

    def features(self) -> dict[str, float]:
        """The 78 CICIDS2017 features of this flow."""
        duration = self.last_seen - self.start
        seconds = duration / 1_000_000
        total_bytes = self.fwd_bytes + self.bwd_bytes
        f: dict[str, float] = {
            "Destination Port": self.dst_port,
            "Flow Duration": duration,
            "Total Fwd Packets": self.fwd_count,
            "Total Backward Packets": self.bwd_count,
            "Total Length of Fwd Packets": self.fwd_bytes,
            "Total Length of Bwd Packets": self.bwd_bytes,
        }
        for prefix, s in (("Fwd", self.fwd_stats), ("Bwd", self.bwd_stats)):
            has = s.n > 0
            f[f"{prefix} Packet Length Max"] = s.max if has else 0
            f[f"{prefix} Packet Length Min"] = s.min if has else 0
            f[f"{prefix} Packet Length Mean"] = s.mean if has else 0
            f[f"{prefix} Packet Length Std"] = s.std if has else 0
        # Java divides by zero here: Infinity or NaN when the duration is 0
        f["Flow Bytes/s"] = total_bytes / seconds if seconds else (math.nan if total_bytes == 0 else math.inf)
        f["Flow Packets/s"] = self.packet_count / seconds if seconds else math.inf
        f["Flow IAT Mean"] = self.flow_iat.mean if self.flow_iat.n else math.nan
        f["Flow IAT Std"] = self.flow_iat.std
        f["Flow IAT Max"] = self.flow_iat.max
        f["Flow IAT Min"] = self.flow_iat.min
        for prefix, count, s in (("Fwd", self.fwd_count, self.fwd_iat), ("Bwd", self.bwd_count, self.bwd_iat)):
            has = count > 1
            f[f"{prefix} IAT Total"] = s.total if has else 0
            f[f"{prefix} IAT Mean"] = s.mean if has else 0
            f[f"{prefix} IAT Std"] = s.std if has else 0
            f[f"{prefix} IAT Max"] = s.max if has else 0
            f[f"{prefix} IAT Min"] = s.min if has else 0
        f["Fwd PSH Flags"] = self.fwd_psh
        f["Bwd PSH Flags"] = 0       # the first packet is always forward
        f["Fwd URG Flags"] = self.fwd_urg
        f["Bwd URG Flags"] = 0
        f["Fwd Header Length"] = self.fwd_header
        f["Bwd Header Length"] = self.bwd_header
        f["Fwd Packets/s"] = self.fwd_count / seconds if duration > 0 else 0
        f["Bwd Packets/s"] = self.bwd_count / seconds if duration > 0 else 0
        s = self.length_stats
        f["Min Packet Length"] = s.min
        f["Max Packet Length"] = s.max
        f["Packet Length Mean"] = s.mean
        f["Packet Length Std"] = s.std
        f["Packet Length Variance"] = s.variance
        for column, flag in FLAG_COLUMNS.items():
            f[column] = 1 if self.first_flags & flag else 0
        f["Down/Up Ratio"] = self.bwd_count // self.fwd_count if self.fwd_count else 0
        f["Average Packet Size"] = s.total / self.packet_count
        f["Avg Fwd Segment Size"] = self.fwd_stats.total / self.fwd_count if self.fwd_count else 0
        f["Avg Bwd Segment Size"] = self.bwd_stats.total / self.bwd_count if self.bwd_count else 0
        f["Fwd Header Length.1"] = self.fwd_header
        for name in ("Fwd Avg Bytes/Bulk", "Fwd Avg Packets/Bulk", "Fwd Avg Bulk Rate",
                     "Bwd Avg Bytes/Bulk", "Bwd Avg Packets/Bulk", "Bwd Avg Bulk Rate"):
            f[name] = 0
        f["Subflow Fwd Packets"] = self.fwd_count
        f["Subflow Fwd Bytes"] = self.fwd_bytes
        f["Subflow Bwd Packets"] = self.bwd_count
        f["Subflow Bwd Bytes"] = self.bwd_bytes
        f["Init_Win_bytes_forward"] = self.init_win_fwd
        f["Init_Win_bytes_backward"] = self.init_win_bwd
        f["act_data_pkt_fwd"] = self.act_data_pkt_fwd
        f["min_seg_size_forward"] = self.min_seg_size_forward
        for prefix, st in (("Active", self.active), ("Idle", self.idle)):
            has = st.n > 0
            f[f"{prefix} Mean"] = st.mean if has else 0
            f[f"{prefix} Std"] = st.std if has else 0
            f[f"{prefix} Max"] = st.max if has else 0
            f[f"{prefix} Min"] = st.min if has else 0
        return {name: f[name] for name in FEATURE_NAMES}

    def summary(self) -> dict:
        """Flow identity for logging (SDD 4.2: source_ip, dest_ip, ...)."""
        return {
            "source_ip": self.src_ip, "dest_ip": self.dst_ip,
            "source_port": self.src_port, "dest_port": self.dst_port,
            "protocol": self.protocol, "start_us": self.start, "last_seen_us": self.last_seen,
            "packets": self.packet_count,
        }


class FlowAggregator:
    """Turns a stream of packets into finished flows (CICFlowMeter's FlowGenerator).

    add_packet() returns the flows that finished because of this packet.
    expire() finishes flows during live capture, flush() at the end of a capture.
    Flows with a single packet are never reported (as in CICFlowMeter).
    """

    def __init__(self, flow_timeout_us: int = FLOW_TIMEOUT_US,
                 activity_timeout_us: int = ACTIVITY_TIMEOUT_US, max_flows: int = 100_000):
        self.flow_timeout_us = flow_timeout_us
        self.activity_timeout_us = activity_timeout_us
        self.max_flows = max_flows
        self.flows: dict[tuple, Flow] = {}

    def __len__(self) -> int:
        return len(self.flows)

    def add_packet(self, p: PacketInfo) -> list[Flow]:
        finished: list[Flow] = []
        key = flow_key(p)
        flow = self.flows.get(key)
        if flow is None:
            if len(self.flows) >= self.max_flows:      # memory guard during floods
                oldest_key = next(iter(self.flows))
                old = self.flows.pop(oldest_key)
                if old.packet_count > 1:
                    finished.append(old)
            self.flows[key] = Flow(p)
        elif p.timestamp_us - flow.start > self.flow_timeout_us:
            if flow.packet_count > 1:
                finished.append(flow)
            del self.flows[key]
            orientation = PacketInfo(0, flow.src_ip, flow.dst_ip, flow.src_port, flow.dst_port,
                                     flow.protocol, 0, 0)
            self.flows[key] = Flow(p, orientation)
        elif p.has(FIN):
            flow.add_packet(p)
            finished.append(flow)
            del self.flows[key]
        else:
            flow.update_active_idle(p.timestamp_us, self.activity_timeout_us)
            flow.add_packet(p)
        return finished

    def expire(self, now_us: int, idle_timeout_us: int | None = None) -> list[Flow]:
        """Finish flows older than the flow timeout (and, if given, idle longer than idle_timeout_us).

        CICFlowMeter only checks timeouts when a new packet arrives; a live system must
        also check the clock, otherwise a flow that receives no more packets is never reported.
        """
        finished = []
        for key in list(self.flows):
            flow = self.flows[key]
            too_old = now_us - flow.start > self.flow_timeout_us
            too_idle = idle_timeout_us is not None and now_us - flow.last_seen > idle_timeout_us
            if too_old or too_idle:
                del self.flows[key]
                if flow.packet_count > 1:
                    finished.append(flow)
        return finished

    def flush(self) -> list[Flow]:
        finished = [f for f in self.flows.values() if f.packet_count > 1]
        self.flows.clear()
        return finished


class FeatureExtractor:
    """Builds the feature matrix (rows x 78) from finished flows."""

    feature_names = FEATURE_NAMES

    @staticmethod
    def to_matrix(flows: Iterable[Flow]) -> np.ndarray:
        rows = [list(flow.features().values()) for flow in flows]
        if not rows:
            return np.empty((0, len(FEATURE_NAMES)), dtype=np.float64)
        return np.array(rows, dtype=np.float64)


class FeatureNormalizer:
    """Applies the same preprocessing as training: non-finite -> 0, then scaler.pkl."""

    def __init__(self, scaler):
        self.scaler = scaler

    def transform(self, matrix: np.ndarray) -> np.ndarray:
        x = np.array(matrix, dtype=np.float64, copy=True)
        x[~np.isfinite(x)] = 0.0
        return self.scaler.transform(x.astype(np.float32)).astype(np.float32)

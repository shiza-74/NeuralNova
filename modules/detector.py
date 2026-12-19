"""MOD-03: AI Threat Detection Engine (Random Forest + XGBoost + LSTM).

Loads the trained models once at startup (SDD 3.3) and classifies every
finished flow from MOD-02 as Normal / DoS / DDoS / Port Scan / Brute Force /
Malware with a confidence score (0-1).

Hybrid rule (the same rule that was evaluated in notebooks/train_models.ipynb):
1. Random Forest classifies the flow (78 features).
2. If the RF confidence is 0.70 or more, the RF answer is final (model_used "RF").
3. Otherwise the probabilities of RF, XGBoost and LSTM are averaged
   (model_used "Ensemble"). The LSTM looks at this flow together with the 49
   flows that finished before it (window of 50 flows, as in training). Right
   after start-up, while fewer than 50 flows have been seen, RF and XGBoost
   are averaged without the LSTM.

Key classes: ModelBundle (model files), ThreatDetector (hybrid decision),
FlowHistory (last 50 flows for the LSTM), Detection (one result),
DetectionEngine (capture -> flows -> detection, in a background thread).

When is a flow classified?
CICFlowMeter, which produced the training data, ends a flow at its first FIN
packet or 120 s after it started. The engine keeps exactly these rules, so live
flows have the same features as the training flows; their result is "final".
Flows without a FIN (for example port scan probes) would only be reported
after 120 s, so a flow that has been quiet for 5 s gets an EARLY check as well
("final" = False). The flow itself is not cut: it continues, and gets its final
result later. In CICIDS2017, 99.8 % of Port Scan flows have no gap longer than
1 s, so for them the early result uses the complete flow.
"""
from __future__ import annotations

import json
import logging
import os
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Iterable

import numpy as np

from modules.features import (
    FEATURE_NAMES, FeatureExtractor, FeatureNormalizer, Flow, FlowAggregator, PacketInfo, flow_key,
)

log = logging.getLogger(__name__)

DEFAULT_MODELS_DIR = Path(__file__).resolve().parent.parent / "models"
NORMAL = "Normal"

# Severity of each class when the models are sure (confidence >= 0.70).
# With a lower confidence the severity goes down one level.
BASE_SEVERITY = {
    "Normal": "LOW",
    "Port Scan": "MEDIUM",
    "Brute Force": "HIGH",
    "DoS": "HIGH",
    "Malware": "HIGH",
    "DDoS": "CRITICAL",
}
SEVERITY_LEVELS = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
SURE_CONFIDENCE = 0.70       # below this the severity is lowered one level
SUSPICIOUS_CONFIDENCE = 0.50  # below this the result is marked "suspicious" (models unsure)
EARLY_CHECK_IDLE_US = 5_000_000  # early check after 5 s without packets


def severity_for(threat_type: str, confidence: float) -> str:
    level = SEVERITY_LEVELS.index(BASE_SEVERITY[threat_type])
    if threat_type != NORMAL and confidence < SURE_CONFIDENCE:
        level = max(level - 1, 0)
    return SEVERITY_LEVELS[level]


class ModelBundle:
    """The four model files plus model_meta.json, loaded once (SDD 3.3)."""

    def __init__(self, models_dir: str | Path = DEFAULT_MODELS_DIR):
        import joblib
        import xgboost as xgb

        os.environ.setdefault("TF_CPP_MIN_LOG_LEVEL", "3")
        import tensorflow as tf

        models_dir = Path(models_dir)
        self.meta = json.loads((models_dir / "model_meta.json").read_text())
        if self.meta["features"] != FEATURE_NAMES:
            raise ValueError("model_meta.json features do not match modules/features.py")
        self.classes: list[str] = self.meta["classes"]
        self.sequence_length: int = self.meta["sequence_length"]
        self.rf_threshold: float = self.meta["rf_confidence_threshold"]
        self.normalizer = FeatureNormalizer(joblib.load(models_dir / "scaler.pkl"))
        self.rf = joblib.load(models_dir / "rf_model.pkl")
        self.rf.n_jobs = 1                   # small batches: one thread is fastest
        self.xgb = xgb.XGBClassifier()
        self.xgb.load_model(models_dir / "xgb_model.json")
        self.lstm = tf.keras.models.load_model(models_dir / "lstm_model.h5", compile=False)
        # Compiled once: calling the Keras model directly costs ~120 ms per call in Python
        # overhead; the compiled graph gives the same numbers in ~5 ms.
        self._lstm_graph = tf.function(
            lambda x: self.lstm(x, training=False),
            input_signature=[tf.TensorSpec([None, self.sequence_length, len(FEATURE_NAMES)], tf.float32)])
        # The first call of each model is slow (setup); do it now, not on the first real flow.
        dummy = np.zeros((1, self.sequence_length, len(FEATURE_NAMES)), dtype=np.float32)
        self.lstm_proba(dummy)
        self.rf.predict_proba(dummy[0, :1])
        self.xgb.predict_proba(dummy[0, :1])

    def lstm_proba(self, windows: np.ndarray) -> np.ndarray:
        return self._lstm_graph(np.ascontiguousarray(windows, dtype=np.float32)).numpy()


class FlowHistory:
    """Normalized feature vectors of the last finished flows, in the order they finished."""

    def __init__(self, length: int = 50):
        self.length = length
        self._rows: deque[np.ndarray] = deque(maxlen=length - 1)

    def __len__(self) -> int:
        return len(self._rows)

    def previous(self) -> np.ndarray:
        """The flows before the next one (at most length - 1 rows)."""
        if not self._rows:
            return np.empty((0, 0), dtype=np.float32)
        return np.stack(self._rows)

    def extend(self, rows: np.ndarray) -> None:
        for row in rows:
            self._rows.append(row)

    def clear(self) -> None:
        self._rows.clear()


@dataclass
class Detection:
    """Result for one flow. Field names follow the 'threats' collection (SDD 4.2)."""

    timestamp: datetime
    threat_type: str
    confidence: float
    model_used: str              # "RF" or "Ensemble"
    severity: str                # LOW | MEDIUM | HIGH | CRITICAL
    suspicious: bool             # True when the models are unsure (confidence < 0.50)
    final: bool                  # False for an early check of a flow that is still open
    flow_id: str
    source_ip: str
    dest_ip: str
    source_port: int
    dest_port: int
    protocol: int
    packets: int
    flow_start: datetime
    flow_start_us: int           # exact start in microseconds (MongoDB dates keep only milliseconds)
    probabilities: dict[str, float]
    raw_features: dict[str, float] = field(repr=False)
    latency_ms: float = 0.0      # time spent by the detector for this batch

    @property
    def is_threat(self) -> bool:
        return self.threat_type != NORMAL

    def to_dict(self) -> dict:
        d = {k: getattr(self, k) for k in self.__dataclass_fields__}
        d["is_threat"] = self.is_threat
        return d


def flow_id(flow: Flow) -> str:
    """Same format as CICFlowMeter: dstIP-srcIP-dstPort-srcPort-protocol (smaller IP first)."""
    a, b, pa, pb, proto = flow_key(PacketInfo(0, flow.src_ip, flow.dst_ip, flow.src_port,
                                              flow.dst_port, flow.protocol, 0, 0))
    return f"{a}-{b}-{pa}-{pb}-{proto}"


def _json_number(value: float) -> float | None:
    value = float(value)
    return value if np.isfinite(value) else None    # Infinity/NaN are not valid JSON


class ThreatDetector:
    """Applies the hybrid RF / XGBoost / LSTM rule to flows."""

    def __init__(self, models: ModelBundle):
        self.models = models
        self.history = FlowHistory(models.sequence_length)
        self._lock = threading.Lock()

    # ---- core decision on normalized features -------------------------------------------
    def hybrid_proba(self, xs: np.ndarray, previous: np.ndarray, update_history: bool):
        """Probabilities for each row of xs (normalized), and the model used per row.

        previous: normalized rows of the flows that finished before xs[0].
        For row i the LSTM window is (previous + xs[:i+1])[-50:].
        """
        m = self.models
        rf_p = m.rf.predict_proba(xs)
        proba = rf_p.copy()
        used = np.full(len(xs), "RF", dtype=object)
        borderline = np.flatnonzero(rf_p.max(axis=1) < m.rf_threshold)
        if len(borderline):
            xgb_p = m.xgb.predict_proba(xs[borderline])
            seq = m.sequence_length
            stream = xs if previous.size == 0 else np.concatenate([previous, xs])
            offset = len(stream) - len(xs)
            with_lstm = [i for i in borderline if offset + i + 1 >= seq]
            lstm_p = {}
            if with_lstm:
                windows = np.stack([stream[offset + i + 1 - seq: offset + i + 1] for i in with_lstm])
                lstm_p = dict(zip(with_lstm, m.lstm_proba(windows)))
            for j, i in enumerate(borderline):
                if i in lstm_p:
                    proba[i] = (rf_p[i] + xgb_p[j] + lstm_p[i]) / 3
                else:
                    proba[i] = (rf_p[i] + xgb_p[j]) / 2
                used[i] = "Ensemble"
        if update_history:
            self.history.extend(xs)
        return proba, used

    # ---- public API ----------------------------------------------------------------------
    def detect(self, flows: list[Flow], final: bool = True) -> list[Detection]:
        """Classify flows. Final flows (in the order they finished) are added to the LSTM history;
        early checks of open flows are not."""
        if not flows:
            return []
        started = time.perf_counter()
        raw = FeatureExtractor.to_matrix(flows)
        xs = self.models.normalizer.transform(raw)
        with self._lock:
            previous = self.history.previous()
            proba, used = self.hybrid_proba(xs, previous, update_history=final)
        latency_ms = (time.perf_counter() - started) * 1000
        now = datetime.now(timezone.utc)
        classes = self.models.classes
        results = []
        for flow, row, p, model_used in zip(flows, raw, proba, used):
            best = int(p.argmax())
            threat_type, confidence = classes[best], float(p[best])
            results.append(Detection(
                timestamp=now,
                threat_type=threat_type,
                confidence=round(confidence, 4),
                model_used=str(model_used),
                severity=severity_for(threat_type, confidence),
                suspicious=confidence < SUSPICIOUS_CONFIDENCE,
                final=final,
                flow_id=flow_id(flow),
                source_ip=flow.src_ip, dest_ip=flow.dst_ip,
                source_port=flow.src_port, dest_port=flow.dst_port,
                protocol=flow.protocol, packets=flow.packet_count,
                flow_start=datetime.fromtimestamp(flow.start / 1e6, timezone.utc),
                flow_start_us=int(flow.start),
                probabilities={c: round(float(v), 4) for c, v in zip(classes, p)},
                raw_features={n: _json_number(v) for n, v in zip(FEATURE_NAMES, row)},
                latency_ms=round(latency_ms, 2),
            ))
        return results

    def reset(self) -> None:
        with self._lock:
            self.history.clear()


class DetectionEngine:
    """Packets -> flows -> detections (FR002-FR005).

    Live use (FR001/FR010):
        engine = DetectionEngine(detector, packet_queue, on_detections=callback)
        engine.start(); ...; engine.stop()
    Offline use (a saved capture or tests):
        detections = engine.process_packets(read_pcap("file.pcap"))
    """

    def __init__(self, detector: ThreatDetector, packet_queue=None,
                 on_detections: Callable[[list[Detection]], None] | None = None,
                 early_check_idle_us: int | None = EARLY_CHECK_IDLE_US,
                 check_interval_s: float = 1.0, clock: Callable[[], float] = time.time,
                 rules="default"):
        self.detector = detector
        self.queue = packet_queue
        self.on_detections = on_detections
        self.early_check_idle_us = early_check_idle_us
        self.check_interval_s = check_interval_s
        self.clock = clock
        self.aggregator = FlowAggregator()
        if rules == "default":                   # rules for attacks the models cannot see (modules/scan_rule.py)
            from modules.scan_rule import FloodRule, PortScanRule
            rules = [PortScanRule(), FloodRule()]
        self.rules = list(rules) if rules else []
        self._rule_hits: list[Detection] = []
        self.packets_processed = 0
        self.flows_classified = 0
        self.error: Exception | None = None
        self._early_checked: dict[tuple, int] = {}   # open flow -> last_seen when checked
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    # ---- shared logic --------------------------------------------------------------------
    def _add_packets(self, packets: Iterable[PacketInfo]) -> list[Flow]:
        finished = []
        for p in packets:
            finished += self.aggregator.add_packet(p)
            self.packets_processed += 1
            for rule in self.rules:
                hit = rule.add(p)
                if hit is not None:
                    self._rule_hits.append(hit)
        return finished

    def _housekeeping(self, now_us: int) -> tuple[list[Flow], list[Flow]]:
        """Flows past the 120 s timeout (final) and quiet open flows (early check)."""
        finished = self.aggregator.expire(now_us)
        early = []
        if self.early_check_idle_us is not None:
            open_ids = set()
            for key, flow in self.aggregator.flows.items():
                ident = (key, flow.start)
                open_ids.add(ident)
                if (flow.packet_count > 1 and now_us - flow.last_seen >= self.early_check_idle_us
                        and self._early_checked.get(ident) != flow.last_seen):
                    self._early_checked[ident] = flow.last_seen
                    early.append(flow)
            for ident in list(self._early_checked):
                if ident not in open_ids:
                    del self._early_checked[ident]
        return finished, early

    def _classify(self, finished: list[Flow], early: list[Flow]) -> list[Detection]:
        detections = self.detector.detect(finished, final=True) + self.detector.detect(early, final=False)
        detections += self._rule_hits
        self._rule_hits = []
        self.flows_classified += len(finished)
        if detections and self.on_detections:
            self.on_detections(detections)
        return detections

    # ---- offline -------------------------------------------------------------------------
    def process_packets(self, packets: Iterable[PacketInfo], flush: bool = True) -> list[Detection]:
        """Classify a saved capture, using packet time as the clock."""
        results: list[Detection] = []
        finished: list[Flow] = []
        next_check = None
        interval_us = int(self.check_interval_s * 1e6)
        for p in packets:
            if next_check is None:
                next_check = p.timestamp_us + interval_us
            if p.timestamp_us >= next_check:   # what the live loop does once per second
                # One check at the time of this packet gives the same result as one check per
                # second during a quiet gap: no packet arrived in between.
                expired, early = self._housekeeping(p.timestamp_us)
                results += self._classify(finished + expired, early)
                finished = []
                next_check = p.timestamp_us + interval_us
            finished += self._add_packets([p])
        if finished or self._rule_hits:
            results += self._classify(finished, [])
        if flush:
            results += self._classify(self.aggregator.flush(), [])
            self._early_checked.clear()
        return results

    # ---- live ----------------------------------------------------------------------------
    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def start(self) -> None:
        if self.queue is None:
            raise ValueError("DetectionEngine needs a PacketQueue for live monitoring")
        if self.running:
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="DetectionEngine", daemon=True)
        self._thread.start()

    def stop(self, timeout: float = 10.0, flush: bool = True) -> list[Detection]:
        """Stop the engine; with flush=True the flows that are still open are classified."""
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout)
        self._thread = None
        if not flush:
            return []
        finished = self._add_packets(self.queue.get_batch(10_000_000, timeout=0)) if self.queue else []
        flows = finished + self.aggregator.flush()
        self._early_checked.clear()
        return self._classify(flows, [])

    def _run(self) -> None:
        next_check = self.clock() + self.check_interval_s
        while not self._stop.is_set():
            try:
                finished = self._add_packets(self.queue.get_batch(max_items=5000, timeout=0.2))
                early: list[Flow] = []
                if self.clock() >= next_check:
                    expired, early = self._housekeeping(int(self.clock() * 1_000_000))
                    finished += expired
                    next_check = self.clock() + self.check_interval_s
                if finished or early or self._rule_hits:
                    self._classify(finished, early)
            except Exception as exc:  # noqa: BLE001 - keep monitoring alive (NFR004)
                self.error = exc
                log.exception("Detection error: %s", exc)
                time.sleep(0.5)

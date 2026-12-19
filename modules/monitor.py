"""Monitoring service: connects all modules while monitoring is running (FR001-FR010).

    PacketSniffer (MOD-01) -> DetectionEngine (MOD-02 + MOD-03) -> handle_detections():
        1. decide the response (auto-block for sure HIGH/CRITICAL attacks, FR008)
        2. save to MongoDB (MOD-08)
        3. push alerts to the dashboard over the WebSocket /ws/alerts (FR009)

The trained models are loaded once in the background when the backend starts
(10-30 seconds); monitoring can start as soon as they are ready.
"""
from __future__ import annotations

import asyncio
import logging
import threading
import time
from datetime import datetime, timezone
from typing import Any, Callable

import config
from modules.capture import CaptureError, InterfaceSelector, PacketQueue, PacketSniffer
from modules.database import Database, default_action
from modules.detector import Detection, DetectionEngine, ModelBundle, ThreatDetector
from modules.firewall import Firewall

log = logging.getLogger(__name__)

ALERT_REPEAT_SECONDS = 10      # the same attacker + attack type is announced at most every 10 s


class MonitoringError(RuntimeError):
    """Monitoring cannot start (models not ready, capture failed, ...). Has a short error code."""

    def __init__(self, message: str, code: str):
        super().__init__(message)
        self.code = code


class AlertHub:
    """Sends JSON messages to every connected dashboard (WebSocket), from any thread."""

    def __init__(self):
        self._clients: set = set()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._lock = threading.Lock()

    def bind_loop(self, loop: asyncio.AbstractEventLoop) -> None:
        self._loop = loop

    def connect(self, websocket) -> None:
        """Adds an accepted, logged-in WebSocket to the list that receives alerts."""
        with self._lock:
            self._clients.add(websocket)

    def disconnect(self, websocket) -> None:
        with self._lock:
            self._clients.discard(websocket)

    @property
    def client_count(self) -> int:
        return len(self._clients)

    async def _send_all(self, message: dict) -> None:
        with self._lock:
            clients = list(self._clients)
        for ws in clients:
            try:
                await ws.send_json(message)
            except Exception:  # noqa: BLE001 - a closed browser tab
                self.disconnect(ws)

    def publish(self, message: dict) -> None:
        """Thread-safe: may be called from the capture/detection threads."""
        if self._loop is None or self._loop.is_closed() or not self._clients:
            return
        asyncio.run_coroutine_threadsafe(self._send_all(message), self._loop)


def _iso(value: Any) -> Any:
    return value.isoformat() if isinstance(value, datetime) else value


def alert_payload(d: Detection, threat_id: str | None, action: str, count: int = 1) -> dict:
    return {
        "id": threat_id, "timestamp": _iso(d.timestamp), "threat_type": d.threat_type,
        "severity": d.severity, "confidence": d.confidence, "model_used": d.model_used,
        "source_ip": d.source_ip, "dest_ip": d.dest_ip, "source_port": d.source_port,
        "dest_port": d.dest_port, "protocol": d.protocol, "final": d.final,
        "suspicious": d.suspicious, "action_taken": action, "count": count,
    }


STATUS_PUSH_S = 1.0     # live counters are pushed to the dashboards every second while running


class MonitoringService:
    """One instance per backend. Thread-safe start/stop."""

    def __init__(self, db: Database, alerts: AlertHub, firewall: Firewall | None = None,
                 sniffer_factory: Callable[[PacketQueue, str], Any] | None = None,
                 engine_options: dict | None = None):
        self.db = db
        self.alerts = alerts
        self.firewall = firewall or Firewall(config.PROTECTED_IPS)
        self.sniffer_factory = sniffer_factory or (lambda q, iface: PacketSniffer(q, iface))
        self.engine_options = engine_options or {}
        self.models: ModelBundle | None = None
        self.models_error: str | None = None
        self.models_loading = False
        self._lock = threading.Lock()
        self._sniffer = None
        self._engine: DetectionEngine | None = None
        self._queue: PacketQueue | None = None
        self.interface: str | None = None
        self.started_at: datetime | None = None
        self.threats_detected = 0
        self.ips_blocked = 0
        self._last_alert: dict[tuple[str, str], tuple[float, int]] = {}
        self._ticker_stop: threading.Event | None = None

    # ---- models ----------------------------------------------------------------------------
    def load_models_in_background(self) -> threading.Thread:
        def load():
            self.models_loading = True
            started = time.perf_counter()
            try:
                self.models = ModelBundle(config.MODELS_DIR)
                log.info("Models loaded in %.1f s", time.perf_counter() - started)
            except Exception as exc:  # noqa: BLE001
                self.models_error = f"{exc.__class__.__name__}: {exc}"
                log.exception("Could not load models")
            finally:
                self.models_loading = False
                self.alerts.publish({"type": "status", "data": self.status()})   # "Start" can be used now

        thread = threading.Thread(target=load, name="ModelLoader", daemon=True)
        thread.start()
        return thread

    @property
    def models_status(self) -> str:
        if self.models is not None:
            return "ready"
        if self.models_error:
            return "error"
        return "loading"

    # ---- start / stop ---------------------------------------------------------------------
    @property
    def running(self) -> bool:
        return self._engine is not None and self._engine.running

    def start(self, interface: str | None = None) -> dict:
        with self._lock:
            if self.running:
                return self.status()
            if self.models is None:
                if self.models_error:
                    raise MonitoringError(f"Models could not be loaded: {self.models_error}", "MODELS_ERROR")
                raise MonitoringError("The AI models are still loading. Try again in a few seconds.",
                                      "MODELS_LOADING")
            try:
                wanted = interface or config.NETWORK_INTERFACE
                iface = InterfaceSelector.find(wanted) if wanted else InterfaceSelector.default_interface()
            except Exception as exc:  # noqa: BLE001
                raise MonitoringError(str(exc), "INTERFACE_NOT_FOUND") from exc
            queue = PacketQueue()
            sniffer = self.sniffer_factory(queue, iface.name)
            try:
                sniffer.start()
            except CaptureError as exc:
                self.db.log_event("capture_error", str(exc), level="ERROR", interface=iface.description)
                raise MonitoringError(str(exc), "CAPTURE_FAILED") from exc
            self.firewall.refresh_protected(config.PROTECTED_IPS)
            engine = DetectionEngine(ThreatDetector(self.models), queue,
                                     on_detections=self.handle_detections, **self.engine_options)
            engine.start()
            self._queue, self._sniffer, self._engine = queue, sniffer, engine
            self.interface = iface.description
            self.started_at = datetime.now(timezone.utc)
            self.threats_detected = self.ips_blocked = 0
            self._last_alert.clear()
            self._start_ticker()
        self.db.log_event("monitoring_started", f"Monitoring started on {iface.description}",
                          interface=iface.description, ip=iface.ip)
        status = self.status()
        self.alerts.publish({"type": "status", "data": status})
        return status

    def stop(self) -> dict:
        with self._lock:
            if self._engine is None:
                return self.status()
            sniffer, engine = self._sniffer, self._engine
            if self._ticker_stop is not None:
                self._ticker_stop.set()
                self._ticker_stop = None
            sniffer.stop()
            engine.stop()                 # classifies the flows that are still open
            packets = engine.packets_processed
            self._sniffer = self._engine = self._queue = None
            started = self.started_at
            self.started_at = None
        seconds = (datetime.now(timezone.utc) - started).total_seconds() if started else 0
        self.db.log_event("monitoring_stopped", "Monitoring stopped", packets=packets,
                          threats=self.threats_detected, seconds=round(seconds))
        status = self.status()
        self.alerts.publish({"type": "status", "data": status})
        return status

    def _start_ticker(self) -> None:
        """Pushes the live counters (packets, open flows, ...) to the dashboards every second."""
        stop = threading.Event()
        self._ticker_stop = stop

        def tick():
            while not stop.wait(STATUS_PUSH_S):
                if self.alerts.client_count:
                    self.alerts.publish({"type": "status", "data": self.status()})

        threading.Thread(target=tick, name="StatusTicker", daemon=True).start()

    def status(self) -> dict:
        engine, sniffer, queue = self._engine, self._sniffer, self._queue
        return {
            "running": self.running,
            "interface": self.interface if self.running else None,
            "started_at": _iso(self.started_at),
            "models": self.models_status,
            "packets_captured": getattr(sniffer, "packets_seen", 0) if sniffer else 0,
            "packets_processed": engine.packets_processed if engine else 0,
            "packets_dropped": queue.dropped if queue else 0,
            "flows_classified": engine.flows_classified if engine else 0,
            "open_flows": len(engine.aggregator) if engine else 0,
            "threats_detected": self.threats_detected,
            "ips_blocked": self.ips_blocked,
            "auto_block": config.AUTO_BLOCK_ENABLED,
            "dashboards_connected": self.alerts.client_count,
            "error": str(engine.error or sniffer.error) if engine and (engine.error or sniffer.error) else None,
        }

    # ---- response to detections (FR008) ---------------------------------------------------
    def should_block(self, d: Detection) -> bool:
        return (config.AUTO_BLOCK_ENABLED and d.final and d.is_threat and not d.suspicious
                and d.severity in ("HIGH", "CRITICAL") and d.confidence >= config.AUTO_BLOCK_MIN_CONFIDENCE)

    def handle_detections(self, detections: list[Detection]) -> None:
        """Called by the detection engine thread for every batch."""
        actions: dict[int, str] = {}
        newly_blocked: dict[str, int] = {}         # ip -> index of the detection that caused it
        for i, d in enumerate(detections):
            if not (d.is_threat or d.suspicious):
                continue
            action = default_action(d.severity) if d.is_threat else "logged_only"
            if d.source_ip in newly_blocked or self.db.is_blocked(d.source_ip):
                action = "ip_blocked"
            elif self.should_block(d):
                result = self.firewall.block(d.source_ip)
                if result.ok:
                    action = "ip_blocked"
                    newly_blocked[d.source_ip] = i
                else:
                    log.warning("Not blocked %s: %s", d.source_ip, result.message)
            actions[i] = action
        saved = self.db.save_detections(detections, actions)
        ids = dict(zip(sorted(actions), saved["ids"]))   # stored detections keep their order

        for ip, i in newly_blocked.items():
            doc, created = self.db.block_ip(ip, detections[i].threat_type, ids.get(i))
            if created:
                self.ips_blocked += 1
                self.db.log_event("ip_blocked", f"Blocked {ip} ({detections[i].threat_type})", ip=ip)
                self.alerts.publish({"type": "ip_blocked", "data": {
                    "ip_address": ip, "reason": doc["reason"], "blocked_at": _iso(doc["blocked_at"]),
                    "threat_id": doc.get("threat_id")}})

        now = time.monotonic()
        for i in sorted(actions):
            d = detections[i]
            if not d.is_threat:
                continue
            if d.final:
                self.threats_detected += 1
            key = (d.source_ip, d.threat_type)
            last_time, waiting = self._last_alert.get(key, (0.0, 0))
            if now - last_time >= ALERT_REPEAT_SECONDS:
                self._last_alert[key] = (now, 0)
                self.alerts.publish({"type": "alert",
                                     "data": alert_payload(d, ids.get(i), actions[i], waiting + 1)})
            else:
                self._last_alert[key] = (last_time, waiting + 1)

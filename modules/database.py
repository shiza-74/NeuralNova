"""MOD-08: MongoDB Data Layer (PyMongo).

Stores threat events, scan results, URL checks, system logs and blocked IPs
(SDD 3.8 and 4.2). The connection string comes from .env (MONGO_URI), so the
same code works with a local MongoDB server and with MongoDB Atlas.

Collections
-----------
threats       one document per detected attack (SDD 4.2 fields + flow details)
scans         VirusTotal file scans (MOD-04)
urls          phishing URL checks (MOD-05)
system_logs   system events (monitoring started/stopped, errors, ...)
blocked_ips   IP addresses blocked by the auto-response (FR008)
traffic_stats flow counts per minute for the dashboard traffic chart (FR009)

Which flows are stored in "threats"?
Every attack, and every flow the models were unsure about ("suspicious").
Normal flows are only counted in traffic_stats: storing all of them (with 78
features each) would fill a laptop disk in a few weeks.

An early check of an open flow and its final result are the same flow: the
final result updates the document of the early check (same flow_id and
flow_start_us, the exact start time in microseconds).
"""
from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable

from bson import ObjectId
from bson.errors import InvalidId
from pymongo import ASCENDING, DESCENDING, MongoClient, ReturnDocument, UpdateOne
from pymongo.errors import OperationFailure, PyMongoError

import config

log = logging.getLogger(__name__)

THREAT_TYPES = ["Normal", "DoS", "DDoS", "Port Scan", "Brute Force", "Malware"]
SEVERITIES = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
ACTIONS = ["alert_sent", "ip_blocked", "logged_only"]


# Newest first; _id breaks ties between documents saved in the same millisecond
# Malicious / Clean / Suspicious are the SDD verdicts. Unknown = VirusTotal has never seen the file
# (not uploaded); Pending = uploaded, VirusTotal still scanning. Only final verdicts are used as cache.
FINAL_SCAN_VERDICTS = ("Malicious", "Suspicious", "Clean")
SCAN_VERDICTS = FINAL_SCAN_VERDICTS + ("Unknown", "Pending")
NEWEST_FIRST = [("timestamp", DESCENDING), ("_id", DESCENDING)]


class DatabaseError(RuntimeError):
    """MongoDB is not reachable or refused an operation."""


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def default_action(severity: str) -> str:
    """HIGH and CRITICAL threats raise an alert on the dashboard; others are only logged."""
    return "alert_sent" if severity in ("HIGH", "CRITICAL") else "logged_only"


def clean(doc: dict | None) -> dict | None:
    """MongoDB document -> JSON-ready dict ("_id" becomes the string "id")."""
    if doc is None:
        return None
    out = {}
    for key, value in doc.items():
        if key == "_id":
            out["id"] = str(value)
        elif isinstance(value, ObjectId):
            out[key] = str(value)
        else:
            out[key] = value
    return out


def to_object_id(value: str | ObjectId) -> ObjectId | None:
    if isinstance(value, ObjectId):
        return value
    try:
        return ObjectId(value)
    except (InvalidId, TypeError):
        return None


class Database:
    """All MongoDB operations of NeuralNova. One instance is shared by the whole backend."""

    def __init__(self, uri: str | None = None, db_name: str | None = None,
                 retention_days: int | None = None, timeout_ms: int = 5000):
        self.uri = uri or config.MONGO_URI
        self.db_name = db_name or config.MONGO_DB_NAME
        self.retention_days = retention_days or config.DATA_RETENTION_DAYS   # SDD 3.8: default 90
        self.client = MongoClient(self.uri, tz_aware=True, tzinfo=timezone.utc,
                                  serverSelectionTimeoutMS=timeout_ms, appname="NeuralNova")
        self.db = self.client[self.db_name]
        self.threats = self.db["threats"]
        self.scans = self.db["scans"]
        self.urls = self.db["urls"]
        self.system_logs = self.db["system_logs"]
        self.blocked_ips = self.db["blocked_ips"]
        self.traffic_stats = self.db["traffic_stats"]

    # ---- connection ---------------------------------------------------------------------
    def connect(self) -> "Database":
        """Check the connection and create the indexes. Raises DatabaseError with a clear message."""
        try:
            self.client.admin.command("ping")
            self.ensure_indexes()
        except PyMongoError as exc:
            raise DatabaseError(
                f"Cannot use MongoDB at {self._safe_uri()}: {exc.__class__.__name__}. "
                "Is the MongoDB service running (or, for Atlas, is your IP allowed)?") from exc
        return self

    def ping(self) -> bool:
        try:
            self.client.admin.command("ping")
            return True
        except PyMongoError:
            return False

    def close(self) -> None:
        self.client.close()

    def _safe_uri(self) -> str:
        """URI without the password, for messages and logs."""
        if "@" not in self.uri:
            return self.uri
        scheme, rest = self.uri.split("://", 1)
        return f"{scheme}://***@{rest.split('@', 1)[1]}"

    def ensure_indexes(self) -> None:
        ttl = int(self.retention_days * 86400)
        self._ttl_index(self.threats, ttl)                      # also the timestamp DESC index
        self.threats.create_index([("flow_id", ASCENDING), ("flow_start_us", ASCENDING)])
        self.threats.create_index([("threat_type", ASCENDING), ("timestamp", DESCENDING)])
        self.threats.create_index([("source_ip", ASCENDING), ("timestamp", DESCENDING)])
        self.scans.create_index([("timestamp", DESCENDING)])
        self.scans.create_index([("sha256", ASCENDING)])
        self.urls.create_index([("timestamp", DESCENDING)])
        self._ttl_index(self.system_logs, ttl)
        self._ttl_index(self.traffic_stats, ttl, field="minute")
        self.blocked_ips.create_index([("blocked_at", DESCENDING)])
        self.blocked_ips.create_index(
            [("ip_address", ASCENDING)], unique=True, name="one_active_block_per_ip",
            partialFilterExpression={"is_active": True})

    @staticmethod
    def _ttl_index(collection, seconds: int, field: str = "timestamp") -> None:
        """Descending index with automatic deletion of old documents (SDD 3.8)."""
        name = f"{field}_desc_ttl"
        try:
            collection.create_index([(field, DESCENDING)], name=name, expireAfterSeconds=seconds)
        except OperationFailure:             # same index with another retention: update it
            collection.database.command("collMod", collection.name,
                                        index={"name": name, "expireAfterSeconds": seconds})

    # ---- threats (MOD-03 results) -------------------------------------------------------
    @staticmethod
    def threat_document(detection, action_taken: str | None = None) -> dict:
        """Detection (modules/detector.py) -> document of the threats collection."""
        d = detection
        return {
            "timestamp": d.timestamp,
            "threat_type": d.threat_type,
            "source_ip": d.source_ip,
            "dest_ip": d.dest_ip,
            "confidence": float(d.confidence),
            "model_used": d.model_used,
            "action_taken": action_taken or default_action(d.severity),
            "severity": d.severity,
            "raw_features": d.raw_features,
            # extra details used by the dashboard
            "source_port": d.source_port,
            "dest_port": d.dest_port,
            "protocol": d.protocol,
            "packets": d.packets,
            "flow_id": d.flow_id,
            "flow_start": d.flow_start,
            "flow_start_us": d.flow_start_us,
            "probabilities": d.probabilities,
            "suspicious": d.suspicious,
            "final": d.final,
        }

    def save_detections(self, detections: Iterable, actions: dict[int, str] | None = None) -> dict:
        """Store a batch from the detection engine.

        Attacks and suspicious flows go to "threats"; every final flow is counted in
        "traffic_stats". Returns {"saved": n, "ids": [...] } (ids of stored threat documents,
        in the order of the detections that were stored).
        """
        detections = list(detections)
        actions = actions or {}
        ops, stored = [], []
        for i, d in enumerate(detections):
            doc = self.threat_document(d, actions.get(i))
            key = {"flow_id": d.flow_id, "flow_start_us": d.flow_start_us}
            if d.is_threat or d.suspicious:
                ops.append(UpdateOne(key, {"$set": doc}, upsert=True))
                stored.append(i)
            elif d.final:
                # A final "Normal" result replaces an earlier alarm from an early check, if any
                ops.append(UpdateOne(key, {"$set": doc}, upsert=False))
        ids: list[str] = []
        try:
            if ops:
                self.threats.bulk_write(ops, ordered=True)
            if stored:
                keys = [{"flow_id": detections[i].flow_id, "flow_start_us": detections[i].flow_start_us}
                        for i in stored]
                found = {(doc["flow_id"], doc["flow_start_us"]): str(doc["_id"]) for doc in
                         self.threats.find({"$or": keys}, {"flow_id": 1, "flow_start_us": 1})}
                ids = [found[(k["flow_id"], k["flow_start_us"])] for k in keys]
            # a rule result (modules/scan_rule.py) is not a flow, so it is not counted as traffic
            self._count_traffic(d for d in detections if d.final and d.model_used != "Rule")
        except PyMongoError as exc:
            raise DatabaseError(f"Could not save detections: {exc}") from exc
        return {"saved": len(stored), "ids": ids}

    def _count_traffic(self, finals: Iterable) -> None:
        per_minute: dict[datetime, dict[str, int]] = {}
        for d in finals:
            minute = d.timestamp.replace(second=0, microsecond=0)
            counts = per_minute.setdefault(minute, {})
            counts["flows"] = counts.get("flows", 0) + 1
            counts["packets"] = counts.get("packets", 0) + d.packets
            key = f"by_type.{d.threat_type}"
            counts[key] = counts.get(key, 0) + 1
        ops = [UpdateOne({"minute": m}, {"$inc": c}, upsert=True) for m, c in per_minute.items()]
        if ops:
            self.traffic_stats.bulk_write(ops, ordered=False)

    def get_threats(self, page: int = 1, page_size: int = 50, threat_type: str | None = None,
                    severity: str | None = None, source_ip: str | None = None,
                    since: datetime | None = None, include_normal: bool = False,
                    with_features: bool = False) -> dict:
        """Newest first, paginated (GET /api/threats)."""
        query: dict[str, Any] = {}
        if threat_type:
            query["threat_type"] = threat_type
        elif not include_normal:
            query["threat_type"] = {"$ne": "Normal"}
        if severity:
            query["severity"] = severity
        if source_ip:
            query["source_ip"] = source_ip
        if since:
            query["timestamp"] = {"$gte": since}
        page = max(1, int(page))
        page_size = min(max(1, int(page_size)), 500)
        projection = None if with_features else {"raw_features": 0}
        cursor = (self.threats.find(query, projection).sort(NEWEST_FIRST)
                  .skip((page - 1) * page_size).limit(page_size))
        return {"items": [clean(doc) for doc in cursor], "page": page, "page_size": page_size,
                "total": self.threats.count_documents(query)}

    def get_threat(self, threat_id: str) -> dict | None:
        """One threat with all its features (GET /api/threats/{id})."""
        oid = to_object_id(threat_id)
        return clean(self.threats.find_one({"_id": oid})) if oid else None

    def set_threat_action(self, threat_id: str, action_taken: str) -> None:
        if action_taken not in ACTIONS:
            raise ValueError(f"action_taken must be one of {ACTIONS}")
        oid = to_object_id(threat_id)
        if oid:
            self.threats.update_one({"_id": oid}, {"$set": {"action_taken": action_taken}})

    def get_stats(self, hours: int = 24) -> dict:
        """Numbers for the dashboard (GET /api/stats)."""
        since = utc_now() - timedelta(hours=hours)
        attacks = {"timestamp": {"$gte": since}, "threat_type": {"$ne": "Normal"}}
        by_type = {t: 0 for t in THREAT_TYPES if t != "Normal"}
        for row in self.threats.aggregate([{"$match": attacks},
                                           {"$group": {"_id": "$threat_type", "n": {"$sum": 1}}}]):
            by_type[row["_id"]] = row["n"]
        by_severity = {s: 0 for s in SEVERITIES}
        for row in self.threats.aggregate([{"$match": attacks},
                                           {"$group": {"_id": "$severity", "n": {"$sum": 1}}}]):
            by_severity[row["_id"]] = row["n"]
        top_sources = [{"ip": row["_id"], "count": row["n"]} for row in self.threats.aggregate([
            {"$match": attacks}, {"$group": {"_id": "$source_ip", "n": {"$sum": 1}}},
            {"$sort": {"n": -1, "_id": 1}}, {"$limit": 10}])]
        timeline = []
        flows = packets = 0
        for row in self.traffic_stats.find({"minute": {"$gte": since}}).sort("minute", ASCENDING):
            flows += row.get("flows", 0)
            packets += row.get("packets", 0)
            timeline.append({"minute": row["minute"], "flows": row.get("flows", 0),
                             "packets": row.get("packets", 0), "by_type": row.get("by_type", {})})
        return {
            "hours": hours,
            "total_threats": sum(by_type.values()),
            "threats_by_type": by_type,
            "threats_by_severity": by_severity,
            "top_source_ips": top_sources,
            "total_flows": flows,
            "total_packets": packets,
            "traffic_timeline": timeline,
            "blocked_ips_active": self.blocked_ips.count_documents({"is_active": True}),
            "suspicious_flows": self.threats.count_documents(
                {"timestamp": {"$gte": since}, "suspicious": True}),
        }

    # ---- scans (MOD-04) -----------------------------------------------------------------
    def save_scan(self, file_name: str, sha256: str, verdict: str, engine_hits: int,
                  total_engines: int, vt_report_url: str, **extra) -> str:
        if verdict not in SCAN_VERDICTS:
            raise ValueError("verdict must be one of " + ", ".join(SCAN_VERDICTS))
        doc = {"timestamp": utc_now(), "file_name": file_name, "sha256": sha256.lower(),
               "verdict": verdict, "engine_hits": int(engine_hits), "total_engines": int(total_engines),
               "vt_report_url": vt_report_url, **extra}
        return str(self.scans.insert_one(doc).inserted_id)

    def find_recent_scan(self, sha256: str, days: int) -> dict | None:
        """Newest scan of this file with a final verdict, not older than `days` (cache, SDD 3.4)."""
        since = utc_now() - timedelta(days=days)
        query = {"sha256": sha256.lower(), "verdict": {"$in": list(FINAL_SCAN_VERDICTS)},
                 "source": {"$ne": "Cache"}, "timestamp": {"$gte": since}}
        return self.scans.find_one(query, sort=NEWEST_FIRST)

    def get_scans(self, limit: int = 50) -> list[dict]:
        return [clean(d) for d in self.scans.find().sort(NEWEST_FIRST).limit(limit)]

    # ---- urls (MOD-05) ------------------------------------------------------------------
    def save_url_check(self, url: str, verdict: str, confidence: float, source: str, **extra) -> str:
        if verdict not in ("Phishing", "Safe"):
            raise ValueError("verdict must be Phishing or Safe")
        doc = {"timestamp": utc_now(), "url": url, "verdict": verdict,
               "confidence": float(confidence), "source": source, **extra}
        return str(self.urls.insert_one(doc).inserted_id)

    def get_url_checks(self, limit: int = 50) -> list[dict]:
        return [clean(d) for d in self.urls.find().sort(NEWEST_FIRST).limit(limit)]

    # ---- system logs --------------------------------------------------------------------
    def log_event(self, event: str, message: str, level: str = "INFO", **details) -> str:
        doc = {"timestamp": utc_now(), "level": level, "event": event, "message": message}
        if details:
            doc["details"] = details
        return str(self.system_logs.insert_one(doc).inserted_id)

    def get_logs(self, limit: int = 100, level: str | None = None) -> list[dict]:
        query = {"level": level} if level else {}
        return [clean(d) for d in self.system_logs.find(query).sort(NEWEST_FIRST).limit(limit)]

    # ---- blocked IPs (FR008) ------------------------------------------------------------
    def block_ip(self, ip_address: str, reason: str, threat_id: str | None = None) -> tuple[dict, bool]:
        """Record an active block. Returns (document, created); an IP is blocked only once."""
        doc = {"ip_address": ip_address, "blocked_at": utc_now(), "reason": reason,
               "threat_id": to_object_id(threat_id) if threat_id else None, "is_active": True}
        existing = self.blocked_ips.find_one({"ip_address": ip_address, "is_active": True})
        if existing:
            return clean(existing), False
        try:
            doc["_id"] = self.blocked_ips.insert_one(doc).inserted_id
            return clean(doc), True
        except PyMongoError:              # blocked at the same moment by another thread
            return clean(self.blocked_ips.find_one({"ip_address": ip_address, "is_active": True})), False

    def unblock_ip(self, ip_address: str) -> bool:
        """Lift the block (DELETE /api/blocked-ips/{ip}). The document is kept as history."""
        result = self.blocked_ips.find_one_and_update(
            {"ip_address": ip_address, "is_active": True},
            {"$set": {"is_active": False, "unblocked_at": utc_now()}},
            return_document=ReturnDocument.AFTER)
        return result is not None

    def is_blocked(self, ip_address: str) -> bool:
        return self.blocked_ips.count_documents({"ip_address": ip_address, "is_active": True}, limit=1) > 0

    def get_blocked_ips(self, active_only: bool = True) -> list[dict]:
        query = {"is_active": True} if active_only else {}
        return [clean(d) for d in self.blocked_ips.find(query).sort([("blocked_at", DESCENDING), ("_id", DESCENDING)])]

    # ---- maintenance --------------------------------------------------------------------
    def drop_all(self) -> None:
        """Delete the whole database (used by tests on a separate test database)."""
        self.client.drop_database(self.db_name)

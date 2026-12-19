"""Monitoring, threats, statistics and blocked IPs endpoints (SDD 5.1, FR001-FR010).

POST   /api/monitoring/start       start packet capture and AI monitoring (FR001)
POST   /api/monitoring/stop        stop monitoring (FR010)
GET    /api/monitoring/status      live counters for the dashboard
GET    /api/monitoring/interfaces  network interfaces that can be monitored
GET    /api/threats                latest threats, newest first (paginated)
GET    /api/threats/{id}           one threat with its 78 features
GET    /api/stats                  numbers and charts for the dashboard
GET    /api/blocked-ips            currently blocked IPs
DELETE /api/blocked-ips/{ip}       remove an IP from the block list
GET    /api/logs                   system events
WS     /ws/alerts                  real-time alerts (FR008/FR009); first message {"type": "auth", "token": <access>}
"""
from __future__ import annotations

import asyncio
import ipaddress
import json
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Query, WebSocket, WebSocketDisconnect
from pydantic import BaseModel, Field

from modules.capture import InterfaceSelector
from modules.database import SEVERITIES, THREAT_TYPES
from modules.monitor import MonitoringError
from routers.auth import decode_token, require_user
from routers.common import ApiError, get_db, get_monitor, ok

router = APIRouter(tags=["monitoring"], dependencies=[Depends(require_user)])
ws_router = APIRouter()


class StartRequest(BaseModel):
    interface: str | None = Field(default=None, max_length=200,
                                  description='e.g. "Wi-Fi"; empty = the default interface')


ERROR_STATUS = {"MODELS_LOADING": 503, "MODELS_ERROR": 500, "INTERFACE_NOT_FOUND": 400,
                "CAPTURE_FAILED": 500}


@router.post("/api/monitoring/start")
def start_monitoring(body: StartRequest | None = None, monitor=Depends(get_monitor), db=Depends(get_db)):
    try:
        return ok(monitor.start(body.interface if body else None))
    except MonitoringError as exc:
        raise ApiError(ERROR_STATUS.get(exc.code, 500), exc.code, str(exc))


@router.post("/api/monitoring/stop")
def stop_monitoring(monitor=Depends(get_monitor), db=Depends(get_db)):
    return ok(monitor.stop())


@router.get("/api/monitoring/status")
def monitoring_status(monitor=Depends(get_monitor)):
    return ok(monitor.status())


@router.get("/api/monitoring/interfaces")
def list_interfaces():
    try:
        default = InterfaceSelector.default_interface().name
    except Exception:  # noqa: BLE001
        default = None
    return ok([{"name": i.friendly_name or i.name, "description": i.description, "ip": i.ip,
                "default": i.name == default} for i in InterfaceSelector.list_interfaces()])


@router.get("/api/threats")
def list_threats(page: int = Query(1, ge=1), page_size: int = Query(50, ge=1, le=500),
                 threat_type: str | None = Query(None), severity: str | None = Query(None),
                 source_ip: str | None = Query(None, max_length=45),
                 hours: int | None = Query(None, ge=1, le=24 * 365), db=Depends(get_db)):
    if threat_type and threat_type not in THREAT_TYPES:
        raise ApiError(400, "INVALID_FILTER", f"threat_type must be one of {THREAT_TYPES}")
    if severity and severity not in SEVERITIES:
        raise ApiError(400, "INVALID_FILTER", f"severity must be one of {SEVERITIES}")
    since = datetime.now(timezone.utc) - timedelta(hours=hours) if hours else None
    return ok(db.get_threats(page=page, page_size=page_size, threat_type=threat_type,
                             severity=severity, source_ip=source_ip, since=since))


@router.get("/api/threats/{threat_id}")
def get_threat(threat_id: str, db=Depends(get_db)):
    threat = db.get_threat(threat_id)
    if threat is None:
        raise ApiError(404, "NOT_FOUND", "Threat not found.")
    return ok(threat)


@router.get("/api/stats")
def stats(hours: int = Query(24, ge=1, le=24 * 90), db=Depends(get_db), monitor=Depends(get_monitor)):
    data = db.get_stats(hours=hours)
    data["monitoring"] = monitor.status()
    return ok(data)


@router.get("/api/blocked-ips")
def blocked_ips(include_history: bool = False, db=Depends(get_db)):
    return ok(db.get_blocked_ips(active_only=not include_history))


@router.delete("/api/blocked-ips/{ip}")
def unblock(ip: str, db=Depends(get_db), monitor=Depends(get_monitor)):
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        raise ApiError(400, "INVALID_IP", f"{ip} is not a valid IP address.")
    if not db.is_blocked(ip):
        raise ApiError(404, "NOT_FOUND", f"{ip} is not blocked.")
    result = monitor.firewall.unblock(ip)
    if not result.ok:
        raise ApiError(500, "FIREWALL_ERROR", f"Could not remove the firewall rule: {result.message}")
    db.unblock_ip(ip)
    db.log_event("ip_unblocked", f"Unblocked {ip}", ip=ip)
    monitor.alerts.publish({"type": "ip_unblocked", "data": {"ip_address": ip}})
    return ok({"ip_address": ip, "is_active": False})


@router.get("/api/logs")
def logs(limit: int = Query(100, ge=1, le=1000), level: str | None = None, db=Depends(get_db)):
    return ok(db.get_logs(limit=limit, level=level))


WS_AUTH_TIMEOUT_S = 10


async def _read_token(websocket: WebSocket) -> str:
    """The first message must be {"type": "auth", "token": <access token>}."""
    first = json.loads(await asyncio.wait_for(websocket.receive_text(), WS_AUTH_TIMEOUT_S))
    if not isinstance(first, dict) or first.get("type") != "auth" or not isinstance(first.get("token"), str):
        raise ValueError("first message is not an auth message")
    return first["token"]


@ws_router.websocket("/ws/alerts")
async def alerts_socket(websocket: WebSocket):
    """Real-time push (SDD 5.1: WS /ws/alerts, token). Messages: status, alert, ip_blocked, ip_unblocked.

    The token is sent as the first message and not in the URL, so it never appears in the
    server's access log or in the browser history.
    """
    await websocket.accept()
    try:
        decode_token(await _read_token(websocket), "access")
    except WebSocketDisconnect:
        return
    except (ApiError, ValueError, asyncio.TimeoutError):
        await websocket.close(code=1008)          # policy violation: not logged in
        return
    hub = websocket.app.state.alerts
    hub.connect(websocket)
    try:
        await websocket.send_json({"type": "status", "data": websocket.app.state.monitor.status()})
        while True:
            await websocket.receive_text()          # keeps the connection open; "ping" from the browser
    except WebSocketDisconnect:
        pass
    finally:
        hub.disconnect(websocket)

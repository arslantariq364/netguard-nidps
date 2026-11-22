"""Backend API (FastAPI). REST for history and actions, WebSocket for live updates.
Interactive documentation is generated automatically at http://127.0.0.1:8000/docs
"""

from __future__ import annotations

import asyncio
import contextlib
import time
from pathlib import Path
from typing import TYPE_CHECKING

from fastapi import FastAPI, HTTPException, Query, WebSocket, WebSocketDisconnect
from fastapi.responses import PlainTextResponse
from fastapi.staticfiles import StaticFiles

from ..models import event, split_key

if TYPE_CHECKING:
    from ..runtime import NetGuard

DASHBOARD_DIR = Path(__file__).resolve().parents[2] / "dashboard"


def create_app(ng: NetGuard) -> FastAPI:
    @contextlib.asynccontextmanager
    async def lifespan(app: FastAPI):
        ng.hub.attach(asyncio.get_running_loop())
        task = asyncio.create_task(ng.hub.run())
        try:
            yield
        finally:
            ng.hub.detach()
            task.cancel()

    app = FastAPI(title="NetGuard API", version="1.0.0", lifespan=lifespan,
                  description="Real-time Network Intrusion Detection & Prevention System (CS2006, Group 7)")

    @app.get("/api/health")
    def health():
        return {"ok": True, "mode": ng.mode, "database": ng.db.ping() if ng.db else None}

    @app.get("/api/stats")
    def stats():
        return ng.stats()

    @app.get("/api/alerts")
    def alerts(
        since: float | None = Query(None, description="epoch seconds"),
        until: float | None = None,
        attack: str | None = Query(None, description="substring, e.g. 'scan'"),
        ip: str | None = Query(None, description="IP, or a subnet like 198.51.100.0/24 (PostgreSQL)"),
        severity: str | None = None,
        rule_id: str | None = None,
        limit: int = Query(200, le=5000),
    ):
        if ng.db is not None:
            return ng.db.query_alerts(since=since, until=until, attack=attack, ip=ip,
                                      severity=severity, rule_id=rule_id, limit=limit)
        rows = list(ng.recent_alerts)
        if since is not None:
            rows = [r for r in rows if r["ts"] >= since]
        if attack:
            rows = [r for r in rows if attack.lower() in r["attack"].lower()]
        if ip:
            rows = [r for r in rows if ip in (r["src_ip"], r["dst_ip"])]
        if severity:
            rows = [r for r in rows if r["severity"] == severity.upper()]
        if rule_id:
            rows = [r for r in rows if r["rule_id"] == rule_id]
        return rows[:limit]

    @app.get("/api/alerts/summary")
    def alert_summary(since: float | None = None):
        if ng.db is not None:
            return ng.db.alert_counts(since)
        counts: dict[str, int] = {}
        for r in ng.recent_alerts:
            counts[r["attack"]] = counts.get(r["attack"], 0) + 1
        return counts

    @app.get("/api/blocks")
    def blocks():
        acl = ng.responder.acl
        out = []
        for rec in ng.firewall.list():
            d = rec.to_dict()
            d["cisco_acl"] = (acl.deny_line(d["value"])
                              if d["kind"] == "ip" and acl.is_external(d["value"]) else None)
            out.append(d)
        return out

    @app.get("/api/blocks/history")
    def block_history(limit: int = 200):
        return ng.db.block_history(limit) if ng.db else []

    @app.post("/api/blocks/{key}/unblock")
    def unblock(key: str):
        try:
            split_key(key)
        except ValueError as e:
            raise HTTPException(400, str(e)) from e
        if not ng.unblock(key, by="dashboard"):
            raise HTTPException(404, f"{key} is not blocked")
        return {"ok": True, "key": key}

    @app.get("/api/scores")
    def scores(n: int = 10):
        return ng.risk.top(time.time(), n)

    @app.get("/api/acl", response_class=PlainTextResponse)
    def acl():
        return ng.acl_text()

    @app.get("/api/traffic")
    def traffic(seconds: int = Query(120, le=3600)):
        return list(ng.traffic.history)[-seconds:]

    @app.get("/api/rules")
    def rules():
        return [
            {"rule_id": r.rule_id, "attack": r.attack, "layer": r.layer, "priority": r.priority,
             "severity": r.severity.value, "cooldown_s": r.cfg.cooldown_s, "params": r.cfg.params}
            for r in ng.engine.rules
        ]

    @app.post("/api/reset")
    def reset():
        """Clear blocks, scores and rule counters. Used between test-matrix runs."""
        ng.reset()
        return {"ok": True}

    @app.websocket("/ws")
    async def ws(socket: WebSocket):
        await socket.accept()
        ng.hub.clients.add(socket)
        await socket.send_json(event("hello", {"stats": ng.stats(), "recent": list(ng.recent_alerts)[:50]}))
        try:
            while True:
                await socket.receive_text()  # dashboard does not send anything; keeps socket open
        except WebSocketDisconnect:
            pass
        finally:
            ng.hub.clients.discard(socket)

    if DASHBOARD_DIR.exists():
        app.mount("/", StaticFiles(directory=DASHBOARD_DIR, html=True), name="dashboard")
    return app

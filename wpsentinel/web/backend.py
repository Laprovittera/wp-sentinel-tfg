"""WP Sentinel web backend.

FastAPI app that exposes the live UI, a JSON API and a Server-Sent-Events
stream fed by the internal event bus. The UI updates in real time via SSE;
no slow polling is used for events.
"""

from __future__ import annotations

import asyncio
import json
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles

from ..config import get_config
from ..core.orchestrator import Orchestrator
from ..core.intelligence.sources import (
    provider_status, source_status, test_provider,
)
from ..core.priority import engine_finding_counts
from ..core.surface import build_architecture, build_dnsdumpster, build_surface, coverage
from ..engines.capabilities import capability_status
from ..engines.registry import engine_classes, installed_status
from ..events import bus
from ..settings import get_settings
from ..storage.database import get_db
from ..reporting.report import write_reports, render_html, build_report, render_json, render_markdown

app = FastAPI(title="WP Sentinel Pro by Pentware", version="2.0.0")

# Orchestrator is built lazily and only ever bound to the running server; the
# module must stay side-effect-free on import (constructing it at import time
# would run stale-scan recovery against the live database from any helper
# process or test that imports this module).
_orchestrator: Optional[Orchestrator] = None


def get_orchestrator() -> Orchestrator:
    global _orchestrator
    if _orchestrator is None:
        _orchestrator = Orchestrator(get_db())
    return _orchestrator


@app.on_event("startup")
def _startup() -> None:
    get_db().recover_stale_scans()


@app.on_event("shutdown")
def _shutdown() -> None:
    # Gracefully cancel in-flight scans so they are marked `cancelled`
    # (never `failed: aborted: process terminated` by recover_stale_scans on
    # the next boot) and engine subprocesses get terminated while this
    # process is still alive rather than being orphaned after SIGKILL.
    orch = _orchestrator
    if orch is not None:
        orch.shutdown(timeout=8.0)

STATIC = Path(__file__).resolve().parent / "static"


@app.get("/", response_class=HTMLResponse)
def index():
    return FileResponse(STATIC / "index.html")


@app.get("/api/health")
def health():
    return {
        "status": "ok",
        "service": "WP Sentinel Pro by Pentware",
        "version": "2.0.0",
        "host": get_config().host,
        "port": get_config().port,
        "active_scans": len(get_orchestrator().active_scans()),
    }


@app.get("/api/engines")
def engines():
    return {"engines": installed_status()}


@app.get("/api/intel/sources")
def intel_sources():
    return {"sources": source_status()}


@app.get("/api/intel/providers")
def intel_providers():
    from ..core.intelligence.exploit import status as exploit_status
    return {"providers": provider_status() + exploit_status()}


@app.post("/api/intel/providers/{name}/test")
def intel_provider_test(name: str):
    return test_provider(name)


@app.get("/api/settings")
def settings_get():
    s = get_settings()
    out = {
        "intel_enabled": s.intel_enabled(),
        "intel_providers": s.intel_providers(),
        "secrets": {},
        "wp_credentials": {
            "user": s.get("wp_user") or "",
            "login_url": s.get("wp_login_url") or "",
            "has_password": bool(s.get_secret("wp_password")),
            "password_masked": s.masked("wp_password"),
        },
    }
    for name in ("wpscan_api", "patchstack", "nvd"):
        out["secrets"][name] = {
            "set": s.has_secret(name),
            "masked": s.masked(name),
            "source": s.secret_source(name),
        }
    return out


@app.post("/api/settings/wp-credentials")
async def settings_wp_credentials(payload: dict):
    s = get_settings()
    if "user" in payload:
        s.set("wp_user", payload["user"] or "")
    if "login_url" in payload:
        s.set("wp_login_url", payload["login_url"] or "")
    if "password" in payload:
        pw = (payload["password"] or "").strip()
        if pw:
            s.set_secret("wp_password", pw)
        else:
            s.clear_secret("wp_password")
    return {"ok": True, "wp_credentials": {
        "user": s.get("wp_user") or "",
        "login_url": s.get("wp_login_url") or "",
        "has_password": bool(s.get_secret("wp_password")),
    }}


@app.post("/api/settings/intel")
async def settings_intel(payload: dict):
    s = get_settings()
    if "enabled" in payload:
        s.set("intel.enabled", bool(payload["enabled"]))
    if "providers" in payload:
        names = [n for n in (payload["providers"] or []) if isinstance(n, str)]
        known = {p.name for p in provider_status()}
        invalid = [n for n in names if n not in known]
        if invalid:
            raise HTTPException(400, f"unknown providers: {', '.join(invalid)}")
        s.set_intel_providers(names)
    return {"ok": True, "intel_enabled": s.intel_enabled(),
            "intel_providers": s.intel_providers()}


@app.post("/api/settings/secrets/{name}")
async def settings_secret(name: str, payload: dict):
    s = get_settings()
    if name not in ("wpscan_api", "patchstack", "nvd", "wp_user", "wp_password"):
        raise HTTPException(404, f"unknown secret {name}")
    if payload.get("clear"):
        s.clear_secret(name)
        return {"ok": True, "cleared": name}
    token = (payload.get("token") or "").strip()
    if not token:
        raise HTTPException(400, "token is required")
    s.set_secret(name, token)
    return {"ok": True, "set": name}


@app.get("/api/capabilities")
def capabilities():
    return {"matrix": capability_status()}


@app.get("/api/scans")
def scans(limit: int = 50):
    return {"scans": get_db().list_scans(limit=limit)}


@app.post("/api/scans")
async def start_scan(payload: dict):
    target = (payload.get("target") or "").strip()
    if not target:
        raise HTTPException(400, "target is required")
    profile = payload.get("profile") or "normal"
    if profile not in ("quick", "normal", "deep", "custom"):
        raise HTTPException(400, f"unknown profile {profile}")
    # Missing, null, empty, string, and numeric values are never authorization.
    authorized = payload.get("authorized") is True
    selected = payload.get("engines")
    if not authorized and profile == "custom" and isinstance(selected, list) and selected:
        classes = engine_classes()
        active = [name for name in selected
                  if getattr(classes.get(name), "requires_authorization", True)]
        passive = [name for name in selected
                   if name in classes and not classes[name].requires_authorization]
        if active and not passive:
            raise HTTPException(
                400,
                "authorization required for active engine(s): " + ", ".join(active),
            )
    try:
        extra = {}
        if payload.get("fleet"):
            extra["fleet"] = True
        if payload.get("fleet_max_targets"):
            extra["fleet_max_targets"] = int(payload["fleet_max_targets"])
        s = get_settings()
        wp_user = payload.get("wp_user") or s.get("wp_user") or ""
        wp_pass = payload.get("wp_password") or s.get_secret("wp_password") or ""
        wp_login = payload.get("wp_login_url") or s.get("wp_login_url") or ""
        if wp_user:
            extra["wp_user"] = wp_user
        if wp_pass:
            extra["wp_password"] = wp_pass
        if wp_login:
            extra["wp_login_url"] = wp_login
        scan_id = get_orchestrator().start_scan(
            target,
            profile=profile,
            selected=selected,
            excluded=payload.get("excluded"),
            authorized=authorized,
            assume_scheme=payload.get("scheme"),
            config=extra or None,
        )
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(400, f"invalid target: {e}")
    return {"scan_id": scan_id}


@app.post("/api/scans/{scan_id}/cancel")
def cancel_scan(scan_id: str):
    if get_orchestrator().cancel_scan(scan_id):
        return {"cancelled": True}
    # No live runner (e.g. backend restarted while this scan was running).
    # The scan still exists in the DB: turn an active-but-stranded scan into
    # `cancelled` instead of 404ing; finished/failed scans answer 200.
    db = get_db()
    scan = db.get_scan(scan_id)
    if scan is None:
        raise HTTPException(404, "scan not found")
    if scan.get("status") in ("running", "pending"):
        db.update_scan(scan_id, status="cancelled", finished_at=time.time())
        return {"cancelled": True}
    return {"cancelled": False, "status": scan.get("status")}


@app.get("/api/scans/{scan_id}")
def scan_detail(scan_id: str):
    db = get_db()
    scan = db.get_scan(scan_id)
    if scan is None:
        raise HTTPException(404, "scan not found")
    target = db.get_target(scan_id)
    engines = db.get_engine_results(scan_id)
    counts = db.finding_counts(scan_id)
    all_findings = db.list_findings(scan_id)
    counts_by_engine = engine_finding_counts(all_findings)
    for engine in engines:
        engine["findings"] = counts_by_engine.get(engine.get("engine"), 0)
    techs = db.list_technologies(scan_id)
    endpoints = db.list_endpoints(scan_id)
    return {
        "scan": scan,
        "target": target,
        "engines": engines,
        "findings": counts,
        "technologies": techs,
        "endpoints_count": len(endpoints),
        "wp_plugins": [t for t in techs if t["category"] == "plugin"],
        "wp_themes": [t for t in techs if t["category"] == "theme"],
    }


@app.get("/api/scans/{scan_id}/events")
async def scan_events(scan_id: str, request: Request):
    last_id = (request.headers.get("Last-Event-ID") or "").strip()
    after_id: Optional[int] = None
    since = 0.0
    if last_id:
        try:
            after_id = int(last_id)
        except ValueError:
            try:
                since = float(last_id) / 1000.0
            except ValueError:
                since = 0.0
    async def gen():
        async for ev in bus.stream(since=since, scan_id=scan_id,
                                   after_id=after_id):
            if await request.is_disconnected():
                break
            yield ev
    return StreamingResponse(gen(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache",
                                       "X-Accel-Buffering": "no"})


@app.get("/api/scans/{scan_id}/findings")
def findings(scan_id: str,
             severity: Optional[str] = None,
             status: Optional[str] = None,
             component: Optional[str] = None,
             search: Optional[str] = None,
             limit: int = 2000):
    raw = get_db().list_findings(scan_id, severity=severity,
                                  status=status, component=component,
                                  search=search, limit=limit)
    for f in raw:
        extra = f.get("extra") or {}
        if not f.get("epss") and extra.get("epss_score") is not None:
            f["epss"] = {"score": extra["epss_score"],
                         "percentile": extra.get("epss_percentile")}
        if not f.get("kev") and extra.get("kev"):
            f["kev"] = extra["kev"]
    return {"findings": raw}


@app.get("/api/scans/{scan_id}/findings/{finding_id}")
def finding_detail(scan_id: str, finding_id: str):
    f = get_db().get_finding(scan_id, finding_id)
    if f is None:
        raise HTTPException(404, "finding not found")
    extra = f.get("extra") or {}
    if not f.get("epss") and extra.get("epss_score") is not None:
        f["epss"] = {"score": extra["epss_score"],
                     "percentile": extra.get("epss_percentile")}
    if not f.get("kev") and extra.get("kev"):
        f["kev"] = extra["kev"]
    return {"finding": f}


@app.get("/api/scans/{scan_id}/technologies")
def technologies(scan_id: str):
    return {"technologies": get_db().list_technologies(scan_id)}


@app.get("/api/scans/{scan_id}/endpoints")
def endpoints(scan_id: str):
    return {"endpoints": get_db().list_endpoints(scan_id)}


@app.get("/api/scans/{scan_id}/surface")
def scan_surface(scan_id: str):
    db = get_db()
    if db.get_scan(scan_id) is None:
        raise HTTPException(404, "scan not found")
    return build_surface(scan_id, db)


@app.get("/api/scans/{scan_id}/architecture")
def scan_architecture(scan_id: str):
    db = get_db()
    if db.get_scan(scan_id) is None:
        raise HTTPException(404, "scan not found")
    return build_architecture(scan_id, db)


@app.get("/api/scans/{scan_id}/dnsdumpster")
def scan_dnsdumpster(scan_id: str):
    db = get_db()
    if db.get_scan(scan_id) is None:
        raise HTTPException(404, "scan not found")
    return build_dnsdumpster(scan_id, db)


@app.get("/api/scans/{scan_id}/dnsdumpster.xlsx")
def scan_dnsdumpster_xlsx(scan_id: str):
    db = get_db()
    if db.get_scan(scan_id) is None:
        raise HTTPException(404, "scan not found")
    import io
    from ..core.surface import build_dnsdumpster, _xlsx_dnsdumpster
    data = build_dnsdumpster(scan_id, db)
    buf = io.BytesIO()
    _xlsx_dnsdumpster(data, buf)
    buf.seek(0)
    host = data.get("host") or scan_id
    return StreamingResponse(
        buf,
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition":
                 f'attachment; filename="{host}-hosts.xlsx"'},
    )


@app.get("/api/scans/{scan_id}/fleet")
def scan_fleet(scan_id: str):
    db = get_db()
    if db.get_scan(scan_id) is None:
        raise HTTPException(404, "scan not found")
    scan = db.get_scan(scan_id)
    cfg = scan.get("config") or {}
    children = []
    for c in db.list_fleet_children(scan_id):
        children.append({
            "scan_id": c["id"],
            "target": c.get("target"),
            "profile": c.get("profile"),
            "status": c.get("status"),
            "progress": c.get("progress"),
            "created_at": c.get("created_at"),
        })
    return {
        "fleet": bool(cfg.get("fleet")),
        "summary": cfg.get("fleet_summary") or {},
        "children": children,
    }


@app.get("/api/scans/{scan_id}/coverage")
def scan_coverage(scan_id: str):
    db = get_db()
    if db.get_scan(scan_id) is None:
        raise HTTPException(404, "scan not found")
    return coverage(scan_id, db)


@app.get("/api/scans/{scan_id}/logs")
def logs(scan_id: str, limit: int = 1000):
    return {"logs": get_db().list_logs(scan_id, limit=limit)}


@app.get("/api/scans/{scan_id}/report")
def report(scan_id: str, fmt: str = "html"):
    db = get_db()
    if db.get_scan(scan_id) is None:
        raise HTTPException(404, "scan not found")
    if fmt == "json":
        return Response(content=render_json(build_report(scan_id, db)),
                        media_type="application/json")
    if fmt == "md":
        return Response(content=render_markdown(build_report(scan_id, db)),
                        media_type="text/markdown")
    if fmt == "sarif":
        from ..reporting.sarif import render_sarif
        return Response(content=render_sarif(scan_id, db),
                        media_type="application/sarif+json")
    if fmt == "osv":
        from ..reporting.osv import render_osv
        return Response(content=render_osv(scan_id, db),
                        media_type="application/json")
    return HTMLResponse(render_html(build_report(scan_id, db)))


app.mount("/static", StaticFiles(directory=str(STATIC)), name="static")


def run() -> None:
    import uvicorn
    cfg = get_config()
    uvicorn.run(app, host=cfg.host, port=cfg.port, log_level="warning")


if __name__ == "__main__":
    run()

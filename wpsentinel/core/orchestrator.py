"""Scan orchestrator.

Ties target validation, DNS/connectivity probing, the scheduler, correlation,
verification, risk scoring and report generation into a single run. Each scan
runs in its own thread and can be cancelled at any point.
"""

from __future__ import annotations

import ipaddress
import socket
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional

from ..config import get_config
from ..events import emit
from ..models import ScanState
from ..net import request
from ..storage.database import Database, get_db
from ..target import Target, TargetError, build_target
from .correlation import correlate
from .risk import risk_summary
from .scheduler import Scheduler
from .verify import run_verification
from ..engines.base import ScanContext


class ScanRunner:
    """A single scan run (one thread)."""

    def __init__(self, db: Database, scan_id: str):
        self.db = db
        self.scan_id = scan_id
        self.cancel_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self.orchestrator: Optional["Orchestrator"] = None

    def start(self, target_raw: str, profile: str,
              selected: Optional[List[str]] = None,
              excluded: Optional[List[str]] = None,
              authorized: bool = False,
              assume_scheme: Optional[str] = None,
              extra_config: Optional[Dict[str, Any]] = None) -> None:
        self._thread = threading.Thread(
            target=self._run,
            args=(target_raw, profile, selected, excluded, authorized,
                  assume_scheme, extra_config or {}),
            name=f"scan-{self.scan_id}", daemon=True)
        self._thread.start()

    def cancel(self) -> None:
        self.cancel_event.set()

    def _run(self, target_raw, profile, selected, excluded, authorized,
             assume_scheme, extra_config) -> None:
        authorized = authorized is True
        started = time.time()
        cfg = get_config()
        db = self.db
        target: Optional[Target] = None
        try:
            emit("scan.started", scan_id=self.scan_id, target=target_raw,
                 profile=profile)
            db.update_scan(self.scan_id, status="running", started_at=started)
            db.add_log(self.scan_id, f"Scan started (profile={profile})")

            # ------- target validation + DNS + connectivity
            target = build_target(target_raw, authorized=authorized,
                                  assume_scheme=assume_scheme)
            db.add_log(self.scan_id, f"Target validated: {target.display}")
            if authorized:
                self._resolve(ctx=None, target=target)
            else:
                db.add_log(
                    self.scan_id,
                    "Authorization not confirmed: skipping target DNS and HTTP probes",
                    level="warn",
                )
                emit("scan.state", scan_id=self.scan_id, state="passive_only",
                     reason="authorization not confirmed")

            # ------- context + target persistence
            ctx = ScanContext(self.scan_id, target, profile,
                              scan_config={**extra_config, "selected": selected,
                                           "excluded": excluded,
                                           "authorized": authorized},
                              cancel_event=self.cancel_event, db=db,
                              engine_outputs={}, fingerprint=target.fingerprint)
            self._save_target(ctx, target)

            # ------- scheduler
            def _progress(p: float) -> None:
                db.update_scan(self.scan_id, progress=p)

            scheduler = Scheduler(ctx, profile, selected=selected, excluded=excluded,
                                  progress_cb=_progress)
            results = scheduler.run()

            if self.cancel_event.is_set():
                db.update_scan(self.scan_id, status="cancelled", finished_at=time.time())
                db.add_log(self.scan_id, "Scan cancelled by operator")
                emit("scan.cancelled", scan_id=self.scan_id)
                return

            # ------- correlation + verification + risk
            db.add_log(self.scan_id, "Running correlation")
            merged, removed = correlate(self.scan_id, db)
            db.add_log(self.scan_id,
                       f"Correlation: {merged} group(s) merged, {removed} duplicate(s) removed")
            if self.cancel_event.is_set():
                return
            if authorized:
                db.add_log(self.scan_id, "Running verification re-probes")
                run_verification(self.scan_id, db)
            else:
                db.add_log(
                    self.scan_id,
                    "Skipping active verification re-probes: authorization not confirmed",
                )
            db.add_log(self.scan_id, "Enriching findings with EPSS + CISA KEV")
            try:
                from .intelligence.exploit import enrich_scan
                ex_stats = enrich_scan(self.scan_id, db)
                db.add_log(
                    self.scan_id,
                    f"Exploit intel: {ex_stats['enriched']} finding(s) enriched "
                    f"({ex_stats['kev']} in CISA KEV, {ex_stats['epss_hits']} with EPSS)")
            except Exception as e:
                db.add_log(self.scan_id, f"EPSS/KEV enrichment failed: {e}",
                           level="error")
            findings = db.list_findings(self.scan_id)
            risk = risk_summary(findings)
            db.update_scan(self.scan_id, status="completed", progress=1.0,
                           finished_at=time.time())
            db.add_log(self.scan_id,
                       f"Scan complete: {len(findings)} findings, risk level "
                       f"{risk['level'].upper()}")
            self._fleet_expand(ctx)
            emit("scan.finished", scan_id=self.scan_id, findings=len(findings),
                 duration=time.time() - started, risk=risk)
        except TargetError as e:
            db.update_scan(self.scan_id, status="failed", error=str(e),
                           finished_at=time.time())
            db.add_log(self.scan_id, f"Invalid target: {e}", level="error")
            emit("scan.failed", scan_id=self.scan_id, error=str(e))
        except Exception as e:
            db.update_scan(self.scan_id, status="failed", error=str(e),
                           finished_at=time.time())
            db.add_log(self.scan_id, f"Scan failed: {e}", level="error")
            emit("scan.failed", scan_id=self.scan_id, error=str(e))

    def _resolve(self, ctx, target: Target) -> None:
        """DNS resolution + HTTP connectivity probe."""
        if target.authorized is not True:
            return
        try:
            infos = socket.getaddrinfo(target.host, target.port or 443,
                                       proto=socket.IPPROTO_TCP)
            ips = list(dict.fromkeys(info[4][0] for info in infos))
            target.dns_ok = True
            target.dns_ips = ips
            target.ip = target.ip or (ips[0] if ips else None)
            emit("scan.state", scan_id=self.scan_id, state="dns_ok", ips=ips[:5])
        except socket.gaierror as e:
            target.dns_ok = False
            emit("scan.state", scan_id=self.scan_id, state="dns_failed", error=str(e))
        # connectivity
        try:
            r = request(f"{target.base_url}/", timeout=15, allow_redirects=True)
            target.reachable = r.ok
            if r.ok and r.status_code:
                target.fingerprint["root_status"] = r.status_code
                emit("scan.state", scan_id=self.scan_id, state="connectivity_ok",
                     status_code=r.status_code)
        except Exception:
            target.reachable = False

    def _save_target(self, ctx: ScanContext, target: Target) -> None:
        d = target.to_dict()
        d["scan_id"] = self.scan_id
        self.db.save_target(d)
        emit("scan.state", scan_id=self.scan_id, state="target_ready",
             target=d)

    def _fleet_expand(self, ctx: ScanContext) -> None:
        if self.orchestrator is None:
            return
        if (ctx.scan_config or {}).get("authorized") is not True:
            self.db.add_log(
                self.scan_id,
                "Skipping active fleet probes: authorization not confirmed",
            )
            return
        try:
            from .fleet import expand_fleet
            result = expand_fleet(self.scan_id, self.db,
                                  self.orchestrator.start_scan)
            if result.get("enabled"):
                cfg = dict(ctx.scan_config or {})
                cfg["fleet_summary"] = {
                    "probed": result.get("probed", 0),
                    "wp_found": result.get("wp_found", 0),
                    "spawned": len(result.get("spawned", [])),
                    "skipped": len(result.get("skipped", [])),
                    "children": [s["scan_id"] for s in result.get("spawned", [])],
                }
                self.db.update_scan(self.scan_id, config=cfg)
        except Exception as e:
            self.db.add_log(self.scan_id, f"Fleet expansion failed: {e}",
                            level="error")


class Orchestrator:
    """Registry of running scans and entry points to start new ones."""

    def __init__(self, db: Optional[Database] = None):
        self.db = db or get_db()
        self.runners: Dict[str, ScanRunner] = {}
        self._lock = threading.Lock()

    def start_scan(self, target: str, profile: str = "normal",
                   selected: Optional[List[str]] = None,
                   excluded: Optional[List[str]] = None,
                   authorized: bool = False,
                   assume_scheme: Optional[str] = None,
                   config: Optional[Dict[str, Any]] = None) -> str:
        authorized = authorized is True
        scan_id = uuid.uuid4().hex
        cfg = get_config()
        # validate target synchronously to fail fast
        t = build_target(target, authorized=authorized, assume_scheme=assume_scheme)
        cfg.ensure_dirs()
        base_cfg = {"selected": selected, "excluded": excluded,
                    "authorized": authorized}
        if config:
            base_cfg.update(config)
        # Caller-provided scan options cannot override the authorization decision.
        base_cfg["authorized"] = authorized
        self.db.create_scan(scan_id, t.raw, t.host, t.scheme, profile, base_cfg)
        runner = ScanRunner(self.db, scan_id)
        runner.orchestrator = self
        with self._lock:
            self.runners[scan_id] = runner
        runner.start(t.raw, profile, selected, excluded, authorized,
                     assume_scheme, extra_config=config or {})
        return scan_id

    def cancel_scan(self, scan_id: str) -> bool:
        with self._lock:
            runner = self.runners.get(scan_id)
        if runner is None:
            return False
        runner.cancel()
        return True

    def shutdown(self, timeout: float = 8.0) -> None:
        """Gracefully cancel every in-flight scan so scans are marked
        `cancelled` (never `failed: aborted...` by recover_stale_scans) and
        engine subprocesses are terminated by the runners' cancel polling."""
        with self._lock:
            runners = {sid: r for sid, r in self.runners.items()}
        for runner in runners.values():
            runner.cancel()
        deadline = time.time() + timeout
        for runner in runners.values():
            t = runner._thread
            if t is not None and t.is_alive():
                t.join(timeout=max(0.0, deadline - time.time()))

    def scan_status(self, scan_id: str) -> Optional[dict]:
        scan = self.db.get_scan(scan_id)
        if scan is None:
            return None
        engines = self.db.get_engine_results(scan_id)
        findings = self.db.finding_counts(scan_id)
        logs = self.db.list_logs(scan_id, limit=50)
        return {
            "scan": scan,
            "engines": engines,
            "findings": findings,
            "recent_logs": logs[-10:],
        }

    def active_scans(self) -> List[dict]:
        out = []
        with self._lock:
            runners = list(self.runners.items())
        for sid, runner in runners:
            if not runner.cancel_event.is_set():
                scan = self.db.get_scan(sid)
                if scan and scan.get("status") in ("pending", "running"):
                    out.append({"scan_id": sid, "target": scan.get("target"),
                                "profile": scan.get("profile"),
                                "status": scan.get("status"),
                                "progress": scan.get("progress")})
        return out


orchestrator = Orchestrator()

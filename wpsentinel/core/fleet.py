"""Fleet pipeline.

After the main scan finishes, the orchestrator can expand into a fleet scan:
subdomains discovered by subfinder are probed for WordPress markers and each
matching host gets its own child scan. Depth is capped to avoid unbounded
recursion (children are fleet depth - 1 and, by default, do not expand).

The expansion is honest by design: hosts are only scanned when a WordPress
marker is actually observed, and every decision is logged to the parent scan.
"""

from __future__ import annotations

import socket
import time
from typing import Any, Callable, Dict, List, Optional, Set

from ..config import Config, get_config
from ..net import HttpResult, request
from ..storage.database import Database

DEFAULT_MAX_TARGETS = 10
DEFAULT_DEPTH = 1

WP_MARKERS = (
    "wp-content",
    "wp-includes",
    "wp-json",
    "wp-login",
    "xmlrpc.php",
    'name="generator" content="WordPress',
    'generator" content="wordpress',
    "wordpress",
)


def fleet_options(scan_config: Dict[str, Any], cfg: Optional[Config] = None) -> Dict[str, Any]:
    """Resolve fleet behaviour for a scan from its config + global config.

    Order of precedence: scan config > environment config > defaults.
    """
    cfg = cfg or get_config()
    sc = scan_config or {}
    return {
        "enabled": bool(sc.get("fleet", getattr(cfg, "fleet_enabled", False))),
        "max_targets": int(sc.get("fleet_max_targets") or getattr(cfg, "fleet_max_targets", DEFAULT_MAX_TARGETS)),
        "depth": int(sc.get("fleet_depth") if sc.get("fleet_depth") is not None else DEFAULT_DEPTH),
        "profile": sc.get("fleet_profile") or None,
    }


def discover_hosts(scan_id: str, db: Database) -> List[str]:
    """Candidate hosts: subdomains discovered by subfinder.

    The scan's own target host is excluded - it is already being scanned; the
    fleet expands to *new* WordPress hosts only.
    """
    target = db.get_target(scan_id) or {}
    host = (target.get("host") or "").strip()
    base = host
    if host and host.startswith("www."):
        base = host[4:]
    hosts: List[str] = []
    seen: Set[str] = set()

    def _add(h: str) -> None:
        h = (h or "").strip().rstrip(".")
        if h and h not in seen:
            seen.add(h)
            hosts.append(h)

    findings = db.list_findings(scan_id, limit=10000)
    for f in findings:
        title = f.get("title") or ""
        if title.startswith("subfinder: subdomain ") and f.get("category") == "recon":
            sub = title[len("subfinder: subdomain "):].strip().rstrip(".")
            if sub and sub != host and (not base or sub == base or sub.endswith("." + base)):
                _add(sub)
    return hosts


def _wp_markers(res: HttpResult) -> List[str]:
    body = (res.body or "").lower()
    return [m for m in WP_MARKERS if m in body]


def probe_host(host: str, timeout: float = 12.0) -> Dict[str, Any]:
    """Probe a host over https then http; return WP markers and reachability."""
    base = host if "://" in host else f"https://{host}"
    out: Dict[str, Any] = {
        "host": host,
        "reachable": False,
        "status_code": None,
        "scheme": None,
        "final_url": None,
        "markers": [],
        "wp": False,
        "title": None,
        "error": None,
    }
    for url in (base, base.replace("https://", "http://")):
        try:
            r = request(f"{url.rstrip('/')}/", timeout=timeout, allow_redirects=True)
        except Exception as e:
            out["error"] = str(e)
            continue
        out["reachable"] = r.ok or r.status_code is not None
        out["status_code"] = r.status_code
        out["final_url"] = r.final_url or url
        out["scheme"] = r.final_url.split("://", 1)[0] if r.final_url else url.split("://", 1)[0]
        markers = _wp_markers(r)
        if markers:
            out["markers"] = markers[:4]
            out["wp"] = True
            out["title"] = _page_title(r.body or "")
            return out
    return out


def _page_title(body: str) -> Optional[str]:
    low = body.lower()
    start = low.find("<title>")
    if start < 0:
        return None
    end = low.find("</title>", start)
    if end < 0:
        return None
    title = body[start + 7:end].strip()
    return title[:200] or None


def expand_fleet(scan_id: str, db: Database,
                 start_scan: Callable[..., str]) -> Dict[str, Any]:
    """Probe discovered hosts and spawn child scans for WordPress targets.

    ``start_scan`` receives (target, profile, authorized, assume_scheme, config)
    and returns a new scan id.
    """
    cfg = get_config()
    parent = db.get_scan(scan_id)
    parent_cfg = (parent or {}).get("config") or {}
    if parent_cfg.get("authorized") is not True:
        reason = "authorization not confirmed; fleet probes skipped"
        db.add_log(scan_id, reason, level="warn", engine="fleet")
        return {"enabled": False, "reason": reason, "spawned": [], "skipped": []}
    opts = fleet_options(parent_cfg, cfg)
    if not opts["enabled"] or opts["depth"] <= 0:
        return {"enabled": False, "spawned": [], "skipped": []}
    max_targets = max(1, opts["max_targets"])
    profile = opts["profile"] or (parent or {}).get("profile") or "normal"

    hosts = discover_hosts(scan_id, db)
    db.add_log(scan_id, f"Fleet: {len(hosts)} candidate host(s) to probe")
    spawned: List[dict] = []
    skipped: List[dict] = []
    probed = 0
    wp_found = 0

    for host in hosts:
        if wp_found >= max_targets:
            skipped.append({"host": host, "reason": "fleet cap reached"})
            continue
        probe = probe_host(host)
        probed += 1
        if not probe["reachable"]:
            skipped.append({"host": host, "reason": probe.get("error") or "unreachable"})
            continue
        if not probe["wp"]:
            skipped.append({"host": host, "reason": "no WordPress markers"})
            continue
        wp_found += 1
        scheme = probe.get("scheme") or "https"
        base_url = f"{scheme}://{host}"
        try:
            child_id = start_scan(
                base_url,
                profile=profile,
                # A fleet child remains within the explicitly authorized parent scope.
                authorized=True,
                assume_scheme=scheme,
                config={"fleet": True, "fleet_depth": max(0, opts["depth"] - 1),
                        "parent": scan_id},
            )
        except Exception as e:
            skipped.append({"host": host, "reason": f"scan start failed: {e}"})
            continue
        spawned.append({
            "scan_id": child_id,
            "host": host,
            "url": base_url,
            "status_code": probe.get("status_code"),
            "markers": probe.get("markers"),
            "title": probe.get("title"),
        })
        db.add_log(scan_id,
                   f"Fleet: spawned child scan {child_id} for {base_url} "
                   f"(markers: {', '.join(probe['markers'] or ['?'])})")

    db.add_log(scan_id,
               f"Fleet: {len(spawned)} WordPress host(s) scanned "
               f"({len(skipped)} skipped)")
    return {"enabled": True, "probed": probed, "wp_found": wp_found,
            "spawned": spawned, "skipped": skipped}

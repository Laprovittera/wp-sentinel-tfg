"""WP Sentinel command line interface.

Shares the exact same core (orchestrator, engines, storage, reporting) as the
web UI.

Usage::

    wpsentinel scan https://example.com --profile normal --json --html
    wpsentinel scan https://example.com --engine wpscan --no-ffuf --no-sqlmap
    wpsentinel check
    wpsentinel report <scan_id> --html
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from wpsentinel.config import get_config  # noqa: E402
from wpsentinel.core.orchestrator import Orchestrator  # noqa: E402
from wpsentinel.engines.registry import installed_status  # noqa: E402
from wpsentinel.core.intelligence.sources import source_status  # noqa: E402
from wpsentinel.reporting.report import write_reports  # noqa: E402
from wpsentinel.storage.database import get_db  # noqa: E402


def cmd_check(args) -> int:
    cfg = get_config()
    print(f"WP Sentinel dependency check")
    print(f"Python: {sys.version.split()[0]}")
    print(f"DB: {cfg.db_path}")
    print()
    print("ENGINES")
    ok = 0
    for e in installed_status():
        state = "OK" if e["installed"] else "NOT INSTALLED"
        ver = e["found_version"] or ""
        marker = "\u2713" if e["installed"] else "\u2717"
        if e["builtin"]:
            marker, state = "\u2713", "built-in"
            ok += 1
        elif e["installed"]:
            ok += 1
        print(f"  {marker} {e['name']:<14} {state:<14} {ver}")
        if not e["installed"] and not e["builtin"]:
            print(f"      install: {e['install_hint']}")
    print()
    print("INTELLIGENCE SOURCES")
    for s in source_status():
        state = "available" if s["available"] else "disabled (missing API key)" if s["requires_key"] else "disabled"
        print(f"  {'\u2713' if s['available'] else '\u2717'} {s['name']:<20} {state}")
    print()
    print(f"{ok}/{len(installed_status())} engines available")
    return 0


def cmd_scan(args) -> int:
    cfg = get_config()
    cfg.ensure_dirs()
    orch = Orchestrator(get_db())
    excluded = []
    if args.no_ffuf:
        excluded.append("ffuf")
    if args.no_sqlmap:
        excluded.append("sqlmap")
    if args.no_nuclei:
        excluded.append("nuclei")
    if args.no_wpscan:
        excluded.append("wpscan")
    selected = args.engine or None

    print(f"Starting scan of {args.target} (profile: {args.profile})")
    scan_id = orch.start_scan(args.target, profile=args.profile,
                              selected=selected, excluded=excluded,
                              authorized=args.authorized,
                              assume_scheme=args.scheme)
    print(f"Scan ID: {scan_id}")
    last_print = 0
    try:
        while True:
            db = get_db()
            scan = db.get_scan(scan_id)
            if scan is None:
                break
            status = scan.get("status")
            progress = scan.get("progress") or 0
            if time.time() - last_print > 2:
                counts = db.finding_counts(scan_id)
                engines = [e["engine"] + ":" + e["state"] for e in db.get_engine_results(scan_id)]
                print(f"[{status}] {progress*100:4.0f}% findings={counts['total']} "
                      f"engines=[{', '.join(engines) or 'starting'}]")
                last_print = time.time()
            if status in ("completed", "failed", "cancelled"):
                break
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nCancelling scan...")
        orch.cancel_scan(scan_id)
        while True:
            scan = get_db().get_scan(scan_id)
            if scan and scan.get("status") in ("completed", "failed", "cancelled"):
                break
            time.sleep(1)
        print("Scan cancelled.")

    db = get_db()
    scan = db.get_scan(scan_id)
    counts = db.finding_counts(scan_id)
    print()
    print("=" * 60)
    print(f"SCAN {scan.get('target')} [{scan.get('status')}]")
    print(f"  findings: {counts}")
    fmt = []
    if args.json:
        fmt.append("json")
    if args.html:
        fmt.append("html")
    if args.md:
        fmt.append("md")
    if not fmt:
        fmt = ["json"]
    if scan.get("status") in ("completed",):
        paths = write_reports(scan_id, db, fmt)
        print("  reports:")
        for k, v in paths.items():
            print(f"    {k}: {v}")
    else:
        print("  no report generated (scan not completed)")
    if args.verbose:
        print()
        for log in db.list_logs(scan_id, limit=40):
            print(f"    {log['message']}")
    return 0 if scan.get("status") == "completed" else 1


def cmd_report(args) -> int:
    db = get_db()
    scan = db.get_scan(args.scan_id)
    if scan is None:
        print(f"Scan {args.scan_id} not found")
        return 1
    fmt = []
    if args.json:
        fmt.append("json")
    if args.html:
        fmt.append("html")
    if args.md:
        fmt.append("md")
    if not fmt:
        fmt = ["html", "json", "md"]
    paths = write_reports(args.scan_id, db, fmt)
    for k, v in paths.items():
        print(f"{k}: {v}")
    return 0


def cmd_scans(args) -> int:
    db = get_db()
    for s in db.list_scans(limit=args.limit):
        ts = s.get("created_at")
        if isinstance(ts, str):
            try:
                ts = json.loads(ts).get("t")
            except Exception:
                ts = None
        when = time.strftime("%Y-%m-%d %H:%M", time.localtime(ts)) if ts else "?"
        print(f"{s['id'][:8]}  {s['target']:<30} {s['profile']:<8} {s['status']:<10} "
              f"{s.get('progress', 0)*100:4.0f}%  {when}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="wpsentinel",
                                description="WP Sentinel - WordPress security orchestration framework")
    sub = p.add_subparsers(dest="cmd")

    sc = sub.add_parser("scan", help="Run a security scan against a target")
    sc.add_argument("target", help="Domain, IP or URL (authorized target)")
    sc.add_argument("--profile", choices=["quick", "normal", "deep", "custom"],
                    default="normal", help="Scan profile")
    sc.add_argument("--engine", action="append", default=None,
                    help="Force specific engine(s); can be repeated")
    sc.add_argument("--no-ffuf", action="store_true")
    sc.add_argument("--no-sqlmap", action="store_true")
    sc.add_argument("--no-nuclei", action="store_true")
    sc.add_argument("--no-wpscan", action="store_true")
    sc.add_argument("--scheme", choices=["http", "https"], default=None,
                    help="Force protocol when a bare host is given")
    sc.add_argument("--authorized", "--assume-authorized", dest="authorized",
                    action="store_true",
                    help="Explicitly confirm authorization for active testing "
                         "(--assume-authorized is a compatibility alias)")
    sc.add_argument("--json", action="store_true", help="Write JSON report")
    sc.add_argument("--html", action="store_true", help="Write HTML report")
    sc.add_argument("--md", action="store_true", help="Write Markdown report")
    sc.add_argument("--verbose", action="store_true")
    sc.set_defaults(fn=cmd_scan)

    sc = sub.add_parser("check", help="Check installed dependencies")
    sc.set_defaults(fn=cmd_check)

    sc = sub.add_parser("report", help="Generate a report for an existing scan")
    sc.add_argument("scan_id")
    sc.add_argument("--json", action="store_true")
    sc.add_argument("--html", action="store_true")
    sc.add_argument("--md", action="store_true")
    sc.set_defaults(fn=cmd_report)

    sc = sub.add_parser("scans", help="List past scans")
    sc.add_argument("--limit", type=int, default=50)
    sc.set_defaults(fn=cmd_scans)

    p.add_argument("--config", help="Path to .env file (optional)")
    return p


def main(argv: Optional[list] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.config and os.path.exists(args.config):
        from dotenv import load_dotenv
        load_dotenv(args.config)
        import wpsentinel.config as cfg_mod
        cfg_mod._config_singleton = None
    if not getattr(args, "fn", None):
        parser.print_help()
        return 0
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())

"""SQLite persistence layer.

Everything the framework produces is stored in a single SQLite database
(``data/wpsentinel.db``) with WAL mode for concurrent readers. The schema is
deliberately simple and portable so it can be migrated to PostgreSQL later
(plain SQL, no engine-specific features).

All methods are thread-safe (a lock guards the shared connection).
"""

from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path
from typing import Any, Dict, List, Optional

from ..config import get_config
from ..core.priority import compute_priority, effective_cvss
from ..core.versioning import (
    clarify_unknown_installed,
    has_version_constraints,
    is_real_component,
    parse_version,
    version_is_affected,
)
from ..models import EngineResult, ScanState

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id TEXT PRIMARY KEY,
    target TEXT NOT NULL,
    scheme TEXT,
    host TEXT,
    profile TEXT,
    status TEXT NOT NULL,
    progress REAL DEFAULT 0,
    config TEXT DEFAULT '{}',
    error TEXT,
    engine_plan TEXT DEFAULT '[]',
    created_at REAL,
    started_at REAL,
    finished_at REAL
);

CREATE TABLE IF NOT EXISTS targets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id TEXT NOT NULL,
    raw TEXT,
    host TEXT,
    ip TEXT,
    is_wordpress INTEGER,
    fingerprint TEXT DEFAULT '{}',
    dns_ok INTEGER,
    dns_ips TEXT DEFAULT '[]',
    reachable INTEGER,
    base_url TEXT,
    authorized INTEGER DEFAULT 1,
    created_at REAL
);

CREATE TABLE IF NOT EXISTS engine_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id TEXT NOT NULL,
    engine TEXT NOT NULL,
    state TEXT NOT NULL,
    version TEXT,
    started_at REAL,
    finished_at REAL,
    duration REAL,
    exit_code INTEGER,
    command TEXT,
    output_file TEXT,
    error TEXT,
    summary TEXT,
    stats TEXT DEFAULT '{}',
    UNIQUE(scan_id, engine)
);

CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT DEFAULT '',
    severity TEXT NOT NULL,
    confidence TEXT NOT NULL,
    status TEXT NOT NULL,
    category TEXT DEFAULT 'general',
    cwe TEXT DEFAULT '[]',
    cve TEXT DEFAULT '[]',
    url TEXT,
    method TEXT,
    parameter TEXT,
    component TEXT,
    component_type TEXT,
    installed_version TEXT,
    affected_versions TEXT,
    fixed_version TEXT,
    cvss REAL,
    impact TEXT,
    remediation TEXT,
    refs TEXT DEFAULT '[]',
    evidence TEXT DEFAULT '[]',
    source_engines TEXT DEFAULT '[]',
    verified INTEGER DEFAULT 0,
    extra TEXT DEFAULT '{}',
    created_at REAL,
    priority_score INTEGER NOT NULL DEFAULT 0,
    priority_band TEXT NOT NULL DEFAULT 'INFO'
);
CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_findings_sev ON findings(scan_id, severity);

CREATE TABLE IF NOT EXISTS technologies (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id TEXT NOT NULL,
    name TEXT NOT NULL,
    version TEXT,
    category TEXT DEFAULT 'unknown',
    confidence TEXT,
    source TEXT,
    evidence TEXT DEFAULT '[]'
);

CREATE TABLE IF NOT EXISTS endpoints (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id TEXT NOT NULL,
    url TEXT NOT NULL,
    method TEXT DEFAULT 'GET',
    status_code INTEGER,
    title TEXT,
    content_type TEXT,
    parameters TEXT DEFAULT '[]',
    engine TEXT,
    extra TEXT DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id TEXT NOT NULL,
    engine TEXT,
    level TEXT DEFAULT 'info',
    message TEXT NOT NULL,
    created_at REAL
);
CREATE INDEX IF NOT EXISTS idx_logs_scan ON logs(scan_id);

CREATE TABLE IF NOT EXISTS scans_archive (
    id TEXT PRIMARY KEY,
    payload TEXT NOT NULL,
    created_at REAL
);
"""


def _j(value: Any) -> str:
    return json.dumps(value)


def _d(value: Optional[str], default: Any = None) -> Any:
    if value is None or value == "":
        return default
    try:
        return json.loads(value)
    except (ValueError, TypeError):
        return default


class Database:
    def __init__(self, path: Optional[Path] = None) -> None:
        self.path = Path(path) if path else get_config().db_path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA foreign_keys=ON")
        self._conn.execute("PRAGMA busy_timeout=5000")
        with self._lock:
            self._conn.executescript(SCHEMA)
            self._conn.commit()
        self._migrate_finding_priority()

    @staticmethod
    def _priority_for_finding(finding: dict) -> tuple[int, str]:
        """Decode persisted JSON fields, then delegate to the canonical rule."""
        normalized = dict(finding)
        if isinstance(normalized.get("cve"), str):
            normalized["cve"] = _d(normalized["cve"], [])
        if not isinstance(normalized.get("extra"), dict):
            normalized["extra"] = _d(normalized.get("extra"), {})
        return compute_priority(normalized)

    def _migrate_finding_priority(self) -> None:
        """Backfill/recompute priorities and normalize legacy finding data.

        Runs on every database open so a corrected priority rule applies when
        an existing scan is reopened. Also normalizes missing CVSS values and
        applies version applicability to legacy WPScan/intel findings.
        """
        self.migration_stats = {
            "removed_version": 0,
            "removed_invalid_component": 0,
            "removed_unconstrained_nvd": 0,
            "priority_changed": 0,
            "cvss_normalized": 0,
            "unknown_version_clarified": 0,
        }
        with self._lock:
            # Acquire the write lock before inspecting the schema so concurrent
            # startup migrations cannot both attempt the same ALTER TABLE.
            self._conn.execute("BEGIN IMMEDIATE")
            columns = {row["name"] for row in self._conn.execute(
                "PRAGMA table_info(findings)").fetchall()}
            if "priority_score" not in columns:
                self._conn.execute(
                    "ALTER TABLE findings ADD COLUMN priority_score INTEGER NOT NULL DEFAULT 0")
            if "priority_band" not in columns:
                self._conn.execute(
                    "ALTER TABLE findings ADD COLUMN priority_band TEXT NOT NULL DEFAULT 'INFO'")

            rows = self._conn.execute("SELECT * FROM findings").fetchall()
            for row in rows:
                original = dict(row)
                f = dict(original)
                extra = _d(f.get("extra"), {}) or {}
                if not isinstance(extra, dict):
                    extra = {}
                sources = _d(f.get("source_engines"), []) or []
                if not isinstance(sources, list):
                    sources = [sources]
                sources = [str(s) for s in sources]

                updates: Dict[str, Any] = {}
                # A CVSS of 0 without a vector is missing, not a real score.
                cvss_raw = f.get("cvss")
                if cvss_raw is not None:
                    vector = (extra.get("cvss_vector") or extra.get("vector")
                              or f.get("cvss_vector") or f.get("vector"))
                    try:
                        cvss_num = float(cvss_raw)
                    except (TypeError, ValueError):
                        cvss_num = None
                    if cvss_num is None or cvss_num < 0 or (cvss_num == 0 and not vector):
                        updates["cvss"] = None
                        f["cvss"] = None
                        self.migration_stats["cvss_normalized"] += 1

                # Version applicability for legacy version-fingerprint findings.
                is_version_source = any(
                    s == "wpscan" or s.startswith("intel:") for s in sources)
                if f.get("category") == "known-vulnerabilities" and is_version_source:
                    component = f.get("component")
                    if not is_real_component(component):
                        self._conn.execute("DELETE FROM findings WHERE id=?", (f["id"],))
                        self.migration_stats["removed_invalid_component"] += 1
                        continue
                    fixed = f.get("fixed_version") or ""
                    affected = f.get("affected_versions") or ""
                    title = f.get("title") or ""
                    installed = f.get("installed_version")
                    installed_known = parse_version(installed) is not None
                    constrained = has_version_constraints(fixed, affected, title)
                    applicable = version_is_affected(installed, fixed, affected, title)
                    if applicable is False:
                        self._conn.execute("DELETE FROM findings WHERE id=?", (f["id"],))
                        self.migration_stats["removed_version"] += 1
                        continue
                    if (not constrained and installed_known
                            and any(s.startswith("intel:nvd") for s in sources)):
                        # Legacy NVD keyword-search rows without a CPE/version
                        # range cannot be tied to the installed version; they
                        # are not emitted under the corrected rule.
                        self._conn.execute("DELETE FROM findings WHERE id=?", (f["id"],))
                        self.migration_stats["removed_unconstrained_nvd"] += 1
                        continue
                    if not installed_known:
                        desc = clarify_unknown_installed(f.get("description") or "")
                        if desc != (f.get("description") or ""):
                            updates["description"] = desc
                            f["description"] = desc
                        if f.get("status") != "suspected":
                            updates["status"] = "suspected"
                            f["status"] = "suspected"
                        if f.get("confidence") != "low":
                            updates["confidence"] = "low"
                            f["confidence"] = "low"
                        self.migration_stats["unknown_version_clarified"] += 1

                score, band = self._priority_for_finding(f)
                if score != original.get("priority_score") or band != original.get("priority_band"):
                    updates["priority_score"] = score
                    updates["priority_band"] = band
                    self.migration_stats["priority_changed"] += 1
                if updates:
                    assignments = ", ".join(f"{key}=?" for key in updates)
                    self._conn.execute(
                        f"UPDATE findings SET {assignments} WHERE id=?",
                        (*updates.values(), f["id"]),
                    )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_findings_priority "
                "ON findings(scan_id, priority_score DESC)")
            self._conn.commit()

    # ------------------------------------------------------------- scans
    def create_scan(self, scan_id: str, target: str, host: str, scheme: str,
                    profile: str, config: dict | None = None, status: str = "pending") -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO scans (id,target,scheme,host,profile,status,progress,config,created_at)"
                " VALUES (?,?,?,?,?,?,0,?,?)",
                (scan_id, target, scheme, host, profile, status, _j(config or {}), _now()),
            )
            self._conn.commit()

    def update_scan(self, scan_id: str, **fields: Any) -> None:
        allowed = {"status", "progress", "error", "engine_plan", "config",
                   "started_at", "finished_at"}
        sets = []
        vals = []
        for k, v in fields.items():
            if k not in allowed:
                continue
            sets.append(f"{k}=?")
            if k in ("engine_plan", "config"):
                v = _j(v)
            vals.append(v)
        if not sets:
            return
        with self._lock:
            self._conn.execute(
                f"UPDATE scans SET {','.join(sets)} WHERE id=?",
                (*vals, scan_id),
            )
            self._conn.commit()

    def list_fleet_children(self, parent_scan_id: str) -> List[dict]:
        """Scans whose config marks them as children of ``parent_scan_id``."""
        out = []
        with self._lock:
            rows = self._conn.execute(
                "SELECT id,target,profile,status,progress,created_at,finished_at,config "
                "FROM scans ORDER BY created_at DESC LIMIT 500"
            ).fetchall()
        for r in rows:
            cfg = _d(r["config"], {})
            if (cfg or {}).get("parent") == parent_scan_id:
                d = dict(r)
                d["config"] = cfg
                out.append(d)
        return out

    def recover_stale_scans(self, message: str = "aborted: process terminated") -> int:
        """Mark scans left in running/pending (from a killed process) as failed."""
        n = 0
        with self._lock:
            rows = self._conn.execute(
                "SELECT id FROM scans WHERE status IN ('running','pending')"
            ).fetchall()
            for r in rows:
                self._conn.execute(
                    "UPDATE scans SET status='failed', error=?, finished_at=? WHERE id=?",
                    (message, _now(), r["id"]),
                )
                n += 1
            if n:
                self._conn.commit()
        return n

    def get_scan(self, scan_id: str) -> Optional[dict]:
        with self._lock:
            row = self._conn.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
        if row is None:
            return None
        d = dict(row)
        d["config"] = _d(d.get("config"), {})
        d["engine_plan"] = _d(d.get("engine_plan"), [])
        return d

    def list_scans(self, limit: int = 100) -> List[dict]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT id,target,profile,status,progress,created_at,started_at,finished_at "
                "FROM scans ORDER BY created_at DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(r) for r in rows]

    # ----------------------------------------------------------- targets
    def save_target(self, t: dict) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO targets (scan_id,raw,host,ip,is_wordpress,fingerprint,dns_ok,"
                "dns_ips,reachable,base_url,authorized,created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (t["scan_id"], t.get("raw"), t.get("host"), t.get("ip"),
                 int(bool(t.get("is_wordpress"))) if t.get("is_wordpress") is not None else None,
                 _j(t.get("fingerprint") or {}),
                 int(t.get("dns_ok")) if t.get("dns_ok") is not None else None,
                 _j(t.get("dns_ips") or []),
                 int(t.get("reachable")) if t.get("reachable") is not None else None,
                 t.get("base_url"), int(t.get("authorized", True)), t.get("created_at")),
            )
            self._conn.commit()

    def get_target(self, scan_id: str) -> Optional[dict]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM targets WHERE scan_id=?", (scan_id,)
            ).fetchone()
        if row is None:
            return None
        d = dict(row)
        d["fingerprint"] = _d(d.get("fingerprint"), {})
        d["dns_ips"] = _d(d.get("dns_ips"), [])
        d["is_wordpress"] = bool(d["is_wordpress"]) if d["is_wordpress"] is not None else None
        d["dns_ok"] = bool(d["dns_ok"]) if d["dns_ok"] is not None else None
        d["reachable"] = bool(d["reachable"]) if d["reachable"] is not None else None
        d["authorized"] = bool(d["authorized"])
        return d

    # ------------------------------------------------------ engine results
    def upsert_engine_result(self, scan_id: str, r: EngineResult) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO engine_results (scan_id,engine,state,version,started_at,finished_at,"
                "duration,exit_code,command,output_file,error,summary,stats) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?) "
                "ON CONFLICT(scan_id,engine) DO UPDATE SET state=excluded.state,version=excluded.version,"
                "started_at=excluded.started_at,finished_at=excluded.finished_at,duration=excluded.duration,"
                "exit_code=excluded.exit_code,command=excluded.command,output_file=excluded.output_file,"
                "error=excluded.error,summary=excluded.summary,stats=excluded.stats",
                (scan_id, r.engine, r.state.value, r.version, r.started_at, r.finished_at,
                 r.duration, r.exit_code, r.command, r.output_file, r.error, r.summary,
                 _j(r.stats)),
            )
            self._conn.commit()

    def get_engine_results(self, scan_id: str) -> List[dict]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM engine_results WHERE scan_id=? ORDER BY id", (scan_id,)
            ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["stats"] = _d(d.get("stats"), {})
            out.append(_normalize_engine_result(d))
        return out

    def get_engine_result(self, scan_id: str, engine: str) -> Optional[dict]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM engine_results WHERE scan_id=? AND engine=?", (scan_id, engine)
            ).fetchone()
        if row is None:
            return None
        d = dict(row)
        d["stats"] = _d(d.get("stats"), {})
        return _normalize_engine_result(d)

    # ------------------------------------------------------------ findings
    def add_finding(self, scan_id: str, f: dict) -> dict:
        f = dict(f)
        f["cvss"] = effective_cvss(f)
        priority_score, priority_band = compute_priority(f)
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO findings (id,scan_id,title,description,severity,confidence,"
                "status,category,cwe,cve,url,method,parameter,component,component_type,installed_version,"
                "affected_versions,fixed_version,cvss,impact,remediation,refs,evidence,source_engines,"
                "verified,extra,created_at,priority_score,priority_band) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (f["id"], scan_id, f["title"], f.get("description", ""), f["severity"],
                 f["confidence"], f["status"], f.get("category", "general"), _j(f.get("cwe") or []),
                 _j(f.get("cve") or []), f.get("url"), f.get("method"), f.get("parameter"),
                 f.get("component"), f.get("component_type"), f.get("installed_version"),
                 f.get("affected_versions"), f.get("fixed_version"), f.get("cvss"),
                 f.get("impact"), f.get("remediation"), _j(f.get("references") or []),
                 _j(f.get("evidence") or []), _j(f.get("source_engines") or []),
                 int(bool(f.get("verified"))), _j(f.get("extra") or {}), f.get("created_at"),
                 priority_score, priority_band),
            )
            self._conn.commit()
        persisted = dict(f)
        persisted["priority_score"] = priority_score
        persisted["priority_band"] = priority_band
        return persisted

    def update_finding(self, scan_id: str, finding_id: str, **fields: Any) -> None:
        cols = {
            "severity", "confidence", "status", "verified", "fixed_version",
            "affected_versions", "description", "title", "impact", "remediation",
        }
        sets, vals = [], []
        for k, v in fields.items():
            if k not in cols:
                continue
            if k == "verified":
                v = int(bool(v))
            sets.append(f"{k}=?")
            vals.append(v)
        if not sets:
            return
        with self._lock:
            self._conn.execute(
                f"UPDATE findings SET {','.join(sets)} WHERE id=? AND scan_id=?",
                (*vals, finding_id, scan_id),
            )
            row = self._conn.execute(
                "SELECT * FROM findings WHERE id=? AND scan_id=?", (finding_id, scan_id)
            ).fetchone()
            if row is not None:
                score, band = self._priority_for_finding(dict(row))
                self._conn.execute(
                    "UPDATE findings SET priority_score=?,priority_band=? WHERE id=? AND scan_id=?",
                    (score, band, finding_id, scan_id),
                )
            self._conn.commit()

    def update_finding_extra(self, scan_id: str, finding_id: str, **kv: Any) -> None:
        """Merge key/values into a finding's `extra` JSON column."""
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM findings WHERE id=? AND scan_id=?", (finding_id, scan_id)
            ).fetchone()
            if row is None:
                return
            finding = dict(row)
            extra = _d(finding.get("extra"), {})
            extra.update(kv)
            finding["extra"] = extra
            score, band = self._priority_for_finding(finding)
            self._conn.execute(
                "UPDATE findings SET extra=?,priority_score=?,priority_band=? "
                "WHERE id=? AND scan_id=?",
                (_j(extra), score, band, finding_id, scan_id),
            )
            self._conn.commit()

    def merge_findings(self, scan_id: str, keep_id: str, merged_ids: List[str]) -> None:
        if not merged_ids:
            return
        placeholders = ",".join("?" for _ in merged_ids)
        with self._lock:
            rows = self._conn.execute(
                f"SELECT evidence,source_engines,refs,cve,extra FROM findings "
                f"WHERE id IN ({placeholders})", (*merged_ids,)
            ).fetchall()
            base = self._conn.execute(
                "SELECT evidence,source_engines,refs,cve,extra FROM findings WHERE id=?",
                (keep_id,),
            ).fetchone()
        evidence, sources, refs, cves, extra = [], [], [], [], []
        if base is not None:
            evidence = _d(base["evidence"], [])
            sources = _d(base["source_engines"], [])
            refs = _d(base["refs"], [])
            cves = _d(base["cve"], [])
            extra = _d(base["extra"], {})
        for r in rows:
            evidence.extend(_d(r["evidence"], []))
            sources.extend(_d(r["source_engines"], []))
            refs.extend(_d(r["refs"], []))
            cves.extend(_d(r["cve"], []))
        def _uniq(lst):
            seen, out = set(), []
            for i in lst:
                key = json.dumps(i, sort_keys=True) if isinstance(i, (dict, list)) else i
                try:
                    if key in seen:
                        continue
                    seen.add(key)
                except TypeError:
                    key = repr(i)
                    if key in seen:
                        continue
                    seen.add(key)
                out.append(i)
            return out
        with self._lock:
            self._conn.execute(
                "UPDATE findings SET evidence=?,source_engines=?,refs=?,cve=?,extra=? WHERE id=?",
                (_j(_uniq(evidence)), _j(_uniq(sources)), _j(_uniq(refs)),
                 _j(_uniq(cves)), _j(extra), keep_id),
            )
            kept = self._conn.execute(
                "SELECT * FROM findings WHERE id=?", (keep_id,)
            ).fetchone()
            if kept is not None:
                score, band = self._priority_for_finding(dict(kept))
                self._conn.execute(
                    "UPDATE findings SET priority_score=?,priority_band=? WHERE id=?",
                    (score, band, keep_id),
                )
            self._conn.execute(
                f"DELETE FROM findings WHERE id IN ({placeholders})", (*merged_ids,)
            )
            self._conn.commit()

    def list_findings(self, scan_id: str,
                      severity: Optional[str] = None,
                      status: Optional[str] = None,
                      component: Optional[str] = None,
                      search: Optional[str] = None,
                      limit: int = 10000) -> List[dict]:
        sql = "SELECT * FROM findings WHERE scan_id=?"
        args: List[Any] = [scan_id]
        if severity:
            sql += " AND severity=?"
            args.append(severity)
        if status:
            sql += " AND status=?"
            args.append(status)
        if component:
            sql += " AND component LIKE ?"
            args.append(f"%{component}%")
        if search:
            sql += " AND (title LIKE ? OR description LIKE ?)"
            args += [f"%{search}%", f"%{search}%"]
        sql += " ORDER BY priority_score DESC, COALESCE(cvss,-1) DESC, " \
               "title COLLATE NOCASE ASC, created_at ASC, id ASC LIMIT ?"
        args.append(limit)
        with self._lock:
            rows = self._conn.execute(sql, args).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["cwe"] = _d(d.get("cwe"), [])
            d["cve"] = _d(d.get("cve"), [])
            d["references"] = _d(d.get("refs"), [])
            d["evidence"] = _d(d.get("evidence"), [])
            d["source_engines"] = _d(d.get("source_engines"), [])
            d["extra"] = _d(d.get("extra"), {})
            d["verified"] = bool(d["verified"])
            out.append(d)
        return out

    def get_finding(self, scan_id: str, finding_id: str) -> Optional[dict]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM findings WHERE id=? AND scan_id=?", (finding_id, scan_id)
            ).fetchone()
        if row is None:
            return None
        d = dict(row)
        d["cwe"] = _d(d.get("cwe"), [])
        d["cve"] = _d(d.get("cve"), [])
        d["references"] = _d(d.get("refs"), [])
        d["evidence"] = _d(d.get("evidence"), [])
        d["source_engines"] = _d(d.get("source_engines"), [])
        d["extra"] = _d(d.get("extra"), {})
        d["verified"] = bool(d["verified"])
        return d

    def finding_counts(self, scan_id: str) -> Dict[str, int]:
        """Count findings by persisted priority_band, matching the HTML report."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT COALESCE(NULLIF(UPPER(TRIM(priority_band)), ''), 'INFO') band, "
                "COUNT(*) c FROM findings WHERE scan_id=? GROUP BY band",
                (scan_id,),
            ).fetchall()
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0, "total": 0}
        for r in rows:
            band = str(r["band"] or "INFO").strip().lower()
            if band not in ("critical", "high", "medium", "low", "info"):
                band = "info"
            counts[band] += int(r["c"])
            counts["total"] += int(r["c"])
        return counts

    # ------------------------------------------------------ technologies
    def add_technology(self, scan_id: str, t: dict) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO technologies (scan_id,name,version,category,confidence,source,evidence) "
                "VALUES (?,?,?,?,?,?,?)",
                (scan_id, t.get("name"), t.get("version"), t.get("category", "unknown"),
                 t.get("confidence", "medium"), t.get("source", ""), _j(t.get("evidence") or [])),
            )
            self._conn.commit()

    def list_technologies(self, scan_id: str) -> List[dict]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM technologies WHERE scan_id=? ORDER BY id", (scan_id,)
            ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["evidence"] = _d(d.get("evidence"), [])
            out.append(d)
        return out

    # ---------------------------------------------------------- endpoints
    def add_endpoint(self, scan_id: str, e: dict) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO endpoints (scan_id,url,method,status_code,title,content_type,"
                "parameters,engine,extra) VALUES (?,?,?,?,?,?,?,?,?)",
                (scan_id, e.get("url"), e.get("method", "GET"), e.get("status_code"),
                 e.get("title"), e.get("content_type"), _j(e.get("parameters") or []),
                 e.get("engine", ""), _j(e.get("extra") or {})),
            )
            self._conn.commit()

    def list_endpoints(self, scan_id: str, is_wp: Optional[bool] = None) -> List[dict]:
        sql = "SELECT * FROM endpoints WHERE scan_id=?"
        args: List[Any] = [scan_id]
        if is_wp is not None:
            sql += " AND extra LIKE ?"
            args.append("%\"is_wp\": true%" if is_wp else "%\"is_wp\": false%")
        sql += " ORDER BY id LIMIT 10000"
        with self._lock:
            rows = self._conn.execute(sql, args).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["parameters"] = _d(d.get("parameters"), [])
            d["extra"] = _d(d.get("extra"), {})
            out.append(d)
        return out

    # --------------------------------------------------------------- logs
    def add_log(self, scan_id: str, message: str, level: str = "info",
                engine: Optional[str] = None, ts: Optional[float] = None) -> None:
        ts = ts or _now()
        with self._lock:
            self._conn.execute(
                "INSERT INTO logs (scan_id,engine,level,message,created_at) VALUES (?,?,?,?,?)",
                (scan_id, engine, level, message, ts),
            )
            self._conn.commit()

    def list_logs(self, scan_id: str, limit: int = 1000) -> List[dict]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM logs WHERE scan_id=? ORDER BY id DESC LIMIT ?", (scan_id, limit)
            ).fetchall()
        return [dict(r) for r in reversed(rows)]

    # ---------------------------------------------------------- summary
    def scan_summary(self, scan_id: str) -> dict:
        target = self.get_target(scan_id)
        engines = self.get_engine_results(scan_id)
        counts = self.finding_counts(scan_id)
        techs = self.list_technologies(scan_id)
        endpoints = self.list_endpoints(scan_id)
        scan = self.get_scan(scan_id) or {}
        return {
            "scan_id": scan_id,
            "target": scan.get("target"),
            "profile": scan.get("profile"),
            "status": scan.get("status"),
            "progress": scan.get("progress"),
            "target": target,
            "engines": engines,
            "findings": counts,
            "technologies": techs,
            "endpoints_count": len(endpoints),
            "wp_plugins": [t for t in techs if t["category"] == "plugin"],
            "wp_themes": [t for t in techs if t["category"] == "theme"],
        }

    def close(self) -> None:
        with self._lock:
            self._conn.close()


def _normalize_engine_result(row: dict) -> dict:
    if row.get("engine") != "wpscan":
        return row
    from ..engines.wpscan import normalize_engine_result
    return normalize_engine_result(row)


def _now() -> float:
    import time
    return time.time()


_db_singleton: Optional[Database] = None
_db_lock = threading.Lock()


def get_db() -> Database:
    global _db_singleton
    with _db_lock:
        if _db_singleton is None:
            _db_singleton = Database()
        return _db_singleton

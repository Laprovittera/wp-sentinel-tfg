"""Fail-safe aggregation of passive subdomains and external site scores."""

from __future__ import annotations

import hashlib
import re
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

from ..config import get_config
from ..events import emit
from ..models import Confidence, EngineResult, EngineState, Evidence, Finding, Severity
from .base import BaseEngine, ScanContext
from .sources import available_sources
from .sources.base import SourceOutcome, hostname_in_scope, normalize_hostname
from .sources.liveness import resolve_and_probe
from .sources.schema import SourceRecord
from .sources.subfinder import SubfinderSource

_LEGACY_SUBFINDER_PREFIX = "subfinder: subdomain "
_SUBFINDER_SOURCE_RE = re.compile(r"source:\s*([^)]+)")
_SOURCE_ALIASES = {
    "crtsh": "crt.sh",
    "subdomaincenter": "subdomain-center",
    "anubis": "anubisdb",
    "wayback": "wayback-cdx",
}


class PassiveSourcesEngine(BaseEngine):
    """Aggregate subdomain sources and keep site-score records out of findings.

    Subdomain records follow the Tanda 1 in-scope policy. Site security scores
    are stored only as external reference data in the engine result.
    """

    name = "passive_sources"
    display_name = "Passive sources and external security scores"
    version = "1.0.0"
    description = (
        "Aggregates passive subdomain sources, external site scores, "
        "and harvested-host liveness"
    )
    capabilities = ["recon", "dns_enum", "subdomain_enum"]
    command = None
    requirements = []
    default_timeout = 120
    requires_authorization = False
    install_hint = "Built into WP Sentinel"

    def should_run(self, ctx: ScanContext) -> tuple[bool, str]:
        ok, reason = super().should_run(ctx)
        if not ok:
            return ok, reason
        if not ctx.target.host or ctx.target.is_ip:
            return False, "subdomain sources require a domain target"
        return True, ""

    def run(self, ctx: ScanContext) -> EngineResult:
        result = EngineResult(engine=self.name, scan_id=ctx.scan_id, version=self.version)
        ok, reason = self.should_run(ctx)
        if not ok:
            result.state = EngineState.SKIPPED
            result.summary = reason
            result.finished_at = time.time()
            ctx.db.upsert_engine_result(ctx.scan_id, result)
            emit("engine.skipped", scan_id=ctx.scan_id, engine=self.name, reason=reason)
            return result

        started = time.time()
        result.state = EngineState.RUNNING
        result.started_at = started
        ctx.db.upsert_engine_result(ctx.scan_id, result)
        ctx.log("Collecting passive sources and external site security scores", engine=self.name)
        emit("engine.started", scan_id=ctx.scan_id, engine=self.name,
             version=self.version)
        try:
            outcomes = self._collect_sources(ctx)
            subfinder_source = next(
                (source for source, _ in outcomes if source.name == "subfinder"), None
            )
            records, legacy_by_host = self._records_with_subfinder(
                ctx, subfinder_source.findings if subfinder_source else [])
            errors = skipped = 0
            external_security_scores = []
            external_score_sources = []
            for source, outcome in outcomes:
                if outcome.error:
                    ctx.log(f"{source.name}: {outcome.error}",
                            level="warn" if outcome.skipped else "error",
                            engine=self.name)
                    skipped += int(outcome.skipped)
                    errors += int(not outcome.skipped)
                score_records = [
                    record for record in outcome.records
                    if record.get("type") == "site_security_score"
                ]
                if getattr(source, "record_mode", None) == "site_score":
                    external_security_scores.extend(
                        _security_score_summary(record) for record in score_records
                    )
                    external_score_sources.append({
                        "source": source.name,
                        "status": (
                            "skipped" if outcome.skipped
                            else "error" if outcome.error
                            else "ok" if score_records
                            else "no_data"
                        ),
                        "reason": outcome.error,
                    })
                records.extend(
                    record for record in outcome.records
                    if record.get("type") != "site_security_score"
                )

            groups = self._group_records(ctx.target.host, records)
            liveness = self._check_liveness(list(groups), ctx)
            findings = self._findings_for_groups(
                ctx.scan_id, groups, liveness, legacy_by_host)
            # Reuse existing Subfinder Finding IDs where possible so current
            # Findings/Architecture/Fleet/report consumers keep one row/host.
            self._persist(ctx, findings, [], [])

            result.state = EngineState.PARTIAL if errors else EngineState.COMPLETED
            if ctx.is_cancelled():
                result.state = EngineState.CANCELLED
            result.findings = len(findings)
            result.summary = (
                f"passive sources: {len(groups)} unique subdomain(s), "
                f"{len(outcomes) - skipped - errors} source(s) returned, "
                f"{skipped} skipped, {errors} failed; "
                f"{len(external_security_scores)} external security score(s)"
            )
            result.stats = {
                "subdomains": len(groups), "sources": len(outcomes),
                "sources_skipped": skipped, "sources_failed": errors,
                "alive": sum(1 for item in liveness.values()
                             if item.get("alive") is True),
                "external_security_scores": external_security_scores,
                "external_security_score_sources": external_score_sources,
            }
        except Exception as exc:
            # Contain aggregation errors so optional sources never abort a scan.
            result.state = EngineState.FAILED
            result.error = f"{type(exc).__name__}: {str(exc)[:200]}"
            result.summary = "passive subdomain aggregation failed safely"
            ctx.log(result.error, level="error", engine=self.name)
        result.finished_at = time.time()
        result.duration = result.finished_at - started
        ctx.db.upsert_engine_result(ctx.scan_id, result)
        emit("engine.finished", scan_id=ctx.scan_id, engine=self.name,
             state=result.state.value, findings=result.findings,
             duration=result.duration)
        return result

    @staticmethod
    def _collect_sources(ctx: ScanContext) -> List[tuple[Any, SourceOutcome]]:
        domain = ctx.target.host
        sources = available_sources() + [SubfinderSource()]
        if not sources:
            return []
        outcomes: List[tuple[Any, SourceOutcome]] = []
        with ThreadPoolExecutor(max_workers=min(10, len(sources))) as pool:
            futures = {
                pool.submit(source.collect, ctx if getattr(source, "requires_context", False)
                            else domain): source
                for source in sources
            }
            for future in as_completed(futures):
                source = futures[future]
                try:
                    outcome = future.result()
                except Exception as exc:
                    # Last containment boundary for future source modules.
                    outcome = SourceOutcome(error=f"{type(exc).__name__}: {str(exc)[:200]}")
                outcomes.append((source, outcome))
        return outcomes

    @staticmethod
    def _records_with_subfinder(ctx: ScanContext, findings: List[Finding]
                                ) -> tuple[List[SourceRecord], Dict[str, Finding]]:
        """Adapt the exact parser Findings; retain object identity for legacy consumers."""
        root = normalize_hostname(ctx.target.host)
        out: List[SourceRecord] = []
        legacy: Dict[str, Finding] = {}
        raw_path = Path(get_config().work_dir) / ctx.scan_id / "subfinder.jsonl"
        raw_ref = str(raw_path) if raw_path.exists() else None
        for finding in findings:
            title = finding.title or ""
            if not title.startswith(_LEGACY_SUBFINDER_PREFIX) \
                    or finding.category != "recon":
                continue
            host = normalize_hostname(title[len(_LEGACY_SUBFINDER_PREFIX):])
            if not hostname_in_scope(host, root):
                continue
            legacy[host] = finding
            extra = finding.extra or {}
            stored_records = extra.get("source_records") or []
            if stored_records:
                out.extend(record for record in stored_records if isinstance(record, dict))
                continue
            upstream = []
            evidence_items = [
                evidence.to_dict() if isinstance(evidence, Evidence) else evidence
                for evidence in (finding.evidence or [])
            ]
            for evidence in evidence_items:
                if not isinstance(evidence, dict):
                    continue
                match = _SUBFINDER_SOURCE_RE.search(evidence.get("body_snippet") or "")
                if match:
                    upstream.extend(s.strip() for s in match.group(1).split(",") if s.strip())
                    break
            out.append(SourceRecord(
                source="subfinder", source_tier="green",
                license="commercial use approved by the Tanda 1 source classification",
                requires_key=False,
                key_present=False, domain=root, type="subdomain", value=host,
                first_seen=None, last_seen=None, confidence=0.75,
                metadata={"upstream_sources": sorted(set(upstream))},
                evidence=evidence_items, raw_ref=raw_ref,
                fetched_at=_iso_timestamp(finding.created_at), cache_hit=False,
            ))
        return out, legacy

    @staticmethod
    def _group_records(domain: str, records: List[SourceRecord]) -> Dict[str, dict]:
        root = normalize_hostname(domain)
        groups: Dict[str, dict] = {}
        for record in records:
            if record.get("type") != "subdomain":
                continue
            host = normalize_hostname(record.get("value"))
            if not hostname_in_scope(host, root):
                continue
            group = groups.setdefault(host, {"records": {}, "sources": set()})
            source = str(record.get("source") or "unknown")
            key = (source, record.get("raw_ref"))
            if key not in group["records"]:
                group["records"][key] = dict(record)
            else:
                # Multiple CT certificates from one provider become one source
                # record with the earliest/latest observed timestamps.
                current = group["records"][key]
                first = [x for x in (current.get("first_seen"), record.get("first_seen")) if x]
                last = [x for x in (current.get("last_seen"), record.get("last_seen")) if x]
                current["first_seen"] = min(first) if first else None
                current["last_seen"] = max(last) if last else None
                metadata = current.setdefault("metadata", {})
                metadata["observation_count"] = metadata.get("observation_count", 1) + 1
            group["sources"].add(source)
            for upstream in (record.get("metadata") or {}).get("upstream_sources", []):
                group["sources"].add(_source_alias(upstream))
        return groups

    @staticmethod
    def _check_liveness(hosts: List[str], ctx: ScanContext) -> Dict[str, dict]:
        """Check only harvested hostnames; resolution is the approved Tanda 1 exception."""
        if not hosts:
            return {}
        out: Dict[str, dict] = {}
        with ThreadPoolExecutor(max_workers=min(20, len(hosts))) as pool:
            futures = {pool.submit(resolve_and_probe, host): host for host in hosts}
            for future in as_completed(futures):
                host = futures[future]
                if ctx.is_cancelled():
                    break
                try:
                    out[host] = future.result()
                except Exception as exc:
                    out[host] = {
                        "resolved_ips": [], "alive": None,
                        "http_reachable": None, "http_status": None,
                        "liveness_checked_at": datetime.now(timezone.utc).isoformat(),
                        "liveness_errors": [f"{type(exc).__name__}: {str(exc)[:160]}"],
                    }
        return out

    @staticmethod
    def _findings_for_groups(scan_id: str, groups: Dict[str, dict],
                             liveness: Dict[str, dict], legacy: Dict[str, Finding]
                             ) -> List[Finding]:
        findings: List[Finding] = []
        for host in sorted(groups):
            group = groups[host]
            records = list(group["records"].values())
            sources = sorted(group["sources"])
            live = liveness.get(host) or {
                "resolved_ips": [], "alive": None, "http_reachable": None,
                "http_status": None, "liveness_checked_at": None,
                "liveness_errors": ["liveness check not completed"],
            }
            existing = legacy.get(host)
            if existing:
                # Reuse the exact Finding instance produced by SubfinderEngine.parse.
                finding = existing
            else:
                stable = hashlib.sha256(f"{scan_id}\0{host}".encode()).hexdigest()[:28]
                finding = Finding(
                    id=f"source-{stable}", scan_id=scan_id,
                    title=f"{_LEGACY_SUBFINDER_PREFIX}{host}",
                    description=f"Subdomain {host} discovered by passive sources: "
                                f"{', '.join(sources)}.",
                    severity=Severity.INFO, confidence=Confidence.MEDIUM,
                    status="detected", category="recon", url=f"https://{host}/",
                )
                finding.scan_id = scan_id
                finding.title = f"{_LEGACY_SUBFINDER_PREFIX}{host}"
                finding.category = "recon"
                finding.url = finding.url or f"https://{host}/"
            extra = dict(finding.extra or {})
            extra.update({
                "source_records": records,
                "sources": sources,
                "resolved_ips": live.get("resolved_ips") or [],
                "alive": live.get("alive"),
                "http_reachable": live.get("http_reachable"),
                "http_status": live.get("http_status"),
                "liveness_checked_at": live.get("liveness_checked_at"),
            })
            finding.extra = extra
            raw_refs = sorted({record["raw_ref"] for record in records if record.get("raw_ref")})
            summary_evidence = Evidence(
                type="dns", description="aggregated passive subdomain sources",
                body_snippet=f"{host} (source: {', '.join(sources)})",
                raw={"raw_refs": raw_refs, "resolved_ips": live.get("resolved_ips") or [],
                     "alive": live.get("alive"),
                     "http_reachable": live.get("http_reachable")},
            )
            previous = list(finding.evidence or [])
            previous_dicts = [e.to_dict() if isinstance(e, Evidence) else e
                              for e in previous]
            if summary_evidence.to_dict() not in previous_dicts:
                # Preserve every Evidence instance returned by SubfinderEngine.parse;
                # only prepend the passive-source summary that Tanda 1 already emits.
                finding.evidence = [summary_evidence] + previous
            else:
                finding.evidence = previous
            finding.references = list(dict.fromkeys(
                list(finding.references or []) +
                [e.get("url") for record in records for e in (record.get("evidence") or [])
                 if isinstance(e, dict) and e.get("url")]
            ))
            findings.append(finding)
        return findings


def _source_alias(source: Any) -> str:
    raw = str(source or "").strip()
    return _SOURCE_ALIASES.get(raw.lower(), raw)


def _security_score_summary(record: SourceRecord) -> dict[str, Any]:
    """Persist report-safe provider score data, never raw cache paths/evidence."""
    fields = (
        "source", "source_tier", "license", "domain", "type", "value",
        "first_seen", "last_seen", "confidence", "metadata", "fetched_at", "cache_hit",
    )
    return {key: record.get(key) for key in fields}


def _iso_timestamp(value: Any) -> str:
    try:
        return datetime.fromtimestamp(float(value), timezone.utc).isoformat()
    except (TypeError, ValueError, OSError):
        return datetime.now(timezone.utc).isoformat()

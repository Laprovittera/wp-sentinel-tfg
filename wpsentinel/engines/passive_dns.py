"""Passive DNS history aggregator; uses only remote historical datasets."""

from __future__ import annotations

import hashlib
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Dict, List

from ..events import emit
from ..models import Confidence, EngineResult, EngineState, Evidence, Finding, Severity
from .base import BaseEngine, ScanContext
from .sources.alienvault_otx_pdns import AlienVaultOTXPDNSSource
from .sources.base import SourceOutcome, normalize_hostname
from .sources.circl_pdns import CIRCLPDNSSource
from .sources.dnslytics_pdns import DNSlyticsPDNSSource
from .sources.mnemonic_pdns import MnemonicPDNSSource
from .sources.robtex_pdns import RobtexPDNSSource
from .sources.schema import SourceRecord
from .sources.threatcrowd_pdns import ThreatCrowdPDNSSource
from .sources.threatminer_pdns import ThreatMinerPDNSSource


def available_pdns_sources():
    """Stable list of integrated providers; red-license stubs stay excluded."""
    return [
        MnemonicPDNSSource(),
        ThreatMinerPDNSSource(),
        ThreatCrowdPDNSSource(),
        AlienVaultOTXPDNSSource(),
        CIRCLPDNSSource(),
        DNSlyticsPDNSSource(),
        RobtexPDNSSource(),
    ]


class PassiveDNSEngine(BaseEngine):
    """Aggregate historical A/AAAA observations without resolving the target."""

    name = "passive_dns"
    display_name = "Passive DNS history"
    version = "1.0.0"
    description = "Aggregates passive historical DNS resolutions from providers"
    capabilities = ["recon", "passive_dns"]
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
            return False, "passive DNS history requires a domain target"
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
        ctx.log("Collecting passive DNS history", engine=self.name)
        emit("engine.started", scan_id=ctx.scan_id, engine=self.name,
             version=self.version)
        try:
            outcomes = self._collect_sources(ctx.target.host)
            records: List[SourceRecord] = []
            failed = skipped = 0
            for source, outcome in outcomes:
                if outcome.error:
                    ctx.log(f"{source.name}: {outcome.error}",
                            level="warn" if outcome.skipped else "error",
                            engine=self.name)
                    skipped += int(outcome.skipped)
                    failed += int(not outcome.skipped)
                records.extend(outcome.records)

            groups = self._deduplicate_records(ctx.target.host, records)
            findings = self._findings_for_groups(ctx.scan_id, groups)
            self._persist(ctx, findings, [], [])
            result.state = EngineState.PARTIAL if failed else EngineState.COMPLETED
            if ctx.is_cancelled():
                result.state = EngineState.CANCELLED
            result.findings = len(findings)
            result.summary = (
                f"passive DNS: {len(groups)} unique historical A/AAAA record(s), "
                f"{len(outcomes) - skipped - failed} source(s) completed, "
                f"{skipped} skipped, {failed} failed"
            )
            result.stats = {
                "records": len(groups), "sources": len(outcomes),
                "sources_skipped": skipped, "sources_failed": failed,
                "domains_queried": 1,
            }
        except Exception as exc:
            result.state = EngineState.FAILED
            result.error = f"{type(exc).__name__}: {str(exc)[:200]}"
            result.summary = "passive DNS aggregation failed safely"
            ctx.log(result.error, level="error", engine=self.name)
        result.finished_at = time.time()
        result.duration = result.finished_at - started
        ctx.db.upsert_engine_result(ctx.scan_id, result)
        emit("engine.finished", scan_id=ctx.scan_id, engine=self.name,
             state=result.state.value, findings=result.findings,
             duration=result.duration)
        return result

    @staticmethod
    def _collect_sources(domain: str) -> List[tuple[Any, SourceOutcome]]:
        sources = available_pdns_sources()
        if not sources:
            return []
        outcomes: List[tuple[Any, SourceOutcome]] = []
        with ThreadPoolExecutor(max_workers=min(7, len(sources))) as pool:
            futures = {pool.submit(source.collect, domain): source for source in sources}
            for future in as_completed(futures):
                source = futures[future]
                try:
                    outcome = future.result()
                except Exception as exc:
                    outcome = SourceOutcome(error=f"{type(exc).__name__}: {str(exc)[:200]}")
                outcomes.append((source, outcome))
        return outcomes

    @staticmethod
    def _deduplicate_records(domain: str, records: List[SourceRecord]) -> Dict[tuple, dict]:
        """Merge provider observations by owner/type/IP/interval, retain provenance."""
        root = normalize_hostname(domain)
        groups: Dict[tuple, dict] = {}
        for record in records:
            owner = normalize_hostname(record.get("domain"))
            if not owner or not (owner == root or owner.endswith("." + root)):
                continue
            rrtype = str(record.get("type") or "").upper()
            value = str(record.get("value") or "").strip()
            if rrtype not in ("A", "AAAA") or not value:
                continue
            identity = (owner, rrtype, value, record.get("first_seen"), record.get("last_seen"))
            group = groups.setdefault(identity, {"records": {}, "sources": set()})
            provider = str(record.get("source") or "unknown")
            source_key = (provider, record.get("raw_ref"))
            if source_key not in group["records"]:
                group["records"][source_key] = dict(record)
            else:
                current = group["records"][source_key]
                old_count = (current.get("metadata") or {}).get("count", 1)
                new_count = (record.get("metadata") or {}).get("count", 1)
                try:
                    current.setdefault("metadata", {})["count"] = int(old_count) + int(new_count)
                except (TypeError, ValueError):
                    current.setdefault("metadata", {})["observation_count"] = 2
            group["sources"].add(provider)
        return groups

    @staticmethod
    def _findings_for_groups(scan_id: str, groups: Dict[tuple, dict]) -> List[Finding]:
        findings = []
        for identity, group in sorted(
            groups.items(),
            key=lambda pair: tuple(str(value or "") for value in pair[0]),
        ):
            owner, rrtype, address, first_seen, last_seen = identity
            records = list(group["records"].values())
            sources = sorted(group["sources"])
            identity_text = "\0".join((owner, rrtype, address, first_seen or "", last_seen or ""))
            stable_id = hashlib.sha256(f"{scan_id}\0{identity_text}".encode()).hexdigest()[:28]
            interval = f"{first_seen or 'unknown'} → {last_seen or 'unknown'}"
            refs = sorted({
                evidence["url"]
                for record in records
                for evidence in (record.get("evidence") or [])
                if isinstance(evidence, dict) and evidence.get("url")
            })
            raw_refs = sorted({record["raw_ref"] for record in records if record.get("raw_ref")})
            finding = Finding(
                id=f"pdns-{stable_id}", scan_id=scan_id,
                title=f"passive DNS: {owner} {rrtype} {address} ({interval})",
                description=(f"Passive DNS providers observed {owner} resolving to {address} "
                             f"during {interval}. Sources: {', '.join(sources)}."),
                severity=Severity.INFO, confidence=Confidence.MEDIUM,
                status="detected", category="passive-dns",
                references=refs,
                extra={
                    "domain": owner, "rrtype": rrtype, "value": address,
                    "query_domain": records[0].get("metadata", {}).get("query_domain"),
                    "first_seen": first_seen, "last_seen": last_seen,
                    "sources": sources, "source_records": records,
                    "raw_refs": raw_refs,
                },
            )
            finding.evidence = [Evidence(
                type="dns", description="historical passive DNS resolution",
                body_snippet=f"{owner} {rrtype} {address}; observed {interval}",
                raw={"sources": sources, "raw_refs": raw_refs,
                     "first_seen": first_seen, "last_seen": last_seen},
            )]
            findings.append(finding)
        return findings

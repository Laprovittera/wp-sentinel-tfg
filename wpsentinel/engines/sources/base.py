"""Shared transport, normalization, rate limiting and cache for source modules."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import tempfile
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from ...config import PROJECT_ROOT
from ...net import request
from .schema import SourceRecord, SourceTier

SOURCE_TIMEOUT_SECONDS = 10.0
MAX_SOURCE_BODY_BYTES = 1_500_000
DEFAULT_CACHE_TTL_SECONDS = 24 * 60 * 60

_rate_guard = threading.Lock()
_rate_locks: dict[str, threading.Lock] = {}
_last_request: dict[str, float] = {}
_domain_guard = threading.Lock()
_domain_locks: dict[tuple[str, str], threading.Lock] = {}


@dataclass
class SourceOutcome:
    """Internal fetch status; data records themselves always use SourceRecord."""

    records: list[SourceRecord] = field(default_factory=list)
    skipped: bool = False
    cache_hit: bool = False
    error: Optional[str] = None


class SourceFetchError(RuntimeError):
    pass


class SourceSkip(RuntimeError):
    pass


def normalize_hostname(value: Any) -> str:
    """Canonicalize a provider hostname without inventing or probing names."""
    host = str(value or "").strip().lower().rstrip(".")
    if host.startswith("*."):
        host = host[2:]
    if not host:
        return ""
    try:
        host = host.encode("idna").decode("ascii")
    except (UnicodeError, ValueError):
        return ""
    if len(host) > 253 or any(not part or len(part) > 63 for part in host.split(".")):
        return ""
    if any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", part)
           for part in host.split(".")):
        return ""
    return host


def hostname_in_scope(host: str, domain: str) -> bool:
    return bool(host and domain and host != domain and host.endswith("." + domain))


def _cache_ttl() -> float:
    try:
        return max(0.0, float(os.environ.get(
            "WPS_SOURCES_CACHE_TTL_SECONDS", DEFAULT_CACHE_TTL_SECONDS)))
    except (TypeError, ValueError):
        return float(DEFAULT_CACHE_TTL_SECONDS)


def _cache_root() -> Path:
    configured = os.environ.get("WPS_SOURCES_CACHE_DIR")
    return Path(configured).expanduser() if configured else PROJECT_ROOT / "data" / "source-cache"


def _cache_paths(source: str, domain: str) -> tuple[Path, Path]:
    key = hashlib.sha256(domain.encode("utf-8")).hexdigest()
    directory = _cache_root() / source
    return directory / f"{key}.json", directory / f"{key}.raw"


def _read_cache(source: str, domain: str) -> Optional[dict]:
    ttl = _cache_ttl()
    if ttl <= 0:
        return None
    cache_path, _ = _cache_paths(source, domain)
    try:
        cached = json.loads(cache_path.read_text(encoding="utf-8"))
        if not isinstance(cached, dict) or not isinstance(cached.get("records"), list):
            return None
        if time.time() - float(cached.get("cached_at", 0)) <= ttl:
            return cached
    except (OSError, ValueError, TypeError):
        return None
    return None


def _atomic_json(path: Path, value: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp_name = None
    try:
        with tempfile.NamedTemporaryFile(
            "w", encoding="utf-8", dir=path.parent, delete=False
        ) as fp:
            temp_name = fp.name
            json.dump(value, fp, separators=(",", ":"))
        Path(temp_name).replace(path)
    finally:
        if temp_name and Path(temp_name).exists():
            Path(temp_name).unlink(missing_ok=True)


def _rate_lock(source: str) -> threading.Lock:
    with _rate_guard:
        return _rate_locks.setdefault(source, threading.Lock())


def _domain_lock(source: str, domain: str) -> threading.Lock:
    """Coalesce simultaneous requests for one source/domain cache key."""
    with _domain_guard:
        return _domain_locks.setdefault((source, domain), threading.Lock())


def _wait_source_rate(
    source: str,
    min_interval: float,
    deadline: float,
    rate_key: str | None = None,
) -> None:
    """Respect one provider's rate window without waiting past its 10s budget."""
    key = rate_key or source
    with _rate_lock(key):
        now = time.monotonic()
        last_request = _last_request.get(key)
        wait = (
            max(0.0, min_interval - (now - last_request))
            if last_request is not None
            else 0.0
        )
        if wait >= max(0.0, deadline - now):
            raise SourceSkip("provider rate limit would exceed source timeout")
        if wait:
            time.sleep(wait)
        _last_request[key] = time.monotonic()


class SourceBase:
    """Template for independent source modules.

    Implementations only parse their provider response. HTTP, key gating,
    timeout, TTL cache, raw references and normalized records are shared here.
    """

    name = "source-base"
    source_tier: SourceTier = "green"
    license = "commercial use approved by the Tanda 1 source classification"
    requires_key = False
    key_env: tuple[str, ...] = ()
    enable_env: Optional[str] = None
    min_interval_seconds = 1.0
    default_confidence = 0.75
    record_mode = "subdomain"
    rate_limit_per_domain = False

    def key_values(self) -> dict[str, str]:
        return {name: os.environ[name] for name in self.key_env if os.environ.get(name)}

    def fetch_raw(self, domain: str, keys: dict[str, str], deadline: float
                  ) -> tuple[str, list[dict[str, Any]]]:
        raise NotImplementedError

    def _get_text(self, url: str, *, params: Optional[dict] = None,
                  headers: Optional[dict[str, str]] = None,
                  deadline: float) -> tuple[str, str]:
        return self._request_text(
            url, method="GET", params=params, headers=headers, deadline=deadline,
        )

    def _request_text(
        self,
        url: str,
        *,
        method: str,
        params: Optional[dict] = None,
        data: Optional[dict] = None,
        headers: Optional[dict[str, str]] = None,
        deadline: float,
    ) -> tuple[str, str]:
        """Use the shared safe HTTP transport for any source HTTP method."""
        remaining = min(SOURCE_TIMEOUT_SECONDS, deadline - time.monotonic())
        if remaining <= 0:
            raise SourceFetchError("source timeout")
        response = request(
            url, method=method, params=params, data=data, headers=headers,
            timeout=remaining, max_body=MAX_SOURCE_BODY_BYTES,
        )
        if response.error:
            raise SourceFetchError(response.error)
        if response.status_code is None or not 200 <= response.status_code < 300:
            raise SourceFetchError(f"HTTP {response.status_code or 'no response'}")
        return response.body, response.final_url

    def _records(self, domain: str, items: list[dict[str, Any]],
                 raw_ref: str, fetched_at: str, key_present: bool) -> list[SourceRecord]:
        if self.record_mode == "passive_dns":
            return _passive_dns_records(
                self, domain, items, raw_ref, fetched_at, key_present
            )
        if self.record_mode == "site_score":
            return _site_score_records(
                self, domain, items, raw_ref, fetched_at, key_present
            )
        normalized = []
        for item in items:
            host = normalize_hostname(item.get("host") or item.get("hostname") or
                                      item.get("domain") or item.get("value"))
            if not hostname_in_scope(host, domain):
                continue
            confidence = item.get("confidence", self.default_confidence)
            try:
                confidence = min(1.0, max(0.0, float(confidence)))
            except (AttributeError, TypeError, ValueError):
                confidence = self.default_confidence
            evidence = item.get("evidence") or []
            if not isinstance(evidence, list):
                evidence = [evidence]
            metadata = item.get("metadata") or {}
            if not isinstance(metadata, dict):
                metadata = {"provider_metadata": str(metadata)}
            normalized.append(SourceRecord(
                source=self.name,
                source_tier=self.source_tier,
                license=self.license,
                requires_key=self.requires_key,
                key_present=key_present,
                domain=domain,
                type="subdomain",
                value=host,
                first_seen=_date_value(item.get("first_seen")),
                last_seen=_date_value(item.get("last_seen")),
                confidence=confidence,
                metadata=metadata,
                evidence=evidence,
                raw_ref=raw_ref,
                fetched_at=fetched_at,
                cache_hit=False,
            ))
        return normalized

    def collect(self, domain: str) -> SourceOutcome:
        domain = normalize_hostname(domain)
        if not domain:
            return SourceOutcome(skipped=True, error="invalid domain")
        keys = self.key_values()
        key_present = bool(self.key_env) and all(name in keys for name in self.key_env)
        if self.requires_key and not key_present:
            return SourceOutcome(skipped=True,
                                 error=f"missing key env: {', '.join(self.key_env)}")
        if self.enable_env and os.environ.get(self.enable_env, "").strip().lower() \
                not in ("1", "true", "yes", "on"):
            return SourceOutcome(skipped=True, error=f"disabled; set {self.enable_env}=1")

        with _domain_lock(self.name, domain):
            return self._collect_cached(domain, keys, key_present)

    def _collect_cached(self, domain: str, keys: dict[str, str],
                        key_present: bool) -> SourceOutcome:
        cached = _read_cache(self.name, domain)
        if cached is not None:
            try:
                records = []
                for record in cached.get("records", []):
                    if not isinstance(record, dict):
                        raise ValueError("invalid cached source record")
                    copy = dict(record)
                    copy.setdefault("license", self.license)
                    copy["cache_hit"] = True
                    records.append(SourceRecord(**copy))
                return SourceOutcome(records=records, cache_hit=True)
            except (TypeError, ValueError):
                # A partial/corrupt cache is a miss; source failure must not
                # escape or prevent a fresh, bounded fetch.
                pass

        deadline = time.monotonic() + SOURCE_TIMEOUT_SECONDS
        try:
            rate_key = (
                f"{self.name}:{domain}" if self.rate_limit_per_domain else self.name
            )
            _wait_source_rate(
                self.name, self.min_interval_seconds, deadline, rate_key
            )
            raw_body, items = self.fetch_raw(domain, keys, deadline)
            if time.monotonic() > deadline:
                raise SourceFetchError("source timeout")
            fetched_at = datetime.now(timezone.utc).isoformat()
            cache_path, raw_path = _cache_paths(self.name, domain)
            raw_path.parent.mkdir(parents=True, exist_ok=True)
            raw_path.write_text(raw_body[:MAX_SOURCE_BODY_BYTES], encoding="utf-8")
            raw_ref = str(raw_path)
            records = self._records(domain, items, raw_ref, fetched_at, key_present)
            if _cache_ttl() > 0:
                _atomic_json(cache_path, {
                    "cached_at": time.time(), "fetched_at": fetched_at,
                    "raw_ref": raw_ref, "records": records,
                })
            return SourceOutcome(records=records)
        except SourceSkip as exc:
            return SourceOutcome(skipped=True, error=str(exc))
        except Exception as exc:
            # Fail-safe is per-source: the aggregator can continue with others.
            return SourceOutcome(error=f"{type(exc).__name__}: {str(exc)[:200]}")


def _date_value(value: Any) -> Optional[str]:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def _site_score_records(
    source: SourceBase,
    domain: str,
    items: list[dict[str, Any]],
    raw_ref: str,
    fetched_at: str,
    key_present: bool,
) -> list[SourceRecord]:
    """Normalize scores for the queried site without subdomain scope filtering."""
    normalized: list[SourceRecord] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        score = item.get("score")
        grade = item.get("grade")
        value = item.get("value") or grade
        if value is None and score is not None:
            value = str(score)
        if value is None or not str(value).strip():
            continue
        metadata = item.get("metadata") or {}
        if not isinstance(metadata, dict):
            metadata = {"provider_metadata": str(metadata)}
        metadata = dict(metadata)
        for key in (
            "grade", "score", "metric", "status", "scanned_at", "algorithm_version",
            "tests_passed", "tests_failed", "tests_quantity", "test_id", "details_url",
        ):
            if key in item:
                metadata.setdefault(key, item[key])
        evidence = item.get("evidence") or []
        if not isinstance(evidence, list):
            evidence = [evidence]
        confidence = item.get("confidence", source.default_confidence)
        try:
            confidence = min(1.0, max(0.0, float(confidence)))
        except (TypeError, ValueError):
            confidence = source.default_confidence
        normalized.append(SourceRecord(
            source=source.name,
            source_tier=source.source_tier,
            license=source.license,
            requires_key=source.requires_key,
            key_present=key_present,
            domain=domain,
            type="site_security_score",
            value=str(value).strip(),
            first_seen=None,
            last_seen=_date_value(item.get("scanned_at")),
            confidence=confidence,
            metadata=metadata,
            evidence=evidence,
            raw_ref=raw_ref,
            fetched_at=fetched_at,
            cache_hit=False,
        ))
    return normalized


def _pdns_date(value: Any) -> Optional[str]:
    """Normalize PDNS epoch seconds/milliseconds and ISO-like timestamps."""
    if value is None or value == "":
        return None
    try:
        numeric = float(value)
        if numeric > 100_000_000_000:
            numeric /= 1000.0
        return datetime.fromtimestamp(numeric, timezone.utc).isoformat()
    except (TypeError, ValueError, OverflowError, OSError):
        pass
    text = str(value).strip()
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc).isoformat()
    except (TypeError, ValueError, OverflowError):
        return text or None


def _passive_dns_records(source: SourceBase, query_domain: str,
                         items: list[dict[str, Any]], raw_ref: str,
                         fetched_at: str, key_present: bool) -> list[SourceRecord]:
    """Map historical A/AAAA observations into the existing SourceRecord.

    ``domain`` is the RRNAME/owner, ``type`` is A or AAAA, and ``value`` is
    the observed IP (RDATA). The queried zone and any point-in-time resolution
    date are retained in metadata; first/last timestamps represent intervals.
    """
    normalized_query = normalize_hostname(query_domain)
    output: list[SourceRecord] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        rrname = normalize_hostname(item.get("rrname") or item.get("hostname") or
                                    item.get("domain") or normalized_query)
        if not rrname or not (
            rrname == normalized_query or hostname_in_scope(rrname, normalized_query)
        ):
            continue
        rrtype = str(item.get("rrtype") or item.get("record_type") or
                     item.get("type") or "").strip().upper()
        value = str(item.get("rdata") or item.get("ip") or item.get("address") or
                    item.get("answer") or "").strip()
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            continue
        if not rrtype:
            rrtype = "A" if address.version == 4 else "AAAA"
        if rrtype not in ("A", "AAAA"):
            continue
        if (rrtype == "A" and address.version != 4) or \
                (rrtype == "AAAA" and address.version != 6):
            continue

        first_seen = _pdns_date(item.get("first_seen") or item.get("time_first"))
        last_seen = _pdns_date(item.get("last_seen") or item.get("time_last"))
        point_date = _pdns_date(item.get("resolution_date") or item.get("observed_at"))
        if point_date and not first_seen and not last_seen:
            last_seen = point_date
        metadata = item.get("metadata") or {}
        if not isinstance(metadata, dict):
            metadata = {"provider_metadata": str(metadata)}
        metadata = dict(metadata)
        metadata.update({"query_domain": normalized_query,
                         "rrname": rrname, "rrtype": rrtype})
        if point_date:
            metadata["resolution_date"] = point_date
        count = item.get("count")
        if count is not None:
            metadata["count"] = count
        evidence = item.get("evidence") or []
        if not isinstance(evidence, list):
            evidence = [evidence]
        confidence = item.get("confidence", source.default_confidence)
        try:
            confidence = min(1.0, max(0.0, float(confidence)))
        except (TypeError, ValueError):
            confidence = source.default_confidence
        output.append(SourceRecord(
            source=source.name,
            source_tier=source.source_tier,
            license=source.license,
            requires_key=source.requires_key,
            key_present=key_present,
            domain=rrname,
            type=rrtype,
            value=str(address),
            first_seen=first_seen,
            last_seen=last_seen,
            confidence=confidence,
            metadata=metadata,
            evidence=evidence,
            raw_ref=raw_ref,
            fetched_at=fetched_at,
            cache_hit=False,
        ))
    return output

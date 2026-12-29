"""Canonical data models used across the whole framework.

All engines, parsers, intelligence sources and the reporting layer convert
their results into these shared models. Nothing downstream depends on a
specific tool's output format.
"""

from __future__ import annotations

import enum
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


def new_id(prefix: str = "") -> str:
    return f"{prefix}{uuid.uuid4().hex}" if prefix else uuid.uuid4().hex


def now() -> float:
    return time.time()


_STATUS_LEGACY = {"confirmed": "verified", "certain": "verified", "verified": "verified"}


class Severity(str, enum.Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @classmethod
    def from_value(cls, v: Any) -> "Severity":
        if isinstance(v, Severity):
            return v
        s = str(v or "").lower().strip()
        mapping = {
            "info": cls.INFO, "informational": cls.INFO,
            "low": cls.LOW, "medium": cls.MEDIUM, "moderate": cls.MEDIUM,
            "high": cls.HIGH, "critical": cls.CRITICAL,
        }
        mapping.update({
            "negligible": cls.INFO, "none": cls.INFO, "unknown": cls.INFO,
            "0": cls.INFO, "1": cls.LOW, "2": cls.LOW, "3": cls.LOW,
            "4": cls.MEDIUM, "5": cls.MEDIUM, "6": cls.MEDIUM,
            "7": cls.HIGH, "8": cls.HIGH, "9": cls.CRITICAL, "10": cls.CRITICAL,
        })
        if s in mapping:
            return mapping[s]
        return cls.INFO

    @property
    def rank(self) -> int:
        return {
            Severity.INFO: 0, Severity.LOW: 1, Severity.MEDIUM: 2,
            Severity.HIGH: 3, Severity.CRITICAL: 4,
        }[self]

    def __ge__(self, other: "Severity") -> bool:
        return self.rank >= other.rank


class Confidence(str, enum.Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CONFIRMED = "confirmed"

    @classmethod
    def from_value(cls, v: Any) -> "Confidence":
        if isinstance(v, Confidence):
            return v
        s = str(v or "").lower().strip()
        if s in ("confirmed", "certain", "verified"):
            return cls.CONFIRMED
        if s in ("high", "strong", "firm"):
            return cls.HIGH
        if s in ("medium", "moderate", "fair"):
            return cls.MEDIUM
        return cls.LOW

    @property
    def rank(self) -> int:
        return {
            Confidence.LOW: 0, Confidence.MEDIUM: 1,
            Confidence.HIGH: 2, Confidence.CONFIRMED: 3,
        }[self]

    def __ge__(self, other: "Confidence") -> bool:
        return self.rank >= other.rank


class FindingStatus(str, enum.Enum):
    """Evidence ladder: detected -> suspected -> likely -> verified -> exploitable.

    - DETECTED:    a raw signal was observed (e.g. a version banner, an
                   exposed file that merely exists).
    - SUSPECTED:   a vulnerability is plausible based on a fingerprint
                   (e.g. a version-based CVE match) but was not proven.
                   Version matches alone NEVER go beyond this.
    - LIKELY:      several independent intelligence sources agree on the
                   same issue, or strong fingerprint + corroborating
                   observations, but no direct verification was performed.
    - VERIFIED:    positively verified with concrete evidence (payload
                   response, exploit check, REST response leaking data...).
                   Never assigned purely from a version match.
    - EXPLOITABLE: verified AND a working exploit path was demonstrated.
    """

    DETECTED = "detected"
    SUSPECTED = "suspected"
    LIKELY = "likely"
    VERIFIED = "verified"
    EXPLOITABLE = "exploitable"

    @classmethod
    def from_value(cls, v: Any) -> "FindingStatus":
        if isinstance(v, FindingStatus):
            return v
        s = str(v or "").lower().strip()
        s = _STATUS_LEGACY.get(s, s)
        for member in cls:
            if member.value == s:
                return member
        return cls.DETECTED


    @property
    def rank(self) -> int:
        return {
            FindingStatus.DETECTED: 0, FindingStatus.SUSPECTED: 1,
            FindingStatus.LIKELY: 2, FindingStatus.VERIFIED: 3,
            FindingStatus.EXPLOITABLE: 4,
        }[self]

    def __ge__(self, other: "FindingStatus") -> bool:
        return self.rank >= other.rank


class ProviderState(str, enum.Enum):
    """Vulnerability intelligence provider lifecycle states."""

    ENABLED = "enabled"
    DISABLED = "disabled"
    CONFIGURED = "configured"
    UNAVAILABLE = "unavailable"
    RATE_LIMITED = "rate_limited"

    @classmethod
    def from_value(cls, v: Any) -> "ProviderState":
        if isinstance(v, ProviderState):
            return v
        s = str(v or "").lower().strip()
        for member in cls:
            if member.value == s:
                return member
        return cls.UNAVAILABLE


@dataclass
class Evidence:
    type: str = "snippet"  # snippet|http|header|body|command|log|file
    description: str = ""
    request: Optional[str] = None
    response: Optional[str] = None
    status_code: Optional[int] = None
    headers: Optional[Dict[str, str]] = None
    body_snippet: Optional[str] = None
    raw: Any = None

    def to_dict(self) -> Dict[str, Any]:
        d = {
            "type": self.type,
            "description": self.description,
            "request": self.request,
            "response": self.response,
            "status_code": self.status_code,
            "headers": self.headers,
            "body_snippet": self.body_snippet,
        }
        if self.raw is not None:
            d["raw"] = self.raw
        return {k: v for k, v in d.items() if v is not None}

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "Evidence":
        return cls(**{k: v for k, v in d.items() if k in cls.__dataclass_fields__})


@dataclass
class Finding:
    id: str = field(default_factory=new_id)
    scan_id: str = ""
    title: str = ""
    description: str = ""
    severity: Severity = Severity.INFO
    confidence: Confidence = Confidence.LOW
    status: FindingStatus = FindingStatus.DETECTED
    category: str = "general"
    cwe: List[str] = field(default_factory=list)
    cve: List[str] = field(default_factory=list)
    url: Optional[str] = None
    method: Optional[str] = None
    parameter: Optional[str] = None
    component: Optional[str] = None
    component_type: Optional[str] = None
    installed_version: Optional[str] = None
    affected_versions: Optional[str] = None
    fixed_version: Optional[str] = None
    cvss: Optional[float] = None
    impact: Optional[str] = None
    remediation: Optional[str] = None
    references: List[str] = field(default_factory=list)
    evidence: List[Evidence] = field(default_factory=list)
    source_engines: List[str] = field(default_factory=list)
    verified: bool = False
    extra: Dict[str, Any] = field(default_factory=dict)
    created_at: float = field(default_factory=now)

    def __post_init__(self) -> None:
        self.severity = Severity.from_value(self.severity)
        self.confidence = Confidence.from_value(self.confidence)
        self.status = FindingStatus.from_value(self.status)

    def add_evidence(self, ev: Evidence) -> "Finding":
        self.evidence.append(ev)
        return self

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "scan_id": self.scan_id,
            "title": self.title,
            "description": self.description,
            "severity": self.severity.value,
            "confidence": self.confidence.value,
            "status": self.status.value,
            "category": self.category,
            "cwe": self.cwe,
            "cve": self.cve,
            "url": self.url,
            "method": self.method,
            "parameter": self.parameter,
            "component": self.component,
            "component_type": self.component_type,
            "installed_version": self.installed_version,
            "affected_versions": self.affected_versions,
            "fixed_version": self.fixed_version,
            "cvss": self.cvss,
            "impact": self.impact,
            "remediation": self.remediation,
            "references": self.references,
            "evidence": [e.to_dict() if isinstance(e, Evidence) else e for e in self.evidence],
            "source_engines": self.source_engines,
            "verified": self.verified,
            "extra": self.extra,
            "created_at": self.created_at,
        }

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "Finding":
        f = cls(**{k: v for k, v in d.items() if k != "evidence"})
        f.severity = Severity.from_value(d.get("severity", "info"))
        f.confidence = Confidence.from_value(d.get("confidence", "low"))
        f.status = FindingStatus.from_value(d.get("status", "detected"))
        f.evidence = [Evidence.from_dict(e) for e in d.get("evidence", [])]
        return f


@dataclass
class Technology:
    name: str
    version: Optional[str] = None
    category: str = "unknown"  # wordpress|plugin|theme|server|framework|...
    confidence: Confidence = Confidence.MEDIUM
    source: str = ""
    evidence: List[Evidence] = field(default_factory=list)

    def __post_init__(self) -> None:
        if not isinstance(self.confidence, Confidence):
            self.confidence = Confidence.from_value(self.confidence)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "category": self.category,
            "confidence": self.confidence.value,
            "source": self.source,
            "evidence": [e.to_dict() for e in self.evidence],
        }


@dataclass
class Endpoint:
    url: str
    method: str = "GET"
    status_code: Optional[int] = None
    title: Optional[str] = None
    content_type: Optional[str] = None
    parameters: List[str] = field(default_factory=list)
    engine: str = ""
    extra: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "url": self.url,
            "method": self.method,
            "status_code": self.status_code,
            "title": self.title,
            "content_type": self.content_type,
            "parameters": self.parameters,
            "engine": self.engine,
            "extra": self.extra,
        }


class EngineState(str, enum.Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    SKIPPED = "skipped"
    NOT_INSTALLED = "not_installed"
    CANCELLED = "cancelled"
    PARTIAL = "partial"


@dataclass
class EngineResult:
    engine: str
    scan_id: str = ""
    state: EngineState = EngineState.PENDING
    version: Optional[str] = None
    started_at: Optional[float] = None
    finished_at: Optional[float] = None
    duration: Optional[float] = None
    exit_code: Optional[int] = None
    command: Optional[str] = None
    output_file: Optional[str] = None
    error: Optional[str] = None
    summary: str = ""
    stats: Dict[str, Any] = field(default_factory=dict)
    findings: int = 0
    technologies: int = 0
    endpoints: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "engine": self.engine,
            "scan_id": self.scan_id,
            "state": self.state.value,
            "version": self.version,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "duration": self.duration,
            "exit_code": self.exit_code,
            "command": self.command,
            "output_file": self.output_file,
            "error": self.error,
            "summary": self.summary,
            "stats": self.stats,
            "findings": self.findings,
            "technologies": self.technologies,
            "endpoints": self.endpoints,
        }


class ScanState(str, enum.Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"
    ABORTED = "aborted"

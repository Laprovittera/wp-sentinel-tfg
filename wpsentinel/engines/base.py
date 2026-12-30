"""Engine abstraction.

Every tool is a plugin with a name, version, capabilities, command,
parameters, requirements, timeout, parser and a normalizer. The core never
imports a concrete engine; it only talks to this interface through the
registry. A missing tool is reported as NOT INSTALLED, never simulated.
"""

from __future__ import annotations

import abc
import os
import re
import shutil
import subprocess
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from ..config import get_config
from ..events import emit
from ..models import (
    Endpoint, EngineResult, EngineState, Evidence, Finding,
    Severity, Technology,
)
from ..target import Target


class ScanContext:
    """Per-scan context handed to every engine."""

    def __init__(self, scan_id: str, target: Target, profile: str,
                 scan_config: dict, cancel_event: threading.Event,
                 db: Any, engine_outputs: Dict[str, Path],
                 fingerprint: Optional[dict] = None):
        self.scan_id = scan_id
        self.target = target
        self.profile = profile
        self.scan_config = scan_config
        self.cancel_event = cancel_event
        self.db = db
        self.engine_outputs = engine_outputs
        self.fingerprint = fingerprint or target.fingerprint or {}

    def is_cancelled(self) -> bool:
        return self.cancel_event.is_set()

    def log(self, message: str, level: str = "info", engine: Optional[str] = None) -> None:
        try:
            self.db.add_log(self.scan_id, message, level=level, engine=engine)
        except Exception:
            pass
        emit("log.created", scan_id=self.scan_id, engine=engine, level=level, message=message)

    def emit(self, event_type: str, **payload: Any) -> None:
        payload.setdefault("scan_id", self.scan_id)
        emit(event_type, **payload)


@dataclass
class ParsedResult:
    findings: List[Finding] = field(default_factory=list)
    technologies: List[Technology] = field(default_factory=list)
    endpoints: List[Endpoint] = field(default_factory=list)
    summary: str = ""
    stats: Dict[str, Any] = field(default_factory=dict)
    extra: Dict[str, Any] = field(default_factory=dict)


class EngineError(Exception):
    pass


class NotInstalledError(EngineError):
    pass


class BaseEngine(abc.ABC):
    name: str = "base"
    # Fail closed. Only engines that are explicitly passive/OSINT may opt out.
    requires_authorization: bool = True
    version: str = "0.0.0"
    display_name: str = "Base"
    description: str = ""
    capabilities: List[str] = []
    command: Optional[str] = None          # binary name on PATH
    binary_paths: List[str] = []           # absolute candidate paths checked before PATH
    requirements: List[str] = []
    default_timeout: int = 120
    supported_profiles: List[str] = ["quick", "normal", "deep", "custom"]
    install_hint: str = ""
    emits_findings: bool = True
    # exit codes treated as a completed scan (tools signal "vulnerabilities
    # found" with non-zero exits that are NOT failures)
    success_exit_codes: Tuple[int, ...] = (0, None)

    def __init__(self) -> None:
        self._bin: Optional[str] = None
        self._checked: Optional[bool] = None

    # ----------------------------------------------------------- install
    def find_binary(self) -> Optional[str]:
        if self.command is None:
            return "builtin"
        if self._checked is None:
            self._bin = None
            for p in self.binary_paths:
                if os.path.isfile(p) and os.access(p, os.X_OK):
                    self._bin = p
                    break
            if self._bin is None:
                self._bin = shutil.which(self.command)
            self._checked = True
        return self._bin

    def is_installed(self) -> bool:
        return self.find_binary() is not None

    def version_string(self) -> Optional[str]:
        if not self.is_installed():
            return None
        bin_ = self.find_binary()
        try:
            cmd = self.version_command()
            if bin_ and cmd and cmd[0] == (self.command or ""):
                cmd = [bin_] + cmd[1:]
            p = subprocess.run(
                cmd, capture_output=True, text=True, timeout=15
            )
            return self._parse_version(p.stdout + "\n" + p.stderr)
        except Exception:
            return None

    def version_command(self) -> List[str]:
        return [self.command or "", "--version"]  # type: ignore[list-item]

    def _parse_version(self, output: str) -> Optional[str]:
        m = re.search(r"(?:version\s*[:=]\s*)?v?\d+(?:\.\d+)+(?:[-+][A-Za-z0-9.-]+)?",
                      output, re.IGNORECASE)
        if m:
            return m.group(0)
        for line in output.strip().splitlines():
            if re.search(r"\b(fatal|error|could not|cannot)\b", line, re.IGNORECASE):
                continue
            if line.strip():
                return line.strip()[:120]
        return None

    # ------------------------------------------------------------- build
    def build_command(self, ctx: ScanContext) -> Optional[List[str]]:
        """Return argv for the tool, or None if the engine should skip."""
        return None

    def should_run(self, ctx: ScanContext) -> Tuple[bool, str]:
        if not self.is_installed():
            return False, "tool not installed"
        if ctx.is_cancelled():
            return False, "scan cancelled"
        if self.profile_allowed(ctx):
            return True, ""
        return False, f"not part of profile {ctx.profile}"

    def profile_allowed(self, ctx: ScanContext) -> bool:
        return ctx.profile in self.supported_profiles or ctx.profile == "custom"

    # -------------------------------------------------------------- parse
    def parse(self, stdout: str, stderr: str, ctx: ScanContext) -> ParsedResult:
        """Parse raw tool output into normalized models."""
        return ParsedResult()

    # --------------------------------------------------------------- run
    def run(self, ctx: ScanContext) -> EngineResult:
        from .process import run_process

        result = EngineResult(engine=self.name, scan_id=ctx.scan_id, version=self.version_string())
        ok, reason = self.should_run(ctx)
        if not ok:
            if "not installed" in reason:
                result.state = EngineState.NOT_INSTALLED
                result.summary = f"NOT INSTALLED - {self.install_hint or 'install this tool'}"
                emit("engine.not_installed", scan_id=ctx.scan_id, engine=self.name,
                     hint=self.install_hint)
            else:
                result.state = EngineState.SKIPPED
                result.summary = reason
                emit("engine.skipped", scan_id=ctx.scan_id, engine=self.name, reason=reason)
            ctx.db.upsert_engine_result(ctx.scan_id, result)
            return result

        args = self.build_command(ctx)
        if args:
            bin_ = self.find_binary()
            if bin_ and args[0] == (self.command or ""):
                args = [bin_] + args[1:]
        if args is None:
            result.state = EngineState.SKIPPED
            result.summary = "no-op for this target"
            ctx.db.upsert_engine_result(ctx.scan_id, result)
            return result

        result.state = EngineState.RUNNING
        result.command = " ".join(_shell_quote(a) for a in args)
        result.started_at = ctx.engine_outputs.get("_started", 0.0) or 0.0
        result.started_at = None  # filled below with a real timestamp
        import time
        result.started_at = time.time()
        ctx.db.upsert_engine_result(ctx.scan_id, result)
        ctx.log(f"Starting {self.name}", engine=self.name)
        emit("engine.started", scan_id=ctx.scan_id, engine=self.name,
             command=result.command, version=result.version)

        def log_line(line: str) -> None:
            ctx.log(line, engine=self.name)

        output_dir = Path(get_config().work_dir) / ctx.scan_id
        output_dir.mkdir(parents=True, exist_ok=True)
        try:
            proc = run_process(
                args,
                timeout=self.default_timeout,
                cancel_event=ctx.cancel_event,
                output_dir=output_dir,
                output_name=self.name,
                env=self.build_env(ctx),
                log_line=log_line,
            )
        except FileNotFoundError:
            result.state = EngineState.NOT_INSTALLED
            result.summary = "NOT INSTALLED - binary missing on PATH"
            result.error = "binary not found"
            ctx.db.upsert_engine_result(ctx.scan_id, result)
            return result
        except Exception as e:
            result.state = EngineState.FAILED
            result.error = str(e)
            result.summary = f"failed to launch: {e}"
            ctx.db.upsert_engine_result(ctx.scan_id, result)
            ctx.log(f"{self.name} error: {e}", level="error", engine=self.name)
            emit("engine.failed", scan_id=ctx.scan_id, engine=self.name, error=str(e))
            return result

        result.output_file = str(proc.output_file) if proc.output_file else None
        result.duration = proc.duration
        result.exit_code = proc.exit_code

        stdout_text = _read_stdout(proc.output_file)
        parsed: Optional[ParsedResult] = None
        try:
            parsed = self.parse(stdout_text, proc.stderr, ctx)
        except Exception as e:
            ctx.log(f"{self.name} parser error: {e}", level="error", engine=self.name)
            result.error = f"parser error: {e}"

        findings: List[Finding] = []
        techs: List[Technology] = []
        endpoints: List[Endpoint] = []
        parsed_state: Optional[str] = None
        parsed_error: Optional[str] = None
        if parsed is not None:
            findings = parsed.findings
            techs = parsed.technologies
            endpoints = parsed.endpoints
            result.summary = parsed.summary
            result.stats = parsed.stats
            if isinstance(parsed.extra, dict):
                state_value = parsed.extra.get("state") or parsed.extra.get("engine_state")
                if state_value in ("failed", "partial"):
                    parsed_state = str(state_value)
                if parsed.extra.get("error"):
                    parsed_error = str(parsed.extra.get("error"))

        if proc.cancelled:
            result.state = EngineState.CANCELLED
            result.summary = (result.summary or "") + " (cancelled)"
        elif proc.timed_out:
            result.state = EngineState.FAILED
            result.summary = (result.summary or "") + " (timed out)"
            result.error = "engine timeout"
        elif parsed_state:
            result.state = EngineState(parsed_state)
            if parsed_error:
                result.error = parsed_error
        elif proc.exit_code not in self.success_exit_codes:
            result.state = EngineState.FAILED
            result.error = f"exit code {proc.exit_code}"
            result.summary = (result.summary or "") + f" (exit {proc.exit_code})"
        else:
            result.state = EngineState.COMPLETED

        result.findings = len(findings)
        result.technologies = len(techs)
        result.endpoints = len(endpoints)
        result.finished_at = result.started_at + (proc.duration or 0.0)

        self._persist(ctx, findings, techs, endpoints)
        ctx.db.upsert_engine_result(ctx.scan_id, result)
        ctx.log(
            f"{self.name} finished: {result.state.value} "
            f"({result.findings} findings, {result.technologies} techs, "
            f"{result.endpoints} endpoints) in {proc.duration:.1f}s",
            engine=self.name,
        )
        emit("engine.finished", scan_id=ctx.scan_id, engine=self.name, state=result.state.value,
             findings=result.findings, endpoints=result.endpoints, duration=proc.duration,
             summary=result.summary, error=result.error)
        return result

    def build_env(self, ctx: ScanContext) -> Optional[Dict[str, str]]:
        return None

    def _persist(self, ctx: ScanContext, findings: List[Finding],
                 techs: List[Technology], endpoints: List[Endpoint]) -> None:
        for f in findings:
            f.scan_id = ctx.scan_id
            if self.name not in f.source_engines:
                f.source_engines.append(self.name)
            persisted = ctx.db.add_finding(ctx.scan_id, f.to_dict())
            emit("finding.created", scan_id=ctx.scan_id, finding=persisted)
        for t in techs:
            t.source = t.source or self.name
            d = t.to_dict()
            ctx.db.add_technology(ctx.scan_id, d)
            emit("technology.created", scan_id=ctx.scan_id, technology=d)
        for e in endpoints:
            e.engine = e.engine or self.name
            d = e.to_dict()
            ctx.db.add_endpoint(ctx.scan_id, d)
            emit("endpoint.created", scan_id=ctx.scan_id, endpoint=d)


def _shell_quote(arg: str) -> str:
    if arg and all(c.isalnum() or c in ":/._-=@" for c in arg):
        return arg
    return "'" + arg.replace("'", "'\\''") + "'"


def _read_stdout(path: Optional[Path]) -> str:
    if not path or not Path(path).exists():
        return ""
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace")
    except Exception:
        return ""


def make_finding(title: str, severity: str = "info", confidence: str = "low",
                 **kw: Any) -> Finding:
    f = Finding(
        title=title,
        severity=Severity.from_value(severity),
        confidence=__import__("wpsentinel.models", fromlist=["Confidence"]).Confidence.from_value(confidence),
        **kw,
    )
    return f

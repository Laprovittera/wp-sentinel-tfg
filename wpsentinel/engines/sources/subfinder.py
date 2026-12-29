"""Subfinder wrapper invoked as one passive source inside the aggregator.

The existing SubfinderEngine command and parser remain the single source of
truth. The original Finding objects produced by ``parse`` are exposed to the
aggregator and enriched in place; this adapter never rebuilds them.
"""

from __future__ import annotations

from typing import List

from ...models import EngineState, Finding
from ..base import ScanContext
from ..subfinder import SubfinderEngine
from .base import SourceOutcome


class SubfinderSource:
    """Run the legacy Subfinder engine once and retain its parser objects."""

    name = "subfinder"
    source_tier = "green"
    requires_key = False
    requires_context = True

    def __init__(self) -> None:
        self.findings: List[Finding] = []

    def collect(self, ctx: ScanContext) -> SourceOutcome:
        self.findings = []
        excluded = ctx.scan_config.get("excluded") or []
        if "subfinder" in excluded:
            return SourceOutcome(skipped=True, error="excluded by scan configuration")
        if ctx.is_cancelled():
            return SourceOutcome(skipped=True, error="scan cancelled")

        try:
            engine = SubfinderEngine()
            result = engine.run(ctx)
            # These are the exact Finding instances returned by SubfinderEngine.parse
            # and persisted by BaseEngine._persist; do not deserialize/recreate them.
            self.findings = list(getattr(engine, "parsed_findings", []))
        except Exception as exc:
            return SourceOutcome(error=f"{type(exc).__name__}: {str(exc)[:200]}")

        if result.state == EngineState.NOT_INSTALLED:
            return SourceOutcome(skipped=True, error=result.summary or "Subfinder not installed")
        if result.state == EngineState.CANCELLED:
            return SourceOutcome(skipped=True, error="Subfinder cancelled")
        if result.state == EngineState.FAILED or result.error:
            return SourceOutcome(error=result.error or result.summary or "Subfinder failed")
        return SourceOutcome()

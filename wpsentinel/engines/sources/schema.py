"""The one normalized record contract shared by every external source."""

from __future__ import annotations

from typing import Any, Literal, NotRequired, TypedDict

SourceTier = Literal["green", "yellow", "red"]


class SourceRecord(TypedDict):
    """Normalized observation returned by any source module.

    Provider-specific fields belong in ``metadata``; raw response bodies are
    referenced by ``raw_ref`` and are never copied into this dictionary.
    """

    source: str
    source_tier: SourceTier
    license: str
    requires_key: bool
    key_present: bool
    domain: str
    type: str
    value: str
    first_seen: str | None
    last_seen: str | None
    confidence: float | None
    metadata: dict[str, Any]
    evidence: list[dict[str, Any]]
    raw_ref: str | None
    fetched_at: str
    cache_hit: bool
    error: NotRequired[str]

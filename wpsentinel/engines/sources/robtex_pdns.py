"""Robtex forward Passive DNS API (yellow; private key required by this plan)."""

from __future__ import annotations

import json
from urllib.parse import quote

from .base import SourceBase, SourceFetchError


class RobtexPDNSSource(SourceBase):
    name = "robtex-pdns"
    source_tier = "yellow"
    license = "provider terms/rate limits require an API key"
    record_mode = "passive_dns"
    requires_key = True
    key_env = ("WPS_SOURCE_ROBTEX_API_KEY",)
    min_interval_seconds = 1.0
    default_confidence = 0.8

    def fetch_raw(self, domain: str, keys: dict[str, str], deadline: float):
        endpoint = f"https://proapi.robtex.com/pdns/forward/{quote(domain, safe='.-')}"
        api_key = keys[self.key_env[0]]
        try:
            body, _ = self._get_text(
                endpoint, params={"key": api_key},
                headers={"Accept": "application/x-ndjson"}, deadline=deadline,
            )
        except SourceFetchError as exc:
            message = str(exc).replace(api_key, "[redacted]")
            message = message.replace(quote(api_key, safe=""), "[redacted]")
            raise SourceFetchError(message) from exc
        items = []
        for line in body.splitlines():
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except ValueError as exc:
                raise SourceFetchError("Robtex returned invalid NDJSON") from exc
            if not isinstance(row, dict):
                continue
            if row.get("status") == "ratelimited":
                raise SourceFetchError("Robtex rate limit reached")
            items.append({
                "rrname": row.get("rrname") or domain,
                "rrtype": row.get("rrtype"),
                "rdata": row.get("rrdata"),
                "first_seen": row.get("time_first"),
                "last_seen": row.get("time_last"),
                "count": row.get("count"),
                "evidence": [{"url": endpoint, "kind": "passive-dns"}],
            })
        return body, items

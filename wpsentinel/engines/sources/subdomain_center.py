"""Subdomain Center passive API (green)."""

from __future__ import annotations

import json

from .base import SourceBase, SourceFetchError


class SubdomainCenterSource(SourceBase):
    name = "subdomain-center"
    source_tier = "green"
    default_confidence = 0.8

    def fetch_raw(self, domain: str, keys: dict[str, str], deadline: float):
        body, final_url = self._get_text(
            "https://api.subdomain.center/", params={"domain": domain},
            deadline=deadline,
        )
        try:
            payload = json.loads(body)
        except ValueError as exc:
            raise SourceFetchError("Subdomain Center returned invalid JSON") from exc
        values = payload
        if isinstance(payload, dict):
            values = payload.get("subdomains") or payload.get("results") or payload.get("data") or []
        if not isinstance(values, list):
            raise SourceFetchError("Subdomain Center response was not a list")
        items = []
        for item in values:
            if isinstance(item, str):
                items.append({"host": item, "evidence": [{"url": final_url}]})
            elif isinstance(item, dict):
                items.append({
                    "host": item.get("subdomain") or item.get("host") or item.get("domain"),
                    "first_seen": item.get("first_seen"),
                    "last_seen": item.get("last_seen"),
                    "metadata": {"provider_record": item},
                    "evidence": [{"url": final_url}],
                })
        return body, items

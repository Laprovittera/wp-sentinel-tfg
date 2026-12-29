"""Censys certificate search API (yellow; optional ID + secret)."""

from __future__ import annotations

import base64
import json

from .base import SourceBase, SourceFetchError


class CensysSource(SourceBase):
    name = "censys"
    source_tier = "yellow"
    license = "provider terms and rate limits require confirmation"
    requires_key = True
    key_env = ("WPS_SOURCE_CENSYS_API_ID", "WPS_SOURCE_CENSYS_API_SECRET")
    min_interval_seconds = 1.0
    default_confidence = 0.85

    def fetch_raw(self, domain: str, keys: dict[str, str], deadline: float):
        token = base64.b64encode(
            f"{keys['WPS_SOURCE_CENSYS_API_ID']}:{keys['WPS_SOURCE_CENSYS_API_SECRET']}".encode()
        ).decode("ascii")
        body, final_url = self._get_text(
            "https://search.censys.io/api/v2/certificates/search",
            params={"q": f"parsed.names: {domain}", "per_page": 100},
            headers={"Authorization": f"Basic {token}"}, deadline=deadline,
        )
        try:
            payload = json.loads(body)
        except ValueError as exc:
            raise SourceFetchError("Censys returned invalid JSON") from exc
        hits = (payload.get("result") or {}).get("hits") if isinstance(payload, dict) else None
        if not isinstance(hits, list):
            raise SourceFetchError("Censys response did not contain result.hits")
        items = []
        for hit in hits:
            if not isinstance(hit, dict):
                continue
            parsed = hit.get("parsed") or {}
            validity = parsed.get("validity") or {}
            for name in hit.get("names") or parsed.get("names") or []:
                items.append({
                    "host": name,
                    "first_seen": validity.get("start"),
                    "last_seen": validity.get("end"),
                    "metadata": {"fingerprint": hit.get("fingerprint_sha256")},
                    "evidence": [{"url": final_url}],
                })
        return body, items

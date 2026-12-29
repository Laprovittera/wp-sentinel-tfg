"""Cert Spotter / SSLMate issuances API (yellow; optional token)."""

from __future__ import annotations

import json

from .base import SourceBase, SourceFetchError


class CertSpotterSource(SourceBase):
    name = "certspotter"
    source_tier = "yellow"
    license = "provider terms and rate limits require confirmation"
    requires_key = True
    key_env = ("WPS_SOURCE_CERTSPOTTER_API_KEY",)
    min_interval_seconds = 1.0
    default_confidence = 0.9

    def fetch_raw(self, domain: str, keys: dict[str, str], deadline: float):
        body, final_url = self._get_text(
            "https://api.certspotter.com/v1/issuances",
            params={"domain": domain, "include_subdomains": "true",
                    "expand": "dns_names"},
            headers={"Authorization": f"Bearer {keys['WPS_SOURCE_CERTSPOTTER_API_KEY']}"},
            deadline=deadline,
        )
        try:
            payload = json.loads(body)
        except ValueError as exc:
            raise SourceFetchError("Cert Spotter returned invalid JSON") from exc
        if not isinstance(payload, list):
            raise SourceFetchError("Cert Spotter response was not a list")
        items = []
        for cert in payload:
            if not isinstance(cert, dict):
                continue
            for name in cert.get("dns_names") or []:
                items.append({
                    "host": name,
                    "first_seen": cert.get("not_before"),
                    "last_seen": cert.get("not_after"),
                    "metadata": {"issuance_id": cert.get("id")},
                    "evidence": [{"url": final_url}],
                })
        return body, items

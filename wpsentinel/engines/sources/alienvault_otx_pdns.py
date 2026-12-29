"""AlienVault OTX passive DNS API (yellow; API key required)."""

from __future__ import annotations

import json
from urllib.parse import quote

from .base import SourceBase, SourceFetchError


class AlienVaultOTXPDNSSource(SourceBase):
    name = "alienvault-otx-pdns"
    source_tier = "yellow"
    license = "provider terms/key required; enabled only by explicit key"
    record_mode = "passive_dns"
    requires_key = True
    key_env = ("WPS_SOURCE_OTX_API_KEY",)
    min_interval_seconds = 1.0
    default_confidence = 0.8

    def fetch_raw(self, domain: str, keys: dict[str, str], deadline: float):
        endpoint = ("https://otx.alienvault.com/api/v1/indicators/hostname/"
                    f"{quote(domain, safe='.-')}/passive_dns/")
        body, _ = self._get_text(
            endpoint, params={"limit": 100, "page": 1},
            headers={"X-OTX-API-KEY": keys[self.key_env[0]]}, deadline=deadline,
        )
        try:
            payload = json.loads(body)
        except ValueError as exc:
            raise SourceFetchError("OTX returned invalid JSON") from exc
        if not isinstance(payload, dict):
            raise SourceFetchError("OTX response was not an object")
        rows = payload.get("passive_dns") or []
        if not isinstance(rows, list):
            raise SourceFetchError("OTX passive_dns was not a list")
        items = []
        for row in rows:
            if not isinstance(row, dict):
                continue
            items.append({
                "rrname": row.get("hostname") or domain,
                "rrtype": row.get("record_type") or "A",
                "rdata": row.get("address"),
                "first_seen": row.get("first") or row.get("first_seen"),
                "last_seen": row.get("last") or row.get("last_seen"),
                "metadata": {"asset_type": row.get("asset_type"),
                             "asn": row.get("asn"), "country": row.get("country")},
                "evidence": [{"url": endpoint, "kind": "passive-dns"}],
            })
        return body, items

"""Mnemonic public Passive DNS v3 API (green, no key for TLP:WHITE data)."""

from __future__ import annotations

import json
from urllib.parse import quote

from .base import SourceBase, SourceFetchError


class MnemonicPDNSSource(SourceBase):
    name = "mnemonic-pdns"
    source_tier = "green"
    license = "public TLP:WHITE API; classified green for Tanda 2"
    record_mode = "passive_dns"
    min_interval_seconds = 1.0
    default_confidence = 0.8

    def fetch_raw(self, domain: str, keys: dict[str, str], deadline: float):
        endpoint = f"https://api.mnemonic.no/pdns/v3/{quote(domain, safe='.-')}"
        body, _ = self._get_text(
            endpoint, params={"rrType": ["A", "AAAA"], "limit": 100},
            deadline=deadline,
        )
        try:
            payload = json.loads(body)
        except ValueError as exc:
            raise SourceFetchError("Mnemonic PDNS returned invalid JSON") from exc
        if not isinstance(payload, dict) or not isinstance(payload.get("data"), list):
            raise SourceFetchError("Mnemonic PDNS response did not contain data")
        try:
            response_code = int(payload.get("responseCode", 200))
        except (TypeError, ValueError) as exc:
            raise SourceFetchError("Mnemonic PDNS returned an invalid responseCode") from exc
        if response_code != 200:
            raise SourceFetchError("Mnemonic PDNS responseCode was not 200")
        evidence = [{"url": endpoint, "kind": "passive-dns"}]
        items = []
        for row in payload["data"]:
            if not isinstance(row, dict):
                continue
            items.append({
                "rrname": row.get("query") or domain,
                "rrtype": row.get("rrtype"),
                "rdata": row.get("answer"),
                "first_seen": row.get("firstSeenTimestamp"),
                "last_seen": row.get("lastSeenTimestamp"),
                "count": row.get("times"),
                "metadata": {"tlp": row.get("tlp"), "max_ttl": row.get("maxTtl"),
                             "min_ttl": row.get("minTtl")},
                "evidence": evidence,
            })
        return body, items

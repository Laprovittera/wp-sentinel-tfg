"""DNSlytics historical hosting API (yellow; credit-based API key required)."""

from __future__ import annotations

import json
from urllib.parse import quote

from .base import SourceBase, SourceFetchError


class DNSlyticsPDNSSource(SourceBase):
    name = "dnslytics-pdns"
    source_tier = "yellow"
    license = "premium credit-based API; enabled only by explicit key"
    record_mode = "passive_dns"
    requires_key = True
    key_env = ("WPS_SOURCE_DNSLYTICS_API_KEY",)
    min_interval_seconds = 1.0
    default_confidence = 0.8

    def fetch_raw(self, domain: str, keys: dict[str, str], deadline: float):
        endpoint = f"https://api.dnslytics.net/v1/hostinghistory/{quote(domain, safe='.-')}"
        api_key = keys[self.key_env[0]]
        try:
            body, _ = self._get_text(
                endpoint, params={"apikey": api_key}, deadline=deadline,
            )
        except SourceFetchError as exc:
            message = str(exc).replace(api_key, "[redacted]")
            message = message.replace(quote(api_key, safe=""), "[redacted]")
            raise SourceFetchError(message) from exc
        try:
            payload = json.loads(body)
        except ValueError as exc:
            raise SourceFetchError("DNSlytics returned invalid JSON") from exc
        if not isinstance(payload, dict):
            raise SourceFetchError("DNSlytics response was not an object")
        if payload.get("status") != "succeed":
            raise SourceFetchError("DNSlytics did not report a successful status")
        data = payload.get("data") or {}
        if not isinstance(data, dict):
            raise SourceFetchError("DNSlytics data was not an object")
        items = []
        for rrtype, field, address_field in (
            ("A", "ipv4", "ip"), ("AAAA", "ipv6", "ip"),
        ):
            values = data.get(field) or []
            if not isinstance(values, list):
                raise SourceFetchError(f"DNSlytics {field} history was not a list")
            for row in values:
                if isinstance(row, dict):
                    updated = row.get("updatedate")
                    items.append({
                        "rrname": domain, "rrtype": rrtype,
                        "rdata": row.get(address_field),
                        "resolution_date": updated,
                        "metadata": {"updatedate": updated},
                        "evidence": [{"url": endpoint, "kind": "passive-dns"}],
                    })
        return body, items

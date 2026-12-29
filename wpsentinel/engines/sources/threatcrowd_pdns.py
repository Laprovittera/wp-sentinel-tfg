"""ThreatCrowd passive DNS report (green, active by default)."""

from __future__ import annotations

import json

from .base import SourceBase, SourceFetchError


class ThreatCrowdPDNSSource(SourceBase):
    name = "threatcrowd-pdns"
    source_tier = "green"
    license = "Tanda 2 green passive-source classification"
    record_mode = "passive_dns"
    min_interval_seconds = 10.0
    default_confidence = 0.65

    def fetch_raw(self, domain: str, keys: dict[str, str], deadline: float):
        endpoint = "https://www.threatcrowd.org/searchApi/v2/domain/report/"
        body, _ = self._get_text(
            endpoint, params={"domain": domain}, deadline=deadline,
        )
        try:
            payload = json.loads(body)
        except ValueError as exc:
            raise SourceFetchError("ThreatCrowd returned invalid JSON") from exc
        if not isinstance(payload, dict):
            raise SourceFetchError("ThreatCrowd response was not an object")
        response_code = str(payload.get("response_code", "1"))
        if response_code not in ("1", "0"):
            raise SourceFetchError("ThreatCrowd returned an unexpected response_code")
        resolutions = payload.get("resolutions") or []
        if not isinstance(resolutions, list):
            raise SourceFetchError("ThreatCrowd resolutions was not a list")
        items = []
        for row in resolutions:
            if not isinstance(row, dict):
                continue
            observed = row.get("last_resolved")
            items.append({
                "rrname": row.get("domain") or domain,
                "rrtype": row.get("record_type"),
                "rdata": row.get("ip_address"),
                "resolution_date": observed,
                "metadata": {"permalink": payload.get("permalink")},
                "evidence": [{"url": payload.get("permalink") or endpoint,
                              "kind": "passive-dns"}],
            })
        return body, items

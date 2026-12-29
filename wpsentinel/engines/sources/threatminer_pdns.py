"""ThreatMiner passive DNS endpoint (green; published limit 10 queries/min)."""

from __future__ import annotations

import json

from .base import SourceBase, SourceFetchError


class ThreatMinerPDNSSource(SourceBase):
    name = "threatminer-pdns"
    source_tier = "green"
    license = "classified green for Tanda 2; public API rate-limited"
    record_mode = "passive_dns"
    min_interval_seconds = 6.0
    default_confidence = 0.75

    def fetch_raw(self, domain: str, keys: dict[str, str], deadline: float):
        endpoint = "https://api.threatminer.org/v2/domain.php"
        body, _ = self._get_text(
            endpoint, params={"q": domain, "rt": 2}, deadline=deadline,
        )
        try:
            payload = json.loads(body)
        except ValueError as exc:
            raise SourceFetchError("ThreatMiner returned invalid JSON") from exc
        if not isinstance(payload, dict):
            raise SourceFetchError("ThreatMiner response was not an object")
        try:
            status = int(payload.get("status_code", 200))
        except (TypeError, ValueError):
            raise SourceFetchError("ThreatMiner returned an invalid status_code")
        if status == 404:
            return body, []
        if status != 200 or not isinstance(payload.get("results"), list):
            raise SourceFetchError("ThreatMiner response did not contain results")
        items = []
        for row in payload["results"]:
            if not isinstance(row, dict):
                continue
            items.append({
                "rrname": row.get("domain") or domain,
                "rrtype": row.get("rrtype"),
                "rdata": row.get("ip"),
                "first_seen": row.get("first_seen"),
                "last_seen": row.get("last_seen"),
                "metadata": {"status_message": payload.get("status_message")},
                "evidence": [{"url": f"{endpoint}?q={domain}&rt=2",
                              "kind": "passive-dns"}],
            })
        return body, items

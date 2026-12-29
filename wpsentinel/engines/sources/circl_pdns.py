"""CIRCL Passive DNS COF API (yellow; trusted account required).

The v2 endpoint can trigger active resolution unless explicitly disabled. This
adapter always sends ``dribble-disable-active-query`` and never paginates by
querying DNS; it consumes only the stored historical response.
"""

from __future__ import annotations

import base64
import json
from urllib.parse import quote

from .base import SourceBase, SourceFetchError


class CIRCLPDNSSource(SourceBase):
    name = "circl-pdns"
    source_tier = "yellow"
    license = "CIRCL trusted-partner access; credentials required"
    record_mode = "passive_dns"
    requires_key = True
    key_env = ("WPS_SOURCE_CIRCL_PDNS_USERNAME", "WPS_SOURCE_CIRCL_PDNS_PASSWORD")
    min_interval_seconds = 1.0
    default_confidence = 0.85

    def fetch_raw(self, domain: str, keys: dict[str, str], deadline: float):
        endpoint = f"https://www.circl.lu/pdns/query/{quote(domain, safe='.-')}"
        token = base64.b64encode(
            f"{keys[self.key_env[0]]}:{keys[self.key_env[1]]}".encode("utf-8")
        ).decode("ascii")
        body, _ = self._get_text(
            endpoint,
            headers={
                "Authorization": f"Basic {token}",
                "Accept": "application/x-ndjson",
                "dribble-disable-active-query": "1",
                "dribble-paginate-count": "100",
            },
            deadline=deadline,
        )
        items = []
        for line in body.splitlines():
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except ValueError as exc:
                raise SourceFetchError("CIRCL returned invalid NDJSON") from exc
            if not isinstance(row, dict):
                continue
            rrname = row.get("rrname")
            rdata = row.get("rdata")
            # CIRCL v2's published example can encode A responses with the
            # address in rrname and the queried domain in rdata. Canonicalize
            # only that unambiguous domain/IP inversion; keep raw fields.
            if str(row.get("rrtype", "")).upper() in ("A", "AAAA"):
                try:
                    import ipaddress
                    ipaddress.ip_address(str(rrname))
                    if str(rdata).strip().lower().rstrip(".") == domain:
                        rrname, rdata = rdata, row.get("rrname")
                except ValueError:
                    pass
            items.append({
                "rrname": rrname,
                "rrtype": row.get("rrtype"),
                "rdata": rdata,
                "first_seen": row.get("time_first"),
                "last_seen": row.get("time_last"),
                "count": row.get("count"),
                "metadata": {"circl_rrname": row.get("rrname"),
                             "circl_rdata": row.get("rdata")},
                "evidence": [{"url": endpoint, "kind": "passive-dns"}],
            })
        return body, items

"""Meta/Facebook CT monitor adapter (yellow; token and endpoint required).

The endpoint is configurable because WPS does not assume an undocumented
Meta API URL. Set WPS_SOURCE_META_CT_URL only after confirming the account's
official endpoint and terms.
"""

from __future__ import annotations

import json
import os

from .base import SourceBase, SourceFetchError, SourceSkip


class MetaCTSource(SourceBase):
    name = "meta-ct"
    source_tier = "yellow"
    license = "provider terms and endpoint require confirmation"
    requires_key = True
    key_env = ("WPS_SOURCE_META_CT_TOKEN",)
    enable_env = "WPS_SOURCE_META_CT_ENABLED"
    min_interval_seconds = 1.0
    default_confidence = 0.8

    def fetch_raw(self, domain: str, keys: dict[str, str], deadline: float):
        endpoint = os.environ.get("WPS_SOURCE_META_CT_URL", "").strip()
        if not endpoint:
            raise SourceSkip("WPS_SOURCE_META_CT_URL is not configured")
        body, final_url = self._get_text(
            endpoint, params={"domain": domain},
            headers={"Authorization": f"Bearer {keys['WPS_SOURCE_META_CT_TOKEN']}"},
            deadline=deadline,
        )
        try:
            payload = json.loads(body)
        except ValueError as exc:
            raise SourceFetchError("Meta CT endpoint returned invalid JSON") from exc
        values = payload
        if isinstance(payload, dict):
            values = payload.get("certificates") or payload.get("results") or payload.get("data") or []
        if not isinstance(values, list):
            raise SourceFetchError("Meta CT response was not a list")
        items = []
        for item in values:
            if isinstance(item, str):
                items.append({"host": item, "evidence": [{"url": final_url}]})
            elif isinstance(item, dict):
                names = item.get("dns_names") or item.get("names") or [
                    item.get("name") or item.get("hostname")
                ]
                for name in names:
                    if name:
                        items.append({
                            "host": name,
                            "first_seen": item.get("not_before") or item.get("first_seen"),
                            "last_seen": item.get("not_after") or item.get("last_seen"),
                            "metadata": {"certificate_id": item.get("id")},
                            "evidence": [{"url": final_url}],
                        })
        return body, items

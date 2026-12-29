"""Internet Archive CDX hostname observations (green / public API)."""

from __future__ import annotations

import json
from urllib.parse import urlsplit

from .base import SourceBase, SourceFetchError


class WaybackCDXSource(SourceBase):
    name = "wayback-cdx"
    source_tier = "green"
    default_confidence = 0.7

    def fetch_raw(self, domain: str, keys: dict[str, str], deadline: float):
        body, final_url = self._get_text(
            "https://web.archive.org/cdx/search/cdx",
            params={"url": f"*.{domain}/*", "output": "json",
                    "fl": "original,timestamp,statuscode", "collapse": "urlkey"},
            deadline=deadline,
        )
        try:
            rows = json.loads(body)
        except ValueError as exc:
            raise SourceFetchError("Wayback CDX returned invalid JSON") from exc
        if not isinstance(rows, list):
            raise SourceFetchError("Wayback CDX response was not a list")
        if rows and isinstance(rows[0], list):
            header = rows[0]
            rows = [dict(zip(header, row)) for row in rows[1:] if isinstance(row, list)]
        items = []
        for row in rows:
            if not isinstance(row, dict):
                continue
            original = str(row.get("original") or "")
            host = urlsplit(original if "://" in original else "http://" + original).hostname
            if not host:
                continue
            items.append({
                "host": host,
                "first_seen": row.get("timestamp"),
                "last_seen": row.get("timestamp"),
                "metadata": {"archive_status": row.get("statuscode")},
                "evidence": [{"url": final_url, "archived_url": original}],
            })
        return body, items

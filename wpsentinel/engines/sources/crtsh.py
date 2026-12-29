"""crt.sh Certificate Transparency search (green / public JSON)."""

from __future__ import annotations

import json

from .base import SourceBase, SourceFetchError


class CrtShSource(SourceBase):
    name = "crt.sh"
    source_tier = "green"
    default_confidence = 0.9

    def fetch_raw(self, domain: str, keys: dict[str, str], deadline: float):
        body, final_url = self._get_text(
            "https://crt.sh/", params={"q": f"%.{domain}", "output": "json"},
            deadline=deadline,
        )
        try:
            payload = json.loads(body)
        except ValueError as exc:
            raise SourceFetchError("crt.sh returned invalid JSON") from exc
        if not isinstance(payload, list):
            raise SourceFetchError("crt.sh response was not a JSON list")
        items = []
        for row in payload:
            if not isinstance(row, dict):
                continue
            names = str(row.get("name_value") or "").splitlines()
            for name in names:
                items.append({
                    "host": name.strip(),
                    "first_seen": row.get("not_before"),
                    "last_seen": row.get("not_after"),
                    "confidence": 0.9,
                    "metadata": {"certificate_id": row.get("id"),
                                 "issuer": row.get("issuer_name")},
                    "evidence": [{"url": final_url, "kind": "certificate-transparency"}],
                })
        return body, items

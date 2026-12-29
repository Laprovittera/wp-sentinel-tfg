"""Mozilla HTTP Observatory v2 site-security score source (green/public API)."""

from __future__ import annotations

import json
import math
from typing import Any

from .base import SourceBase, SourceFetchError


class MozillaObservatorySource(SourceBase):
    name = "mozilla-http-observatory"
    source_tier = "green"
    license = "Mozilla HTTP Observatory public API; scoring is reference data"
    requires_key = False
    record_mode = "site_score"
    min_interval_seconds = 60.0
    rate_limit_per_domain = True

    def fetch_raw(self, domain: str, keys: dict[str, str], deadline: float
                  ) -> tuple[str, list[dict[str, Any]]]:
        body, final_url = self._request_text(
            "https://observatory-api.mdn.mozilla.net/api/v2/scan",
            method="POST",
            params={"host": domain},
            deadline=deadline,
        )
        try:
            payload = json.loads(body)
        except ValueError as exc:
            raise SourceFetchError("Mozilla Observatory returned invalid JSON") from exc
        if not isinstance(payload, dict):
            raise SourceFetchError("Mozilla Observatory response was not an object")
        if payload.get("error"):
            raise SourceFetchError("Mozilla Observatory scan returned an error")
        grade = payload.get("grade")
        score = payload.get("score")
        if not isinstance(grade, str) or not grade.strip():
            raise SourceFetchError("Mozilla Observatory response did not contain a grade")
        if isinstance(score, bool) or not isinstance(score, (int, float)):
            raise SourceFetchError("Mozilla Observatory response did not contain a numeric score")
        if not math.isfinite(float(score)) or not 0 <= score <= 1000:
            raise SourceFetchError("Mozilla Observatory score was outside the expected range")

        metadata = {
            "metric": "http_observatory_v2",
            "algorithm_version": payload.get("algorithm_version"),
            "scanned_at": payload.get("scanned_at"),
            "status_code": payload.get("status_code"),
            "tests_passed": payload.get("tests_passed"),
            "tests_failed": payload.get("tests_failed"),
            "tests_quantity": payload.get("tests_quantity"),
            "details_url": payload.get("details_url"),
        }
        return body, [{
            "grade": grade.strip(),
            "score": score,
            "metadata": metadata,
            "evidence": [{"url": final_url, "kind": "mozilla-http-observatory-v2"}],
        }]

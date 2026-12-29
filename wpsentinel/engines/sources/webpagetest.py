"""WebPageTest security/Lighthouse score source (yellow; API key required)."""

from __future__ import annotations

import json
import math
import time
from typing import Any

from .base import SourceBase, SourceFetchError, SourceSkip


class WebPageTestSource(SourceBase):
    name = "webpagetest"
    source_tier = "yellow"
    license = "WebPageTest public API; API key and account limits apply"
    requires_key = True
    key_env = ("WPS_SOURCE_WEBPAGETEST_API_KEY",)
    record_mode = "site_score"
    min_interval_seconds = 60.0
    rate_limit_per_domain = True

    _base_url = "https://www.webpagetest.org"

    def fetch_raw(self, domain: str, keys: dict[str, str], deadline: float
                  ) -> tuple[str, list[dict[str, Any]]]:
        headers = {"X-WPT-API-KEY": keys["WPS_SOURCE_WEBPAGETEST_API_KEY"]}
        submit_body, submit_url = self._request_text(
            f"{self._base_url}/runtest.php",
            method="POST",
            params={
                "url": f"https://{domain}/",
                "f": "json",
                "runs": "1",
                "fvonly": "1",
                "lighthouse": "1",
                "private": "1",
            },
            headers=headers,
            deadline=deadline,
        )
        submission = _json_object(submit_body, "WebPageTest submission")
        submission_data = submission.get("data")
        test_id = submission_data.get("testId") if isinstance(submission_data, dict) else None
        if submission.get("statusCode") not in (200, "200") or not isinstance(test_id, str):
            raise SourceFetchError("WebPageTest did not return a test id")

        status_payload: dict[str, Any] | None = None
        while time.monotonic() < deadline:
            status_body, _ = self._request_text(
                f"{self._base_url}/testStatus.php",
                method="GET",
                params={"test": test_id, "f": "json"},
                headers=headers,
                deadline=deadline,
            )
            status_payload = _json_object(status_body, "WebPageTest status")
            status_data = status_payload.get("data")
            status_data = status_data if isinstance(status_data, dict) else {}
            status_code = status_data.get("statusCode", status_payload.get("statusCode"))
            if _test_complete(status_payload):
                break
            if status_code not in (100, "100", 101, "101", 200, "200"):
                raise SourceFetchError("WebPageTest reported a failed test")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            time.sleep(min(0.25, remaining))

        if not status_payload or not _test_complete(status_payload):
            raise SourceSkip("WebPageTest test did not complete within the source timeout")

        result_body, result_url = self._request_text(
            f"{self._base_url}/jsonResult.php",
            method="GET",
            params={"test": test_id, "f": "json"},
            headers=headers,
            deadline=deadline,
        )
        result = _json_object(result_body, "WebPageTest result")
        data = result.get("data") if isinstance(result.get("data"), dict) else {}
        metric, grade, score = _security_metric(data)
        if score is None and grade is None:
            raise SourceSkip("WebPageTest result did not include a security score")

        metadata = {
            "metric": metric,
            "grade": grade,
            "score": score,
            "test_id": test_id,
            "details_url": (
                submission_data.get("userUrl")
                or submission_data.get("jsonUrl")
                or result_url
            ),
            "scanned_at": data.get("completed"),
        }
        return json.dumps({"submission": submission, "result": result}), [{
            "value": grade or str(score),
            "grade": grade,
            "score": score,
            "metadata": metadata,
            "evidence": [{"url": metadata["details_url"], "kind": "webpagetest"}],
        }]


def _json_object(body: str, description: str) -> dict[str, Any]:
    try:
        payload = json.loads(body)
    except ValueError as exc:
        raise SourceFetchError(f"{description} returned invalid JSON") from exc
    if not isinstance(payload, dict):
        raise SourceFetchError(f"{description} response was not an object")
    return payload


def _test_complete(payload: dict[str, Any]) -> bool:
    data = payload.get("data") if isinstance(payload.get("data"), dict) else {}
    status_code = data.get("statusCode", payload.get("statusCode"))
    status_text = str(data.get("statusText", payload.get("statusText", "")))
    return status_code in (200, "200") and "complete" in status_text.casefold()


def _security_metric(data: dict[str, Any]) -> tuple[str | None, str | None, float | None]:
    candidates: list[Any] = [
        data.get("securityScore"),
        data.get("security_score"),
        data.get("securityRating"),
        data.get("security_rating"),
        data.get("security"),
        (data.get("median") or {}).get("securityScore")
        if isinstance(data.get("median"), dict) else None,
        (data.get("median") or {}).get("security_score")
        if isinstance(data.get("median"), dict) else None,
    ]
    for candidate in candidates:
        if isinstance(candidate, dict):
            grade = candidate.get("grade") or candidate.get("rating")
            score = _number(candidate.get("score"))
            if grade is not None or score is not None:
                return "webpagetest_security", str(grade) if grade is not None else None, score
        elif isinstance(candidate, str) and candidate.strip():
            return "webpagetest_security", candidate.strip(), None
        elif (candidate is not None and not isinstance(candidate, bool)
              and _number(candidate) is not None):
            return "webpagetest_security", None, _number(candidate)

    lighthouse = data.get("lighthouse")
    categories = lighthouse.get("categories") if isinstance(lighthouse, dict) else None
    best_practices = categories.get("best-practices") if isinstance(categories, dict) else None
    score = _number(best_practices.get("score")) if isinstance(best_practices, dict) else None
    if score is not None:
        # Lighthouse exposes this as 0..1. Keep it distinct from a header grade.
        return "lighthouse_best_practices", None, round(score * 100, 2)
    return None, None, None


def _number(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    number = float(value)
    return number if math.isfinite(number) else None

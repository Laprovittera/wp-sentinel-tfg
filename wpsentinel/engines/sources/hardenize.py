"""Hardenize report-card source (yellow; organization service account required)."""

from __future__ import annotations

import base64
import json
import math
import os
from typing import Any
from urllib.parse import quote

from .base import SourceBase, SourceFetchError, SourceSkip


class HardenizeSource(SourceBase):
    name = "hardenize"
    source_tier = "yellow"
    license = "Hardenize organization API; account terms and limits apply"
    requires_key = True
    key_env = (
        "WPS_SOURCE_HARDENIZE_USERNAME",
        "WPS_SOURCE_HARDENIZE_PASSWORD",
    )
    record_mode = "site_score"

    def fetch_raw(self, domain: str, keys: dict[str, str], deadline: float
                  ) -> tuple[str, list[dict[str, Any]]]:
        organization = os.environ.get("WPS_SOURCE_HARDENIZE_ORG", "").strip()
        if not organization:
            raise SourceSkip("missing env: WPS_SOURCE_HARDENIZE_ORG")
        credentials = (
            f"{keys['WPS_SOURCE_HARDENIZE_USERNAME']}:{keys['WPS_SOURCE_HARDENIZE_PASSWORD']}"
        ).encode("utf-8")
        authorization = base64.b64encode(credentials).decode("ascii")
        url = (
            "https://api.hardenize.com/v1/org/"
            f"{quote(organization, safe='')}/reportCards/{quote(domain, safe='')}"
        )
        try:
            body, final_url = self._request_text(
                url,
                method="GET",
                headers={"Authorization": f"Basic {authorization}"},
                deadline=deadline,
            )
        except SourceFetchError as exc:
            if "HTTP 404" in str(exc):
                raise SourceSkip("no existing Hardenize report card for host") from exc
            raise
        try:
            payload = json.loads(body)
        except ValueError as exc:
            raise SourceFetchError("Hardenize returned invalid JSON") from exc
        if not isinstance(payload, dict):
            raise SourceFetchError("Hardenize response was not an object")

        response_data = payload.get("data") if isinstance(payload.get("data"), dict) else payload
        report = response_data.get("reportCard")
        if not isinstance(report, dict):
            report = response_data
        grade, score = _extract_score(report)
        status_counts = _section_status_counts(report.get("sections"))
        value = grade or (str(score) if score is not None else "report card")
        metadata = {
            "metric": "hardenize_report_card",
            "grade": grade,
            "score": score,
            "status": "available" if report.get("available", True) else "unavailable",
            "scanned_at": report.get("timestamp") or report.get("scannedAt")
            or report.get("assessedAt"),
            "details_url": report.get("detailsUrl") or final_url,
            "item_status_counts": status_counts,
            "report_card_available": True,
        }
        return body, [{
            "value": value,
            "grade": grade,
            "score": score,
            "metadata": metadata,
            "evidence": [{"url": final_url, "kind": "hardenize-report-card"}],
        }]


def _extract_score(payload: dict[str, Any]) -> tuple[str | None, float | None]:
    candidates = [payload]
    for key in ("reportCard", "report_card", "assessment", "summary"):
        nested = payload.get(key)
        if isinstance(nested, dict):
            candidates.append(nested)
    grade = None
    score = None
    for candidate in candidates:
        candidate_grade = candidate.get("grade") or candidate.get("rating")
        if grade is None and isinstance(candidate_grade, str) and candidate_grade.strip():
            grade = candidate_grade.strip()
        candidate_score = candidate.get("score")
        if candidate_score is None:
            candidate_score = candidate.get("overallScore")
        if (score is None and isinstance(candidate_score, (int, float))
                and not isinstance(candidate_score, bool)
                and math.isfinite(float(candidate_score))):
            score = float(candidate_score)
    return grade, score


def _section_status_counts(sections: Any) -> dict[str, int]:
    counts: dict[str, int] = {}
    if not isinstance(sections, list):
        return counts
    for section in sections:
        if not isinstance(section, dict):
            continue
        items = section.get("items")
        if not isinstance(items, list):
            continue
        for item in items:
            if not isinstance(item, dict):
                continue
            status = item.get("status")
            if isinstance(status, str) and status:
                counts[status] = counts.get(status, 0) + 1
    return counts

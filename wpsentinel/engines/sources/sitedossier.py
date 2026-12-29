"""SiteDossier HTML source (yellow; opt-in while commercial terms are confirmed)."""

from __future__ import annotations

import re
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

from .base import SourceBase


class _Links(HTMLParser):
    def __init__(self):
        super().__init__()
        self.hrefs = []

    def handle_starttag(self, tag, attrs):
        if tag.lower() == "a":
            href = dict(attrs).get("href")
            if href:
                self.hrefs.append(href)


class SiteDossierSource(SourceBase):
    name = "sitedossier"
    source_tier = "yellow"
    license = "provider terms and rate limits require confirmation"
    enable_env = "WPS_SOURCE_SITEDOSSIER_ENABLED"
    min_interval_seconds = 2.0
    default_confidence = 0.65

    def fetch_raw(self, domain: str, keys: dict[str, str], deadline: float):
        url = f"https://www.sitedossier.com/parentdomain/{domain}"
        body, final_url = self._get_text(url, deadline=deadline)
        parser = _Links()
        parser.feed(body)
        candidates = []
        for href in parser.hrefs:
            candidate = urlsplit(urljoin(final_url, href)).hostname
            if not candidate:
                candidate = href.strip().split("/")[0]
            if candidate:
                candidates.append(candidate)
        candidates.extend(re.findall(
            rf"(?i)\b(?:[a-z0-9-]+\.)+{re.escape(domain)}\b", body))
        return body, [{"host": h, "evidence": [{"url": final_url,
                                                  "kind": "sitedossier"}]}
                      for h in candidates]

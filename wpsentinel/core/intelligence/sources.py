"""Vulnerability intelligence layer.

One abstraction, many independent implementations::

    VulnerabilityProvider
      ├── WPScanProvider           (wpscan.com API, needs token)
      ├── PatchstackProvider       (patchstack.com API, needs token)
      ├── NVDProvider              (nvd.nist.gov, key optional)
      ├── GitHubAdvisoryProvider   (api.github.com/advisories, key optional)
      ├── VendorAdvisoryProvider   (cveawg.mitre.org, no key)
      └── WordpressOrgProvider     (api.wordpress.org - version metadata, not a vuln feed)

Every provider can be in exactly one state: ``enabled``, ``disabled``,
``configured``, ``unavailable`` or ``rate_limited``. The scanner never fails
when a provider is missing, unconfigured or throttled - the capability is
reported and the scan continues.

License-aware usage:

- The WPScan provider queries the live API for the *detected* components of
  the current scan and keeps only the metadata the API returned for those
  lookups. It does not download, mirror or re-host the WPScan database and
  it honours per-second rate limits and ``429`` responses.
"""

from __future__ import annotations

import json
import re
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple

import httpx

from ...config import get_config
from ...models import ProviderState
from ...settings import get_settings
from ..versioning import constraint_from_text, is_real_component

API_TIMEOUT = 30


@dataclass
class Vuln:
    id: str = ""
    cve: Optional[str] = None
    title: str = ""
    severity: str = "info"
    cvss: Optional[float] = None
    component: str = ""
    component_type: str = "plugin"
    installed_version: Optional[str] = None
    affected_versions: Optional[str] = None
    fixed_version: Optional[str] = None
    sources: List[str] = field(default_factory=list)
    evidence: List[dict] = field(default_factory=list)
    verified: bool = False
    references: List[str] = field(default_factory=list)
    description: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id, "cve": self.cve, "title": self.title,
            "severity": self.severity, "cvss": self.cvss,
            "component": self.component, "component_type": self.component_type,
            "installed_version": self.installed_version,
            "affected_versions": self.affected_versions,
            "fixed_version": self.fixed_version, "sources": self.sources,
            "evidence": self.evidence, "verified": self.verified,
            "references": self.references, "description": self.description,
        }


class ProviderRateLimited(Exception):
    """The provider answered 429 (or its rate window is exhausted)."""


class ProviderUnavailable(Exception):
    """The provider could not serve the request (network/5xx/missing key)."""


class RateLimiter:
    """Min-interval limiter shared by all calls of one provider."""

    def __init__(self, interval: float) -> None:
        self.interval = interval
        self._last = 0.0
        self._lock = threading.Lock()

    def wait(self) -> None:
        with self._lock:
            wait = self.interval - (time.time() - self._last)
            if wait > 0:
                time.sleep(wait)
            self._last = time.time()


class VulnerabilityProvider:
    name = "base"
    display_name = "Base"
    description = ""
    requires_key = False
    default_rate = 1.0  # requests per second

    def __init__(self) -> None:
        self._limiter = RateLimiter(1.0 / self.default_rate)
        self._client = httpx.Client(timeout=API_TIMEOUT,
                                    headers={"User-Agent": "wpsentinel"})

    # ------------------------------------------------------------ config
    def enabled(self) -> bool:
        return self.name in get_settings().intel_providers()

    def configured(self) -> bool:
        return True

    def secret_name(self) -> str:
        return self.name

    def token(self) -> Optional[str]:
        return get_settings().get_secret(self.secret_name())

    # ------------------------------------------------------------ stats
    def _stats_key(self) -> str:
        return f"provider.{self.name}"

    def _stat(self, key: str, default: Any = None) -> Any:
        return get_settings().get(f"{self._stats_key()}.{key}", default)

    def _set_stat(self, key: str, value: Any) -> None:
        get_settings().set(f"{self._stats_key()}.{key}", value)

    def _bump(self, ok: bool, status: Optional[int] = None) -> None:
        key = self._stats_key()
        requests = get_settings().get(f"{key}.requests", 0) or 0
        errors = get_settings().get(f"{key}.errors", 0) or 0
        get_settings().set(f"{key}.requests", requests + 1)
        if not ok:
            get_settings().set(f"{key}.errors", errors + 1)
        get_settings().set(f"{key}.last_used", _now())
        if status is not None:
            get_settings().set(f"{key}.last_status", status)

    # ------------------------------------------------------------- state
    def state(self) -> str:
        s = get_settings()
        if not self.enabled():
            return ProviderState.DISABLED.value
        if self._rate_limited():
            return ProviderState.RATE_LIMITED.value
        if self.requires_key and not self.configured():
            return ProviderState.UNAVAILABLE.value
        return ProviderState.CONFIGURED.value

    def _rate_limited(self) -> bool:
        until = self._stat("retry_until")
        if isinstance(until, (int, float)) and until and time.time() < until:
            return True
        return False

    # ------------------------------------------------------ test / status
    def test_connection(self) -> Tuple[bool, str]:
        """Probe the provider. Returns (ok, human-readable detail)."""
        return True, "provider does not require a connection test"

    def status_dict(self) -> dict:
        s = get_settings()
        stats_key = self._stats_key()
        return {
            "name": self.name,
            "display_name": self.display_name,
            "enabled": self.enabled(),
            "requires_key": self.requires_key,
            "configured": self.configured(),
            "state": self.state(),
            "has_token": self.configured(),
            "masked_token": self.masked_token(),
            "token_source": get_settings().secret_source(self.secret_name()),
            "requests": s.get(f"{stats_key}.requests", 0) or 0,
            "errors": s.get(f"{stats_key}.errors", 0) or 0,
            "last_used": s.get(f"{stats_key}.last_used"),
            "last_status": s.get(f"{stats_key}.last_status"),
            "rate_limited_until": s.get(f"{stats_key}.retry_until"),
            "description": self.description,
        }

    def masked_token(self) -> Optional[str]:
        if not self.configured():
            return None
        return get_settings().masked(self.secret_name())

    # ------------------------------------------------------------ lookup
    def lookup_component(self, component: str, version: Optional[str],
                         component_type: str = "plugin") -> List[Vuln]:
        return []

    def lookup_cve(self, cve: str) -> Optional[Vuln]:
        return None

    def _get(self, url: str, **kw: Any) -> httpx.Response:
        self._limiter.wait()
        try:
            r = self._client.get(url, **kw)
        except httpx.HTTPError as e:
            self._bump(False)
            raise ProviderUnavailable(str(e)) from e
        if r.status_code == 429:
            self._bump(False, 429)
            retry = _retry_after(r)
            get_settings().set(f"{self._stats_key()}.retry_until", _now() + retry)
            raise ProviderRateLimited(f"rate limited (retry in {retry}s)")
        if r.status_code >= 500:
            self._bump(False, r.status_code)
            raise ProviderUnavailable(f"provider error {r.status_code}")
        self._bump(r.status_code < 400, r.status_code)
        return r


# --------------------------------------------------------------------------
# Real providers
# --------------------------------------------------------------------------
class WPScanProvider(VulnerabilityProvider):
    """WPScan Vulnerability Database API (api.wpscan.com / wpscan.com/api/v3).

    Requires an API token (free/paid). Queries are made one component at a
    time, only for components actually detected in the current scan, and the
    returned metadata is scoped to those lookups (license-compliant).
    """

    name = "wpscan_api"
    display_name = "WPScan API"
    requires_key = True
    default_rate = 0.8  # be gentle with the free tier (1 rps burst)

    def __init__(self) -> None:
        super().__init__()
        base = get_config().wpscan_api_base
        self.api_base = (base or "https://wpscan.com/api/v3").rstrip("/")

    def configured(self) -> bool:
        return bool(self.token())

    def test_connection(self) -> Tuple[bool, str]:
        if not self.configured():
            return False, "no API token configured"
        try:
            r = self._get(f"{self.api_base}/status",
                          headers=self._auth())
        except ProviderRateLimited:
            return False, "rate limit exceeded (HTTP 429) - daily quota exhausted; try again later"
        except ProviderUnavailable as e:
            return False, f"connection failed: {e}"
        if r.status_code == 200:
            return True, "connection OK"
        if r.status_code in (401, 403):
            return False, "token rejected (HTTP 401/403) - invalid API token"
        if r.status_code == 429:
            return False, "rate limit exceeded (HTTP 429) - daily quota exhausted; try again later"
        if r.status_code == 404:
            return True, "connection OK (token valid)"
        return False, f"unexpected HTTP {r.status_code}"

    def _auth(self) -> Dict[str, str]:
        token = (self.token() or "").strip()
        # WPScan API uses the literal "Token token=<token>" Authorization scheme.
        return {"Authorization": f"Token token={token}"}

    def lookup_component(self, component: str, version: Optional[str],
                         component_type: str = "plugin") -> List[Vuln]:
        if not self.configured() or not is_real_component(component):
            return []
        if component_type not in ("plugin", "theme"):
            return []
        url = f"{self.api_base}/{component_type}s/{component}"
        try:
            r = self._get(url, headers=self._auth())
        except (ProviderRateLimited, ProviderUnavailable):
            return []
        if r.status_code in (401, 403):
            self._set_stat("auth_error", True)
            return []
        if r.status_code == 404:
            return []
        try:
            data = r.json()
        except ValueError:
            return []
        out = []
        for v in data.get("vulnerabilities", []):
            out.append(Vuln(
                id=f"wpscan-{v.get('id', '')}",
                title=v.get("title", "Vulnerability"),
                severity=_severity_text(v), cvss=_cvss_text(v),
                component=component, component_type=component_type,
                installed_version=version,
                affected_versions=_wp_affected(v),
                fixed_version=_wp_fixed(v),
                references=_wp_refs(v),
                cve=_first_cve(v),
                sources=[self.name],
                evidence=[{"source": "wpscan_api", "url": url,
                           "detection_reason": "version fingerprint from live WPScan API lookup"}],
            ))
        return out


class PatchstackProvider(VulnerabilityProvider):
    name = "patchstack"
    display_name = "Patchstack"
    requires_key = True
    default_rate = 2.0

    def configured(self) -> bool:
        return bool(self.token())

    def test_connection(self) -> Tuple[bool, str]:
        if not self.configured():
            return False, "no API token configured"
        try:
            r = self._get("https://patchstack.com/api/v2/public/plugins/vulnerabilities/akismet",
                          headers=self._auth())
        except ProviderRateLimited:
            return False, "rate limited"
        except ProviderUnavailable as e:
            return False, f"connection failed: {e}"
        if r.status_code in (200, 404):
            return True, "connection OK"
        if r.status_code in (401, 403):
            return False, "token rejected (401/403)"
        return False, f"unexpected HTTP {r.status_code}"

    def _auth(self) -> Dict[str, str]:
        return {"Authorization": f"Bearer {self.token() or ''}"}

    def lookup_component(self, component: str, version: Optional[str],
                         component_type: str = "plugin") -> List[Vuln]:
        if not self.configured():
            return []
        url = (f"https://patchstack.com/api/v2/public/plugins/vulnerabilities/{component}")
        try:
            r = self._get(url, headers=self._auth())
        except (ProviderRateLimited, ProviderUnavailable):
            return []
        if r.status_code in (401, 403, 404):
            return []
        try:
            data = r.json()
        except ValueError:
            return []
        out = []
        if isinstance(data, list):
            for v in data:
                if not isinstance(v, dict):
                    continue
                out.append(Vuln(
                    id=f"patchstack-{v.get('id', '')}",
                    cve=v.get("cve"),
                    title=v.get("title") or v.get("name") or "Vulnerability",
                    severity=str(v.get("severity") or "info").lower(),
                    cvss=v.get("cvss_score"),
                    component=component, component_type=component_type,
                    installed_version=version,
                    affected_versions=v.get("affected_versions"),
                    fixed_version=v.get("patched_version") or v.get("fixed_in"),
                    references=v.get("references") or [],
                    sources=[self.name],
                    evidence=[{"source": "patchstack", "url": v.get("url", ""),
                               "detection_reason": "version fingerprint from Patchstack API lookup"}],
                ))
        return out


class NVDProvider(VulnerabilityProvider):
    """NVD 2.0 REST API. Works unauthenticated (rate-limited); an API key
    (NVD_API_KEY) raises the budget."""

    name = "nvd"
    display_name = "NVD (NIST)"
    requires_key = False
    default_rate = 0.25  # 5 req/30s unauthenticated budget

    def configured(self) -> bool:
        return True

    def test_connection(self) -> Tuple[bool, str]:
        return self._probe_cve("CVE-2024-23643")

    def _probe_cve(self, cve: str) -> Tuple[bool, str]:
        try:
            r = self._get(f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve}",
                          headers=self._headers())
        except ProviderRateLimited:
            return False, "rate limited - try again later"
        except ProviderUnavailable as e:
            return False, f"connection failed: {e}"
        if r.status_code == 200:
            return True, "connection OK"
        return False, f"unexpected HTTP {r.status_code}"

    def _headers(self) -> Dict[str, str]:
        key = get_settings().get_secret("nvd")
        return {"apiKey": key} if key else {}

    def lookup_component(self, component: str, version: Optional[str],
                         component_type: str = "plugin") -> List[Vuln]:
        keyword = f"wordpress {component}"
        url = ("https://services.nvd.nist.gov/rest/json/cves/2.0"
               f"?keywordSearch={keyword}&resultsPerPage=10")
        try:
            r = self._get(url, headers=self._headers())
        except (ProviderRateLimited, ProviderUnavailable):
            return []
        if r.status_code != 200:
            return []
        try:
            vulns = r.json().get("vulnerabilities", [])
        except ValueError:
            return []
        out = []
        for item in vulns:
            v = item.get("cve", {})
            cve_id = v.get("id", "")
            desc = _en_desc(v.get("descriptions") or [])
            affected_versions, fixed_version = _nvd_version_constraints(
                v, component, component_type)
            if not affected_versions and not fixed_version:
                # NVD keyword search is broad; do not map a CVE unless its
                # CPE/description can be tied to this component and a range.
                continue
            metrics = v.get("metrics", {}).get("cvssMetricV31") or \
                v.get("metrics", {}).get("cvssMetricV30") or \
                v.get("metrics", {}).get("cvssMetricV2") or []
            cvss = sev = None
            if metrics:
                cd = metrics[0].get("cvssData", {})
                score = cd.get("baseScore")
                try:
                    cvss = float(score) if score is not None and float(score) > 0 else None
                except (TypeError, ValueError):
                    cvss = None
                sev = (metrics[0].get("baseSeverity") or cd.get("baseSeverity") or "info").lower()
            out.append(Vuln(
                id=f"nvd-{cve_id}", cve=cve_id, title=v.get("id", cve_id),
                severity=sev or "info", cvss=cvss, component=component,
                component_type=component_type, installed_version=version,
                affected_versions=affected_versions, fixed_version=fixed_version,
                description=desc,
                references=[f"https://nvd.nist.gov/vuln/detail/{cve_id}"],
                sources=[self.name],
                evidence=[{"source": "nvd", "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}"}],
            ))
        return out

    def lookup_cve(self, cve: str) -> Optional[Vuln]:
        url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve}"
        try:
            r = self._get(url, headers=self._headers())
        except (ProviderRateLimited, ProviderUnavailable):
            return None
        if r.status_code != 200:
            return None
        try:
            vulns = r.json().get("vulnerabilities", [])
        except ValueError:
            return None
        if not vulns:
            return None
        v = vulns[0]["cve"]
        desc = _en_desc(v.get("descriptions") or [])
        metrics = v.get("metrics", {}).get("cvssMetricV31") or \
            v.get("metrics", {}).get("cvssMetricV30") or \
            v.get("metrics", {}).get("cvssMetricV2") or []
        cvss = severity = None
        if metrics:
            cvss_data = metrics[0].get("cvssData", {})
            score = cvss_data.get("baseScore")
            try:
                cvss = float(score) if score is not None and float(score) > 0 else None
            except (TypeError, ValueError):
                cvss = None
            severity = (metrics[0].get("baseSeverity") or
                        cvss_data.get("baseSeverity") or "info").lower()
        return Vuln(
            id=f"nvd-{cve}", cve=cve, title=v.get("id", cve),
            severity=severity or "info", cvss=cvss, component="",
            component_type="", description=desc,
            references=[f"https://nvd.nist.gov/vuln/detail/{cve}"],
            sources=[self.name],
            evidence=[{"source": "nvd", "url": f"https://nvd.nist.gov/vuln/detail/{cve}"}],
        )


class GitHubAdvisoryProvider(VulnerabilityProvider):
    name = "github_advisories"
    display_name = "GitHub Advisories"
    requires_key = False
    default_rate = 0.3

    def configured(self) -> bool:
        return True

    def test_connection(self) -> Tuple[bool, str]:
        try:
            r = self._get("https://api.github.com/advisories?cve_id=CVE-2024-23643")
        except ProviderRateLimited:
            return False, "rate limited"
        except ProviderUnavailable as e:
            return False, f"connection failed: {e}"
        if r.status_code == 200:
            return True, "connection OK"
        return False, f"unexpected HTTP {r.status_code}"

    def lookup_cve(self, cve: str) -> Optional[Vuln]:
        r = self._safe_get(f"https://api.github.com/advisories?cve_id={cve}")
        if r is None or r.status_code != 200:
            return None
        try:
            data = r.json()
        except ValueError:
            return None
        if not isinstance(data, list) or not data:
            return None
        a = data[0]
        return Vuln(
            id=f"ghsa-{cve}", cve=cve, title=a.get("summary", cve),
            severity="info", component="", component_type="",
            description=a.get("description") or a.get("summary", ""),
            references=[a.get("html_url", f"https://github.com/advisories?query={cve}")],
            sources=[self.name],
            evidence=[{"source": "github_advisories", "url": a.get("html_url")}],
        )

    def lookup_component(self, component: str, version: Optional[str],
                         component_type: str = "plugin") -> List[Vuln]:
        r = self._safe_get(f"https://api.github.com/advisories?affects={component}&per_page=20")
        if r is None or r.status_code != 200:
            return []
        try:
            data = r.json()
        except ValueError:
            return []
        out = []
        if not isinstance(data, list):
            return out
        for a in data:
            vuln = Vuln(id=f"ghsa-{a.get('ghsa_id', '')}", cve=a.get("cve_id"),
                        title=a.get("summary", ""), severity="info",
                        component=component, component_type=component_type,
                        installed_version=version,
                        references=[a.get("html_url", "")],
                        sources=[self.name],
                        evidence=[{"source": "github_advisories", "url": a.get("html_url")}],
                        description=a.get("description") or "")
            _gh_match_affected(a, version, vuln)
            out.append(vuln)
        return out

    def _safe_get(self, url: str) -> Optional[httpx.Response]:
        try:
            return self._get(url)
        except (ProviderRateLimited, ProviderUnavailable):
            return None


class VendorAdvisoryProvider(VulnerabilityProvider):
    """CVE.org CVE API (cna containers) - authoritative vendor/CNA advisories."""

    name = "cveorg"
    display_name = "cve.org (CNA)"
    requires_key = False
    default_rate = 2.0

    def configured(self) -> bool:
        return True

    def lookup_component(self, component: str, version: Optional[str],
                         component_type: str = "plugin") -> List[Vuln]:
        keyword = f"wordpress {component}"
        url = f"https://cveawg.mitre.org/api/cves?keyword={keyword}&resultsPerPage=10"
        try:
            r = self._get(url)
        except (ProviderRateLimited, ProviderUnavailable):
            return []
        if r.status_code != 200:
            return []
        try:
            data = r.json()
        except ValueError:
            return []
        out = []
        for item in data.get("vulnerabilities", data if isinstance(data, list) else []):
            if not isinstance(item, dict):
                continue
            cve_id = item.get("cveMetadata", {}).get("cveId") or item.get("id", "")
            if not cve_id:
                continue
            cna = item.get("containers", {}).get("cna", {})
            desc = ""
            for d in cna.get("descriptions", []):
                if d.get("lang") == "en":
                    desc = d.get("description", "")
                    break
            out.append(Vuln(
                id=f"cveorg-{cve_id}", cve=cve_id, title=cve_id,
                severity="info", component=component,
                component_type=component_type, installed_version=version,
                description=desc,
                references=[f"https://www.cve.org/cverecord?cveId={cve_id}"],
                sources=[self.name],
                evidence=[{"source": "cveorg", "url": f"https://www.cve.org/cverecord?cveId={cve_id}"}],
            ))
        return out

    def test_connection(self) -> Tuple[bool, str]:
        try:
            r = self._get("https://cveawg.mitre.org/api/cve/CVE-2024-23643")
        except ProviderRateLimited:
            return False, "rate limited"
        except ProviderUnavailable as e:
            return False, f"connection failed: {e}"
        if r.status_code == 200:
            return True, "connection OK"
        return False, f"unexpected HTTP {r.status_code}"

    def lookup_cve(self, cve: str) -> Optional[Vuln]:
        url = f"https://cveawg.mitre.org/api/cve/{cve}"
        try:
            r = self._get(url)
        except (ProviderRateLimited, ProviderUnavailable):
            return None
        if r.status_code != 200:
            return None
        try:
            d = r.json()
        except ValueError:
            return None
        desc = ""
        for item in d.get("containers", {}).get("cna", {}).get("descriptions", []):
            if item.get("lang") == "en":
                desc = item["description"]
                break
        return Vuln(id=f"cveorg-{cve}", cve=cve, title=cve, severity="info",
                    component="", component_type="", description=desc,
                    references=[url], sources=[self.name],
                    evidence=[{"source": "cveorg", "url": url}])


class WordpressOrgProvider(VulnerabilityProvider):
    """WordPress.org plugin/theme repository - latest version metadata.

    Not a vulnerability feed; used to decide whether an installed component
    is out of date and has an available fix.
    """

    name = "wordpress_org"
    display_name = "WordPress.org"
    requires_key = False
    default_rate = 1.0

    def configured(self) -> bool:
        return True

    def latest_version(self, component: str, component_type: str) -> Optional[str]:
        if component_type not in ("plugin", "theme"):
            return None
        key = f"{component_type}s" if component_type == "theme" else "plugins"
        url = (f"https://api.wordpress.org/{key}/info/1.2/"
               f"?action={component_type}_information&request[slug]={component}")
        try:
            r = self._get(url)
        except (ProviderRateLimited, ProviderUnavailable):
            return None
        if r.status_code != 200:
            return None
        try:
            return r.json().get("version")
        except ValueError:
            return None

    def lookup_component(self, component: str, version: Optional[str],
                         component_type: str = "plugin") -> List[Vuln]:
        latest = self.latest_version(component, component_type)
        if not latest or not version:
            return []
        if latest == version:
            return []
        return [Vuln(
            id=f"wporg-{component}", cve=None,
            title=f"{component} is outdated (installed {version}, latest {latest})",
            severity="info", cvss=None, component=component,
            component_type=component_type, installed_version=version,
            affected_versions=f"< {latest}", fixed_version=latest,
            description=f"{component} has a newer version available ({latest}). "
                        f"Installed version: {version}.",
            references=[f"https://wordpress.org/plugins/{component}/#developers"],
            sources=[self.name],
            evidence=[{"source": "wordpress_org", "component": component,
                       "installed": version, "latest": latest}],
        )]


# --------------------------------------------------------------------------
# Registry / helpers
# --------------------------------------------------------------------------
def providers() -> List[VulnerabilityProvider]:
    return [WPScanProvider(), PatchstackProvider(), NVDProvider(),
            GitHubAdvisoryProvider(), VendorAdvisoryProvider(),
            WordpressOrgProvider()]


def get_provider(name: str) -> Optional[VulnerabilityProvider]:
    for p in providers():
        if p.name == name:
            return p
    return None


def provider_status() -> List[dict]:
    out = []
    for p in providers():
        try:
            out.append(p.status_dict())
        except Exception:
            continue
    return out


def source_status() -> List[dict]:
    """Legacy-compatible status list (superset of the old shape)."""
    return [
        {"name": p.name, "enabled": p.enabled(), "requires_key": p.requires_key,
         "available": p.enabled() and p.configured(), "state": p.state(),
         "configured": p.configured(), "has_token": p.configured(),
         "masked_token": p.masked_token(), "requests": p.status_dict().get("requests"),
         "last_used": p.status_dict().get("last_used")}
        for p in providers()
    ]


def enabled_providers() -> List[VulnerabilityProvider]:
    s = get_settings()
    names = set(s.intel_providers())
    out = []
    for p in providers():
        if p.name in names and not p._rate_limited():
            out.append(p)
    return out


def test_provider(name: str) -> dict:
    p = get_provider(name)
    if p is None:
        return {"ok": False, "message": f"unknown provider: {name}"}
    if not p.enabled():
        return {"ok": False, "message": "provider is disabled", "state": "disabled"}
    ok, message = p.test_connection()
    return {"ok": ok, "message": message, "state": p.state()}


# ------------------------------------------------------------- CVE cache
_cache_lock = threading.Lock()
_intel_cache: Dict[str, Dict[str, Any]] = {}


def _cache_get(key: str, ttl: int = 3600) -> Optional[List[Vuln]]:
    with _cache_lock:
        item = _intel_cache.get(key)
    if not item:
        return None
    if time.time() - item["ts"] > ttl:
        return None
    return item["vulns"]


def _cache_set(key: str, vulns: List[Vuln]) -> None:
    with _cache_lock:
        _intel_cache[key] = {"ts": time.time(), "vulns": vulns}


def lookup_component_vulns(component: str, version: Optional[str],
                           component_type: str = "plugin") -> List[Vuln]:
    """Query all enabled providers for a component; merge + dedupe by CVE."""
    key = f"{component_type}:{component}:{version or '?'}"
    cached = _cache_get(key)
    if cached is not None:
        return cached
    merged: Dict[str, Vuln] = {}
    for src in enabled_providers():
        try:
            for v in src.lookup_component(component, version, component_type):
                if v.cve:
                    if v.cve in merged:
                        existing = merged[v.cve]
                        existing.sources.extend(s for s in v.sources
                                                if s not in existing.sources)
                        existing.evidence.extend(v.evidence)
                        if not existing.fixed_version and v.fixed_version:
                            existing.fixed_version = v.fixed_version
                        if not existing.affected_versions and v.affected_versions:
                            existing.affected_versions = v.affected_versions
                        if existing.severity == "info" and v.severity != "info":
                            existing.severity = v.severity
                        if existing.cvss is None and v.cvss is not None:
                            existing.cvss = v.cvss
                    else:
                        merged[v.cve] = v
                else:
                    merged[f"{src.name}:{v.id or len(merged)}"] = v
        except Exception:
            continue
    result = list(merged.values())
    _cache_set(key, result)
    return result


def lookup_cve(cve: str) -> Optional[Vuln]:
    key = f"cve:{cve}"
    cached = _cache_get(key, ttl=86400)
    if cached is not None:
        return cached[0] if cached else None
    for src in enabled_providers():
        try:
            v = src.lookup_cve(cve)
            if v:
                _cache_set(key, [v])
                return v
        except Exception:
            continue
    _cache_set(key, [])
    return None


# ------------------------------------------------------------------ utils
def _now() -> float:
    return time.time()


def _retry_after(r: httpx.Response) -> int:
    try:
        return max(int(r.headers.get("retry-after", "60")), 5)
    except (ValueError, TypeError):
        return 60


def _en_desc(descriptions: List[dict]) -> str:
    for d in descriptions:
        if d.get("lang") == "en":
            return d.get("description", "")
    return descriptions[0].get("description", "") if descriptions else ""


def _norm_cpe_text(value: Any) -> str:
    return re.sub(r"[^a-z0-9]+", "", str(value or "").lower())


def _cpe_matches_component(criteria: str, component: str) -> bool:
    parts = str(criteria or "").split(":")
    if len(parts) < 6:
        return False
    vendor = _norm_cpe_text(parts[3].replace("\\", ""))
    product = _norm_cpe_text(parts[4].replace("\\", ""))
    comp = _norm_cpe_text(component)
    if not comp:
        return False
    # Exact product, product prefix (elementor -> elementor_page_builder), or
    # vendor==component (elementor:website_builder). Do not substring-match
    # unrelated products such as "ultimate_addons_for_elementor".
    return product == comp or product.startswith(comp) or vendor == comp


def _nvd_range_clauses(match: dict) -> str:
    start_inc = match.get("versionStartIncluding")
    start_exc = match.get("versionStartExcluding")
    end_inc = match.get("versionEndIncluding")
    end_exc = match.get("versionEndExcluding")
    clauses = []
    if start_inc:
        clauses.append(f">= {start_inc}")
    elif start_exc:
        clauses.append(f"> {start_exc}")
    if end_exc:
        clauses.append(f"< {end_exc}")
    elif end_inc:
        clauses.append(f"<= {end_inc}")
    if not clauses:
        parts = str(match.get("criteria") or "").split(":")
        version = parts[5] if len(parts) > 5 else ""
        if version and version not in ("*", "-"):
            clauses.append(f"= {version}")
    return ", ".join(clauses)


def _nvd_description_matches_component(desc: str, component: str,
                                       component_type: str) -> bool:
    low = str(desc or "").lower()
    comp = str(component or "").replace("-", " ").replace("_", " ").lower()
    if not comp or comp not in low.replace("-", " ").replace("_", " "):
        return False
    kind = str(component_type or "").lower()
    if kind in ("theme", "plugin") and kind not in low:
        return False
    return True


def _nvd_version_constraints(cve: dict, component: str,
                             component_type: str) -> Tuple[Optional[str], Optional[str]]:
    """Extract affected-version ranges / fixed version from NVD CPE configs."""
    ranges: List[str] = []
    fixed_values: List[str] = []
    for config in cve.get("configurations") or []:
        if not isinstance(config, dict):
            continue
        for node in config.get("nodes") or []:
            if not isinstance(node, dict):
                continue
            for match in node.get("cpeMatch") or []:
                if not isinstance(match, dict) or not match.get("vulnerable", True):
                    continue
                criteria = str(match.get("criteria") or "")
                if not _cpe_matches_component(criteria, component):
                    continue
                clause = _nvd_range_clauses(match)
                if clause and clause not in ranges:
                    ranges.append(clause)
                    end_exc = match.get("versionEndExcluding")
                    if end_exc and str(end_exc) not in fixed_values:
                        fixed_values.append(str(end_exc))
    if ranges:
        affected = " || ".join(ranges)
        fixed = fixed_values[0] if len(ranges) == 1 and fixed_values else None
        return affected, fixed
    # Deferred NVD records often have empty configurations; use the English
    # description only when it clearly names this component and type.
    desc = _en_desc(cve.get("descriptions") or [])
    spec = constraint_from_text(desc)
    if spec and _nvd_description_matches_component(desc, component, component_type):
        return spec, None
    return None, None


def _severity_text(v: dict) -> str:
    sev = str(v.get("severity") or "").lower()
    if "critical" in sev:
        return "critical"
    if "high" in sev:
        return "high"
    if "medium" in sev:
        return "medium"
    if "low" in sev:
        return "low"
    return "info"


def _cvss_text(v: dict) -> Optional[float]:
    cvss = v.get("cvss") or {}
    if isinstance(cvss, dict):
        for key in ("base_score", "score"):
            value = cvss.get(key)
            if isinstance(value, (int, float)) and not isinstance(value, bool) and value > 0:
                return float(value)
    return None


def _wp_refs(v: dict) -> List[str]:
    refs = (v.get("references") or {})
    url_refs = refs.get("url") or []
    cve_refs = refs.get("cve") or []
    return list(url_refs) + list(cve_refs)


def _wp_affected(v: dict) -> Optional[str]:
    for item in (v.get("affected_versions") or []):
        if isinstance(item, dict) and item.get("from_version"):
            return f"<= {item.get('from_version')}"
    return None


def _wp_fixed(v: dict) -> Optional[str]:
    if v.get("fixed_in"):
        return str(v.get("fixed_in"))
    for item in (v.get("affected_versions") or []):
        if isinstance(item, dict) and item.get("to_version"):
            return item.get("to_version")
    return None


def _first_cve(v: dict) -> Optional[str]:
    refs = (v.get("references") or {}).get("cve") or []
    return refs[0] if refs else None


def _gh_match_affected(advisory: dict, version: Optional[str], vuln: Vuln) -> None:
    if not version:
        return
    for vul in advisory.get("vulnerabilities", []):
        pkg = (vul.get("package") or {}).get("name", "")
        if pkg.lower() != vuln.component.lower():
            continue
        vr = vul.get("vulnerable_version_range") or ""
        vuln.affected_versions = vr
        fixed = vul.get("first_patched_version")
        if isinstance(fixed, dict) and fixed.get("identifier"):
            vuln.fixed_version = fixed["identifier"]
        vuln.verified = False

"""Bounded DNS and liveness checks for already-discovered hostnames.

This module never invents candidate names. Per Tanda 1 scope, one A/AAAA
resolution and a small HTTP HEAD check are allowed for source-discovered hosts.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from ...net import request

_DOH = "https://cloudflare-dns.com/dns-query"
_DNS_TIMEOUT = 1.5
_HTTP_TIMEOUT = 1.5


def _query_doh(host: str, record_type: str) -> tuple[list[str], Optional[int], Optional[str]]:
    response = request(
        _DOH, method="GET", params={"name": host, "type": record_type},
        headers={"Accept": "application/dns-json"},
        timeout=_DNS_TIMEOUT, max_body=64_000,
    )
    if response.error or response.status_code != 200:
        return [], None, response.error or f"DoH HTTP {response.status_code}"
    try:
        payload = json.loads(response.body)
    except (TypeError, ValueError):
        return [], None, "invalid DoH JSON"
    try:
        rcode = int(payload.get("Status", -1))
    except (TypeError, ValueError):
        rcode = -1
    wanted = 1 if record_type == "A" else 28
    answers = [str(item.get("data", "")).strip() for item in payload.get("Answer", [])
               if isinstance(item, dict) and item.get("type") == wanted
               and item.get("data")]
    return answers, rcode, None


def resolve_and_probe(host: str) -> Dict[str, Any]:
    """Resolve one harvested hostname, then make a bounded HTTP HEAD probe."""
    ips: List[str] = []
    errors: List[str] = []
    rcodes: List[int] = []
    for record_type in ("A", "AAAA"):
        answers, rcode, error = _query_doh(host, record_type)
        ips.extend(answers)
        if rcode is not None:
            rcodes.append(rcode)
        if error:
            errors.append(error)
    ips = sorted(set(ips))

    http_status = None
    http_reachable = None
    if ips:
        # These exact-name connection checks are the explicitly approved Tanda
        # 1 liveness exception; no path discovery, payload, or port scan occurs.
        for scheme in ("https", "http"):
            response = request(
                f"{scheme}://{host}/", method="HEAD", allow_redirects=True,
                timeout=_HTTP_TIMEOUT, max_body=0,
            )
            if response.status_code is not None:
                http_status = response.status_code
                http_reachable = True
                break
        if http_reachable is None:
            http_reachable = False

    if ips:
        alive: Optional[bool] = True
    elif len(rcodes) == 2 and all(code in (0, 3) for code in rcodes):
        alive = False
    else:
        alive = None
    return {
        "resolved_ips": ips,
        "alive": alive,
        "http_reachable": http_reachable,
        "http_status": http_status,
        "liveness_checked_at": datetime.now(timezone.utc).isoformat(),
        "liveness_errors": errors,
    }

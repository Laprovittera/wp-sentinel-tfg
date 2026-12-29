"""SQLMap output parser.

sqlmap does not emit a machine-friendly JSON report; we parse its console
log (and/or the session file under --output-dir) for ``[INFO]`` parameter
details and injection type blocks::

    Parameter: q (GET)
        Type: boolean-based blind
        Title: AND boolean-based blind - WHERE or HAVING clause
        Payload: x' AND 1=1--

The parser is tolerant: only explicit sqlmap statements become findings.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

from ..models import Evidence, Finding, FindingStatus, Severity
from ..engines.base import ParsedResult
from ..models import Confidence

PARAM_RE = re.compile(r"Parameter:\s+([^\s(]+)\s*\(([^)]+)\)")
TYPE_RE = re.compile(r"Type:\s+(.+)")
TITLE_RE = re.compile(r"Title:\s+(.+)")
PAYLOAD_RE = re.compile(r"Payload:\s+(.+)")
BANNER_RE = re.compile(r"banner:\s*'(.+?)'")
DBMS_RE = re.compile(r"the back-end DBMS is (.+)")
TABLES_RE = re.compile(r"found (\d+) tables?")

SEV_BY_TYPE = {
    "boolean-based blind": "high", "error-based": "critical", "time-based blind": "high",
    "union query": "critical", "stacked queries": "critical", "inline query": "high",
    "AND/OR time-based blind": "high",
}


def parse_sqlmap_output(stdout: str, session_file: Optional[Path] = None) -> ParsedResult:
    findings: List[Finding] = []
    stats: Dict[str, Any] = {"params": 0}
    text = stdout
    if session_file and Path(session_file).exists():
        try:
            data = Path(session_file).read_text(encoding="utf-8", errors="replace")
            text += "\n" + data
        except Exception:
            pass

    # group by Parameter block
    blocks: List[Dict[str, str]] = []
    current: Optional[Dict[str, str]] = None
    for line in text.splitlines():
        m = PARAM_RE.search(line)
        if m:
            if current:
                blocks.append(current)
            current = {"param": m.group(1), "method": m.group(2), "types": [], "titles": [],
                       "payloads": [], "text": []}
            stats["params"] = stats.get("params", 0) + 1
            continue
        tm = TYPE_RE.search(line)
        if tm and current:
            current["types"].append(tm.group(1).strip())
            continue
        im = TITLE_RE.search(line)
        if im and current:
            current["titles"].append(im.group(1).strip())
            continue
        pm = PAYLOAD_RE.search(line)
        if pm and current:
            current["payloads"].append(pm.group(1).strip())
            continue
        if current:
            current["text"].append(line)
    if current:
        blocks.append(current)

    for b in blocks:
        if not b["types"] and not b["payloads"] and not b["titles"]:
            continue
        title_kw = " / ".join(b["titles"][:3]) or (b["types"][0] if b["types"] else "injection")
        sev_key = None
        for t in b["types"]:
            for k in SEV_BY_TYPE:
                if k.lower() in t.lower():
                    sev_key = k
                    break
            if sev_key:
                break
        sev = SEV_BY_TYPE.get(sev_key, "high")
        payload = b["payloads"][0] if b["payloads"] else None
        evidence = [Evidence(type="command", description="sqlmap output block",
                             body_snippet="\n".join(b["text"][:20])[:800],
                             raw={"types": b["types"], "titles": b["titles"],
                                  "payloads": b["payloads"]})]
        if payload:
            evidence.append(Evidence(type="body", description="injection payload",
                                     body_snippet=payload[:400]))
        findings.append(Finding(
            title=f"SQL Injection in parameter '{b['param']}'",
            description=f"SQLMap reports a {title_kw} injection via the "
                        f"'{b['param']}' parameter ({b['method']}).",
            severity=Severity.from_value(sev), confidence=Confidence.CONFIRMED,
            status=FindingStatus.VERIFIED, category="sql-injection",
            cwe=["CWE-89"], url=None, method=b["method"], parameter=b["param"],
            component="Web Application", component_type="webapp", evidence=evidence,
            extra={"types": b["types"], "titles": b["titles"]}))

    # DBMS disclosure
    m = DBMS_RE.search(text)
    if m:
        stats["dbms"] = m.group(1).strip().strip("'")

    return ParsedResult(findings=findings, stats=stats,
                        summary=f"{len(findings)} SQL injection finding(s) from sqlmap")

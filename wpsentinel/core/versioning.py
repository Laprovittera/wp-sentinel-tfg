"""Version applicability helpers for vulnerability intelligence.

Compares installed component versions against WPScan ``fixed_in`` / range
strings and NVD CPE ranges. Version parsing is intentionally tolerant of
vendor suffixes (e.g. ``4.4.5-pro``, ``4.4.5 RC1``) while still using
``packaging.version.Version`` for ordering.
"""

from __future__ import annotations

import re
from typing import Any, Iterable, List, Optional, Tuple

from packaging.version import InvalidVersion, Version

_WILDCARD_COMPONENTS = {
    "", "*", "?", "-", "none", "null", "unknown", "n/a", "na", "undefined",
}
Constraint = Tuple[str, Version]


def is_real_component(value: Any) -> bool:
    """True only for a usable plugin/theme/component name (never '*')."""
    name = str(value or "").strip()
    if not name or name.lower() in _WILDCARD_COMPONENTS:
        return False
    return bool(re.search(r"[a-z0-9]", name, re.IGNORECASE))


def parse_version(value: Any) -> Optional[Version]:
    """Parse a version tolerating common prefixes/suffixes; None if unknown."""
    if value is None or isinstance(value, bool):
        return None
    text = str(value).strip()
    if not text:
        return None
    text = text.lstrip("vV")
    try:
        return Version(text)
    except InvalidVersion:
        pass
    compact = re.sub(r"\s+", "", text)
    try:
        return Version(compact)
    except InvalidVersion:
        pass
    # Tolerate arbitrary vendor/release suffixes (e.g. 4.4.5-pro).
    m = re.match(r"^(\d+(?:\.\d+)*)", compact)
    if m:
        try:
            return Version(m.group(1))
        except InvalidVersion:
            return None
    return None


def constraint_from_text(text: Any) -> Optional[str]:
    """Extract a canonical version constraint from a title/description.

    Examples: ``Elementor < 3.18.2 - RCE`` -> ``< 3.18.2``;
    ``Elementor 3.6.0-3.6.2`` -> ``>= 3.6.0, <= 3.6.2``;
    ``all versions up to and including 4.6.8`` -> ``<= 4.6.8``.
    """
    raw = str(text or "").strip()
    if not raw:
        return None
    s = raw.replace("–", "-").replace("—", "-")
    ver = r"v?(\d+(?:\.\d+)+(?:[-+][A-Za-z0-9._-]+)?)"

    m = re.search(rf"(?i)\bfrom\s+{ver}\s+(?:through|to)\s+{ver}", s)
    if m:
        return f">= {m.group(1)}, <= {m.group(2)}"
    m = re.search(rf"(?<![\d.]){ver}\s*(?:-|to|through)\s*{ver}", s, re.I)
    if m:
        return f">= {m.group(1)}, <= {m.group(2)}"
    m = re.search(rf"(?i)\bup\s+to,?\s+and\s+including,?\s+{ver}", s)
    if m:
        return f"<= {m.group(1)}"
    m = re.search(rf"(?i)\b(?:before|prior\s+to)\s+{ver}", s)
    if m:
        return f"< {m.group(1)}"
    m = re.search(rf"(?i)\bthrough\s+{ver}", s)
    if m:
        return f"<= {m.group(1)}"
    m = re.search(rf"(<=|<|>=|>)\s*{ver}", s)
    if m:
        return f"{m.group(1)} {m.group(2)}"
    return None


def _coerce_ranges(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value.strip()
    if isinstance(value, dict):
        frm = value.get("from_version") or value.get("start")
        to = value.get("to_version") or value.get("end")
        if frm and to:
            return f">= {frm}, <= {to}"
        if frm:
            return f">= {frm}"
        if to:
            return f"<= {to}"
        return str(value.get("range") or "")
    if isinstance(value, (list, tuple)):
        parts = []
        for item in value:
            text = _coerce_ranges(item)
            if text:
                parts.append(text)
        return " || ".join(parts)
    return str(value).strip()


def _parse_clause(clause: str) -> List[Constraint]:
    s = clause.strip()
    if not s:
        return []
    s = re.sub(r"(?i)^from\s+", "", s)
    s = re.sub(r"(?i)\band\b", " ", s)
    s = re.sub(r"\s+", " ", s).strip()
    if not s:
        return []
    # Range a-b / a - b
    m = re.match(r"^v?(\d+(?:\.\d+)+(?:[-+][A-Za-z0-9._-]+)?)\s*-\s*"
                 r"v?(\d+(?:\.\d+)+(?:[-+][A-Za-z0-9._-]+)?)$", s)
    if m:
        a, b = parse_version(m.group(1)), parse_version(m.group(2))
        return ([(">=", a), ("<=", b)] if a and b else [])
    m = re.match(r"^(<=|>=|==|=|<|>)\s*v?(\S+)$", s)
    if m:
        bound = parse_version(m.group(2))
        op = "==" if m.group(1) == "=" else m.group(1)
        return [(op, bound)] if bound else []
    # A bare version means exact equality.
    bound = parse_version(s)
    if bound:
        return [("==", bound)]
    return []


def _parse_alternatives(text: str) -> List[List[Constraint]]:
    if not text:
        return []
    alternatives: List[List[Constraint]] = []
    for raw_alt in re.split(r"\s*\|\|\s*|\s+or\s+", text, flags=re.IGNORECASE):
        alt: List[Constraint] = []
        # Split comma/semicolon/and separated clauses, but keep "a-b" ranges.
        for clause in re.split(r"\s*[,;]\s*|\s+(?=(?:<=|>=|==|=|<|>))", raw_alt):
            clause = clause.strip()
            if not clause:
                continue
            # Allow ">= 1.0 < 2.0" (space-separated operators).
            pieces = re.split(r"\s+(?=(?:<=|>=|==|=|<|>))", clause)
            for piece in pieces:
                alt.extend(_parse_clause(piece))
        if alt:
            alternatives.append(alt)
    return alternatives


def _combine_alternatives(base: List[List[Constraint]],
                         extra: List[Constraint]) -> List[List[Constraint]]:
    if not extra:
        return base
    if not base:
        return [extra]
    return [alt + extra for alt in base]


def build_version_constraints(fixed_version: Any = None,
                              affected_versions: Any = None,
                              *texts: Any) -> List[List[Constraint]]:
    """Build OR-of-AND constraints from explicit fields and free text."""
    alternatives: List[List[Constraint]] = []
    ranges_text = _coerce_ranges(affected_versions)
    if ranges_text:
        alternatives = _parse_alternatives(ranges_text)

    for text in texts:
        spec = constraint_from_text(text)
        if spec:
            parsed = _parse_alternatives(spec)
            if parsed:
                if alternatives:
                    # Title/description constraints refine every provider range.
                    alternatives = [alt + parsed[0] for alt in alternatives]
                else:
                    alternatives = parsed

    fixed = parse_version(fixed_version)
    if fixed is not None:
        alternatives = _combine_alternatives(alternatives, [("<", fixed)])
    return alternatives


def version_is_affected(installed_version: Any,
                        fixed_version: Any = None,
                        affected_versions: Any = None,
                        *texts: Any) -> Optional[bool]:
    """Return True/False if applicability is known, None if undecidable."""
    installed = parse_version(installed_version)
    if installed is None:
        return None
    alternatives = build_version_constraints(fixed_version, affected_versions, *texts)
    if not alternatives:
        return None

    def _matches(op: str, bound: Version) -> bool:
        if op == "<":
            return installed < bound
        if op == "<=":
            return installed <= bound
        if op == ">":
            return installed > bound
        if op == ">=":
            return installed >= bound
        return installed == bound

    return any(all(_matches(op, bound) for op, bound in alt)
               for alt in alternatives)


def has_version_constraints(fixed_version: Any = None,
                            affected_versions: Any = None,
                            *texts: Any) -> bool:
    return bool(build_version_constraints(fixed_version, affected_versions, *texts))


UNKNOWN_INSTALLED_NOTE = (
    "Installed version is unknown; affected-version applicability could not "
    "be confirmed."
)


def clarify_unknown_installed(description: str) -> str:
    desc = str(description or "").strip()
    if UNKNOWN_INSTALLED_NOTE in desc:
        return desc
    return f"{desc} {UNKNOWN_INSTALLED_NOTE}".strip()

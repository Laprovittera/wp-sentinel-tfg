"""Scan profiles.

Each profile is a list of ordered stages; a stage is a group of engines that
may run in parallel. Engines self-skip based on installation state, target
type (WordPress?), HTTPS availability and parameter inventory - so the plan
is adaptive, not a blind command list.
"""

from __future__ import annotations

from typing import Dict, List, Union

PROFILES: Dict[str, dict] = {
    "quick": {
        "description": "Fingerprint, WPScan, basic Nuclei and WordPress checks",
        "stages": [
            [{"engine": "nmap"}, {"engine": "httpx"}, {"engine": "dnsrecon"}],
            [{"engine": "passive_sources"}],
            [{"engine": "passive_dns"}],
            [{"engine": "wafw00f"}, {"engine": "whatweb"}, {"engine": "wappalyzer"}],
            [{"engine": "yaml_rules"}],
            [{"engine": "custom_wp"}, {"engine": "hardening"}],
            [{"engine": "wpscan"}],
            [{"engine": "intel"}],
            [{"engine": "nuclei"}],
        ],
    },
    "normal": {
        "description": "Full recon, crawling, content discovery, DAST and verification",
        "stages": [
            [{"engine": "nmap"}, {"engine": "httpx"}, {"engine": "dnsrecon"}],
            [{"engine": "passive_sources"}],
            [{"engine": "passive_dns"}],
            [{"engine": "wafw00f"}, {"engine": "whatweb"}, {"engine": "wappalyzer"}],
            [{"engine": "yaml_rules"}],
            [{"engine": "custom_wp"}, {"engine": "hardening"}],
            [{"engine": "tls_config"}],
            [{"engine": "wpscan"}],
            [{"engine": "intel"}],
            [{"engine": "katana"}, {"engine": "wapiti"}],
            [{"engine": "nuclei"}, {"engine": "nikto"}],
            [{"engine": "ffuf"}, {"engine": "wfuzz"}],
            [{"engine": "dalfox"}, {"engine": "sqlmap"}, {"engine": "sstimap"}],
        ],
    },
    "deep": {
        "description": "All engines, deep crawling, fuzzing, DAST, TLS and extensive verification",
        "stages": [
            [{"engine": "nmap"}, {"engine": "httpx"}, {"engine": "dnsrecon"},
             {"engine": "recon-ng"}],
            [{"engine": "passive_sources"}],
            [{"engine": "passive_dns"}],
            [{"engine": "wafw00f"}, {"engine": "whatweb"}, {"engine": "wappalyzer"}],
            [{"engine": "yaml_rules"}],
            [{"engine": "custom_wp"}, {"engine": "hardening"}],
            [{"engine": "tls_config"}],
            [{"engine": "wpscan"}],
            [{"engine": "intel"}],
            [{"engine": "katana"}, {"engine": "wapiti"}],
            [{"engine": "nuclei"}, {"engine": "nikto"}],
            [{"engine": "ffuf"}, {"engine": "wfuzz"}],
            [{"engine": "dalfox"}, {"engine": "sqlmap"}, {"engine": "sstimap"}],
        ],
    },
    "custom": {
        "description": "Operator-selected engines",
        "stages": [],
    },
}


def build_plan(profile: str, selected: List[str] | None = None,
               excluded: List[str] | None = None) -> List[List[dict]]:
    """Build an ordered stage plan honoring CLI selections.

    ``selected`` forces inclusion of specific engines; ``excluded`` removes
    engines. For the ``custom`` profile, only ``selected`` engines run.
    """
    excluded = set(excluded or [])
    selected = set(selected or [])
    # Keep the old custom-selection name as an alias, but never schedule the
    # standalone engine: the passive aggregator owns its one invocation now.
    if "subfinder" in selected:
        selected.discard("subfinder")
        if "subfinder" not in excluded:
            selected.add("passive_sources")
    if profile == "custom":
        if not selected:
            return []
        names = [e for e in sorted(selected) if e not in excluded]
        if "passive_dns" in names:
            earlier = ["passive_sources"] if "passive_sources" in names else []
            tail = [e for e in names if e not in earlier and e != "passive_dns"]
            stages = []
            if earlier:
                stages.append([{"engine": e} for e in earlier])
            stages.append([{"engine": "passive_dns"}] +
                          [{"engine": e} for e in tail])
            return stages
        stages = [{"engine": e} for e in names]
        return [stages]

    prof = PROFILES.get(profile, PROFILES["normal"])
    out = []
    for stage in prof["stages"]:
        items = []
        for item in stage:
            name = item["engine"]
            if name in excluded:
                continue
            items.append(item)
        if selected and items:
            # selected engines get forced in (their should_run may still skip)
            pass
        if items:
            out.append(items)
    if selected:
        # add any selected engines that are not already in the plan
        planned = {item["engine"] for stage in out for item in stage}
        for e in sorted(selected):
            if e not in planned and e not in excluded:
                out.append([{"engine": e}])
    return out


def profile_names() -> List[str]:
    return list(PROFILES.keys())

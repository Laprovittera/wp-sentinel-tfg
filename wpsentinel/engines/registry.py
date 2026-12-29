"""Engine registry - decouples the core from concrete tools.

New tools are added by subclassing BaseEngine and registering here; the
orchestrator/scheduler only see the interface.
"""

from __future__ import annotations

from typing import Dict, List, Type

from .base import BaseEngine, EngineError, NotInstalledError  # noqa: F401
from .custom_wp import CustomWpEngine
from .dalfox import DalfoxEngine
from .dnsrecon import DnsreconEngine
from .ffuf import FfufEngine
from .hardening import HardeningEngine
from .httpx import HttpxEngine
from .katana import KatanaEngine
from .nikto import NiktoEngine
from .nmap import NmapEngine
from .nuclei import NucleiEngine
from .passive_dns import PassiveDNSEngine
from .passive_sources import PassiveSourcesEngine
from .reconng import ReconngEngine
from .sqlmap import SqlmapEngine
from .sstimap import SstimapEngine
from .subfinder import SubfinderEngine
from .tls_config import TlsConfigEngine
from .wafw00f import Wafw00fEngine
from .wapiti import WapitiEngine
from .wfuzz import WfuzzEngine
from .wappalyzer import WappalyzerEngine
from .whatweb import WhatwebEngine
from .wpscan import WpscanEngine
from .yaml_rules import YamlRulesEngine

_ENGINES: Dict[str, Type[BaseEngine]] = {}


def _register(cls: Type[BaseEngine]) -> Type[BaseEngine]:
    _ENGINES[cls.name] = cls
    return cls


for _cls in (WpscanEngine, NucleiEngine, NmapEngine, HttpxEngine, KatanaEngine,
              FfufEngine, Wafw00fEngine, WhatwebEngine,
              DalfoxEngine, SqlmapEngine, CustomWpEngine, WapitiEngine,
              NiktoEngine, WfuzzEngine, DnsreconEngine, TlsConfigEngine,
             SstimapEngine, ReconngEngine, SubfinderEngine, PassiveSourcesEngine,
             PassiveDNSEngine,
             HardeningEngine,
             YamlRulesEngine, WappalyzerEngine):
    _register(_cls)


def get_engine(name: str) -> BaseEngine:
    if name not in _ENGINES:
        raise KeyError(f"Unknown engine: {name}")
    return _ENGINES[name]()


def engine_classes() -> Dict[str, Type[BaseEngine]]:
    return dict(_ENGINES)


def available_engines() -> List[BaseEngine]:
    return [cls() for cls in _ENGINES.values()]


def installed_status() -> List[dict]:
    """Dependency check used by the setup checker and UI."""
    out = []
    for cls in _ENGINES.values():
        e = cls()
        out.append({
            "name": e.name,
            "display_name": e.display_name,
            "version": e.version,
            "command": e.command,
            "capabilities": e.capabilities,
            "installed": e.is_installed(),
            "found_version": e.version_string(),
            "install_hint": e.install_hint,
            "requirements": e.requirements,
            "builtin": e.command is None,
        })
    return sorted(out, key=lambda x: (x["installed"] is False, x["name"]))

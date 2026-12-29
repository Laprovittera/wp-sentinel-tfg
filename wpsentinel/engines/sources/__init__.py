"""Passive external data sources used by the passive-source aggregator.

Each provider lives in its own module and returns the common SourceRecord
schema through SourceBase.collect().
"""

from .anubisdb import AnubisDBSource
from .certspotter import CertSpotterSource
from .censys import CensysSource
from .crtsh import CrtShSource
from .hardenize import HardenizeSource
from .meta_ct import MetaCTSource
from .mozilla_observatory import MozillaObservatorySource
from .rapiddns import RapidDNSSource
from .sitedossier import SiteDossierSource
from .subdomain_center import SubdomainCenterSource
from .wayback_cdx import WaybackCDXSource
from .webpagetest import WebPageTestSource

# Future TLS score providers; intentionally not imported or registered yet:
# CryptCheck (public HTML form with CSRF/session flow), SSL Labs/Qualys (red),
# and ImmuniWeb (pending acceptable rate/terms classification).


def available_sources():
    """Return the supported sources in a stable order; red stubs stay excluded."""
    return [
        CrtShSource(),
        SubdomainCenterSource(),
        AnubisDBSource(),
        WaybackCDXSource(),
        CertSpotterSource(),
        CensysSource(),
        MetaCTSource(),
        MozillaObservatorySource(),
        WebPageTestSource(),
        HardenizeSource(),
        SiteDossierSource(),
        RapidDNSSource(),
    ]


__all__ = [
    "AnubisDBSource", "CertSpotterSource", "CensysSource", "CrtShSource",
    "HardenizeSource", "MetaCTSource", "MozillaObservatorySource",
    "RapidDNSSource", "SiteDossierSource", "WebPageTestSource",
    "SubdomainCenterSource", "WaybackCDXSource", "available_sources",
]

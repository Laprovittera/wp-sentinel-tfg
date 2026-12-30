"""Attack-surface builder.

Aggregates everything discovered about a target into a navigable tree:

- endpoints grouped by path segment (wp-admin/, wp-content/, wp-json/, ...)
- WordPress-specific areas (REST routes, XML-RPC, login, admin, uploads)
- technologies detected per area
- findings attached to each area

This is the "attack surface" the coverage stats are measured against.
"""

from __future__ import annotations

import json
import re
import socket
import sqlite3
from pathlib import Path
from collections import defaultdict
from collections import defaultdict
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit, parse_qs

from ..config import get_config

_WP_SEGMENTS = ("wp-admin", "wp-content", "wp-json", "wp-login", "xmlrpc",
                "wp-includes", "wp-cron", "wp-trackback")
_REST_MARKERS = ("wp-json", "rest_route")


def classify_url(url: str) -> Dict[str, bool]:
    """Categorize a URL into WordPress areas for the surface tree."""
    u = urlsplit(url)
    path = u.path or "/"
    lower = path.lower()
    qs = u.query.lower()
    return {
        "root": path in ("/", ""),
        "rest": "wp-json" in lower or "rest_route" in qs,
        "xmlrpc": "xmlrpc" in lower,
        "login": "wp-login" in lower or lower.startswith("/wp-admin/") or lower == "/wp-admin",
        "admin": "/wp-admin" in lower,
        "uploads": "/wp-content/uploads" in lower,
        "plugins": "/wp-content/plugins" in lower,
        "themes": "/wp-content/themes" in lower,
        "wp_content": "/wp-content" in lower,
        "is_wp": any(s in lower for s in _WP_SEGMENTS),
    }


def build_surface(scan_id: str, db) -> Dict[str, Any]:
    endpoints = db.list_endpoints(scan_id)
    findings = db.list_findings(scan_id, limit=10000)
    techs = db.list_technologies(scan_id)

    areas: Dict[str, Dict[str, Any]] = defaultdict(lambda: {
        "name": "", "path": "/", "endpoints": 0, "findings": 0,
        "severities": defaultdict(int), "methods": set(), "techs": set(),
        "finding_ids": [], "is_wp": False,
    })
    total_sev = defaultdict(int)

    def seg(path: str) -> str:
        if path in ("/", ""):
            return "/"
        parts = [p for p in path.split("/") if p]
        first = parts[0].lower()
        if first in ("wp-admin", "wp-content", "wp-includes"):
            return f"/{parts[0]}/" + (parts[1].lower() if len(parts) > 1 else "")
        if first == "wp-json":
            return "/wp-json/"
        if "wp-login" in path:
            return "/wp-login"
        if "xmlrpc" in path:
            return "/xmlrpc"
        return f"/{parts[0]}/"

    for ep in endpoints:
        url = ep.get("url") or ""
        method = (ep.get("method") or "GET").upper()
        cls = classify_url(url)
        key = seg(urlsplit(url).path)
        area = areas[key]
        area["name"] = key
        area["path"] = key
        area["is_wp"] = area["is_wp"] or cls["is_wp"]
        area["endpoints"] += 1
        area["methods"].add(method)

    # attach findings to the deepest matching area
    f_by_area: Dict[str, List[str]] = defaultdict(list)
    for f in findings:
        url = f.get("url") or ""
        key = seg(urlsplit(url).path)
        f_by_area[key].append(f["id"])
        total_sev[f.get("severity", "info")] += 1
        areas[key]["severities"][f.get("severity", "info")] += 1
        areas[key]["findings"] += 1
    for key, ids in f_by_area.items():
        areas[key]["finding_ids"] = ids[:200]

    for t in techs:
        url = None
        for ev in (t.get("evidence") or []):
            if isinstance(ev, dict) and ev.get("url"):
                url = ev.get("url")
                break
        if url:
            key = seg(urlsplit(url).path)
            if t.get("name"):
                areas[key]["techs"].add(t.get("name", ""))

    tree = []
    for key, a in sorted(areas.items()):
        node = {
            "name": a["name"],
            "path": a["path"],
            "endpoints": a["endpoints"],
            "findings": a["findings"],
            "severities": dict(a["severities"]),
            "methods": sorted(a["methods"]),
            "is_wp": a["is_wp"],
            "techs": sorted(t for t in a["techs"] if t),
        }
        tree.append(node)

    classified = [classify_url(e.get("url") or "") for e in endpoints]
    return {
        "base_url": _base_url(db, scan_id),
        "stats": {
            "total_endpoints": len(endpoints),
            "total_findings": len(findings),
            "severities": dict(total_sev),
            "rest": sum(1 for c in classified if c["rest"]),
            "xmlrpc": sum(1 for c in classified if c["xmlrpc"]),
            "login": sum(1 for c in classified if c["login"]),
            "admin": sum(1 for c in classified if c["admin"]),
            "uploads": sum(1 for c in classified if c["uploads"]),
            "plugins": sum(1 for c in classified if c["plugins"]),
            "themes": sum(1 for c in classified if c["themes"]),
            "wordpress_areas": sum(1 for c in classified if c["is_wp"]),
            "technologies": len(techs),
            "wp_plugins": len([t for t in techs if t.get("category") == "plugin"]),
            "wp_themes": len([t for t in techs if t.get("category") == "theme"]),
        },
        "tree": tree,
    }


def build_architecture(scan_id: str, db) -> Dict[str, Any]:
    """Aggregate discovered subdomains and the target's technology stack."""
    findings = db.list_findings(scan_id, limit=10000)
    techs = db.list_technologies(scan_id)
    target = db.get_target(scan_id) or {}
    host = (target.get("host") or "").strip()

    subdomains: List[Dict[str, Any]] = []
    seen_subs: set = set()
    ports: List[Dict[str, Any]] = []
    waf: List[Dict[str, Any]] = []

    for f in findings:
        title = f.get("title") or ""
        cat = f.get("category") or ""
        if title.startswith("subfinder: subdomain ") and cat == "recon":
            sub = title[len("subfinder: subdomain "):].strip()
            sources = []
            for ev in (f.get("evidence") or []):
                if isinstance(ev, dict):
                    m = re.search(r"source:\s*([^)]+)", ev.get("body_snippet") or "")
                    if m:
                        sources = [s.strip() for s in m.group(1).split(",") if s.strip()]
                        break
            if sub and sub not in seen_subs:
                seen_subs.add(sub)
                extra = f.get("extra") or {}
                subdomains.append({
                    "host": sub,
                    "url": f.get("url") or f"https://{sub}/",
                    "sources": sources,
                    "ips": extra.get("resolved_ips") or [],
                    "alive": extra.get("alive"),
                    "http_reachable": extra.get("http_reachable"),
                })
        elif cat == "open-port":
            m = re.match(r"Open port:\s*(\d+)/(tcp|udp)\s*(?:\((\w+)\))?", title)
            if m:
                ports.append({
                    "port": int(m.group(1)),
                    "proto": m.group(2),
                    "service": m.group(3) or "",
                })
        elif cat == "waf":
            waf.append({
                "title": title,
                "url": f.get("url") or "",
                "description": f.get("description") or "",
                "severity": f.get("severity") or "info",
            })

    subdomains.sort(key=lambda s: s["host"])

    tech_groups: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    seen_names: Dict[str, Dict[str, Any]] = {}
    for t in techs:
        name = (t.get("name") or "").strip()
        if not name:
            continue
        cat = (t.get("category") or "other").strip() or "other"
        key = name.lower()
        ver = t.get("version") or ""
        src = t.get("source") or ""
        if key in seen_names:
            existing = seen_names[key]
            if ver and not existing["version"]:
                existing["version"] = ver
            if src and src not in existing["sources"]:
                existing["sources"].append(src)
            continue
        entry = {
            "name": name,
            "version": ver,
            "confidence": t.get("confidence"),
            "source": src,
            "sources": [src] if src else [],
            "category": cat,
        }
        seen_names[key] = entry
        tech_groups[cat].append(entry)
    for cat in tech_groups:
        tech_groups[cat].sort(key=lambda x: x["name"].lower())

    return {
        "host": host,
        "subdomains": subdomains,
        "tech_groups": {cat: items for cat, items in sorted(tech_groups.items())},
        "ports": sorted(ports, key=lambda p: (p["port"], p["proto"])),
        "waf": waf,
        "summary": {
            "subdomains": len(subdomains),
            "technologies": len(seen_names),
            "tech_categories": len(tech_groups),
            "ports": len(ports),
            "waf": len(waf),
        },
    }


def _base_url(db, scan_id: str) -> str:
    t = db.get_target(scan_id) or {}
    return t.get("base_url") or ""


# ---------------------------------------------------------------- DNSDumpster
#
# DNSDumpster-style enriched view: every discovered host gets its resolved
# IPv4(s), reverse DNS name, ASN (when resolvable), hosting network, the open
# services+banner product detected on it, plus the raw DNS records (A, MX, NS,
# TXT) and country/network/technology roll-ups. Pure offline aggregation over
# what the engines already wrote to disk/DB; DNS resolution happens live but is
# best-effort (cached in-memory per call).

_DNS_CACHE: Dict[str, List[str]] = {}


def _dk(name, ip):
    return f"{name}:{ip}"


def _resolve_a(host: str, timeout: float = 2.0) -> List[str]:
    key = "a:" + host
    if key in _DNS_CACHE:
        return _DNS_CACHE[key]
    ips: List[str] = []
    try:
        import dns.resolver
        for ans in dns.resolver.resolve(host, "A", lifetime=timeout):
            ips.append(str(ans))
    except Exception:
        try:
            ips = list({i[4][0] for i in socket.getaddrinfo(host, None,
                                                           socket.AF_INET)})
        except Exception:
            ips = []
    _DNS_CACHE[key] = ips
    return ips


def _resolve_ptr(ip: str) -> str:
    key = "ptr:" + ip
    if key in _DNS_CACHE:
        return _DNS_CACHE[key]
    name = ""
    try:
        import dns.reversename
        import dns.resolver
        name = str(dns.resolver.resolve(
            dns.reversename.from_address(ip), "PTR", lifetime=2)[0])
    except Exception:
        try:
            name = socket.gethostbyaddr(ip)[0]
        except Exception:
            name = ""
    _DNS_CACHE[key] = name
    return name


def _asn_for(ip: str) -> Dict[str, Any]:
    key = "asn:" + ip
    if key in _DNS_CACHE:
        return _DNS_CACHE[key]
    info: Dict[str, Any] = {"asn": "", "asn_name": "", "country": ""}
    try:
        import httpx
        r = httpx.get("https://ipinfo.io/{}/json".format(ip), timeout=4,
                      headers={"User-Agent": "wpsentinel-pro"})
        if r.status_code == 200:
            d = r.json()
            info["asn"] = (d.get("org") or "").split(" ")[0] if d.get("org") else ""
            info["asn_name"] = " ".join((d.get("org") or "").split(" ")[1:])
            info["country"] = (d.get("country") or "").upper()
            info["city"] = d.get("city") or ""
            info["region"] = d.get("region") or ""
    except Exception:
        pass
    _DNS_CACHE[key] = info
    return info


_COUNTRY_NAME_FALLBACK = {
    "united states": "US", "lithuania": "LT", "chile": "CL",
    "united kingdom": "GB", "germany": "DE", "france": "FR",
    "spain": "ES", "argentina": "AR", "brazil": "BR",
}


def _country_code_from_address(label: str) -> str:
    text = str(label or "")
    m = re.search(r"\b([A-Z]{2})-\d{3,}\b", text.upper())
    if m:
        return m.group(1)
    lines = [x.strip() for x in text.splitlines() if x.strip()]
    name = lines[-1].lower() if lines else ""
    if name in _COUNTRY_NAME_FALLBACK:
        return _COUNTRY_NAME_FALLBACK[name]
    try:
        from babel import Locale
        for code, territory in Locale("en", "US").territories.items():
            if str(territory).lower() == name:
                return str(code)
    except Exception:
        pass
    return ""


def _asn_registry_country(asn: str) -> str:
    """Best-effort ASN registration country via ARIN RDAP (cached)."""
    asn = str(asn or "").strip().upper()
    if not asn:
        return ""
    key = "asn-country:" + asn
    if key in _DNS_CACHE:
        return str(_DNS_CACHE[key])
    country = ""
    m = re.fullmatch(r"AS(\d+)", asn)
    if m:
        try:
            import httpx
            r = httpx.get(f"https://rdap.arin.net/registry/autnum/{m.group(1)}",
                          timeout=4, follow_redirects=True,
                          headers={"Accept": "application/rdap+json",
                                   "User-Agent": "wpsentinel-pro"})
            if r.status_code == 200:
                data = r.json()
                labels: List[str] = []
                def walk(entities: Any) -> None:
                    for ent in entities or []:
                        vcard = ent.get("vcardArray") if isinstance(ent, dict) else None
                        if isinstance(vcard, list) and len(vcard) > 1:
                            for item in vcard[1]:
                                if isinstance(item, list) and item and item[0] == "adr":
                                    params = item[1] if len(item) > 1 and isinstance(item[1], dict) else {}
                                    if params.get("label"):
                                        labels.append(str(params["label"]))
                        if isinstance(ent, dict):
                            walk(ent.get("entities"))
                walk(data.get("entities"))
                for label in labels:
                    country = _country_code_from_address(label)
                    if country:
                        break
        except Exception:
            pass
    _DNS_CACHE[key] = country
    return country


def _scan_work_dir(db, scan_id: str) -> Path:
    from ..config import get_config
    base = get_config().work_dir / scan_id
    return Path(base)


def _load_dnsrecon(scan_id: str, db) -> List[Dict[str, Any]]:
    out = _scan_work_dir(db, scan_id) / "dnsrecon.json"
    try:
        data = json.loads(out.read_text())
        return [r for r in data if isinstance(r, dict) and r.get("type") != "ScanInfo"]
    except Exception:
        return []


def _load_nmap_services(scan_id: str, db) -> List[Dict[str, Any]]:
    """Parse nmap.xml to (port, service, product) tuples."""
    out = _scan_work_dir(db, scan_id) / "nmap.xml"
    services = []
    try:
        import xml.etree.ElementTree as ET
        tree = ET.parse(str(out))
        for port_el in tree.iter("port"):
            number = port_el.get("portid")
            proto = port_el.get("protocol")
            serv = port_el.find("service")
            if serv is None:
                continue
            product = serv.get("product") or ""
            version = serv.get("version") or ""
            name = serv.get("name") or ""
            services.append({
                "port": int(number) if number else None,
                "proto": proto or "tcp",
                "service": name,
                "product": f"{product} {version}".strip(),
                "banner": (serv.get("extrainfo") or "").strip(),
            })
    except Exception:
        pass
    return services


def _load_endpoint_banners(scan_id: str, db) -> Dict[str, List[str]]:
    """Map host -> web banners (server, title, tech) from httpx whatweb endpoints."""
    out = {ref: [] for ref in _dnsdumpster_host_refs(scan_id, db)}
    try:
        import json as _json
        jl = _scan_work_dir(db, scan_id) / "httpx.jsonl"
        if jl.exists():
            for line in jl.read_text().splitlines():
                d = _json.loads(line)
                host = (d.get("url") or "").split("//")[-1].split("/")[0]
                bits = []
                if d.get("webserver"):
                    bits.append(d["webserver"])
                if d.get("title"):
                    bits.append("title: " + d["title"])
                for t in (d.get("tech") or [])[:5]:
                    bits.append(t)
                if bits and host in out:
                    out[host] = bits
    except Exception:
        pass
    return out


def _dnsdumpster_host_refs(scan_id: str, db) -> List[str]:
    refs = []
    rows = db.list_findings(scan_id, limit=10000)
    for f in rows:
        if (f.get("title") or "").startswith("subfinder: subdomain "):
            refs.append(f["title"][len("subfinder: subdomain "):].strip())
    refs = sorted(set(refs))
    return refs if refs else [(db.get_target(scan_id) or {}).get("host") or ""]


def build_dnsdumpster(scan_id: str, db) -> Dict[str, Any]:
    """DNSDumpster-style enriched architecture (offline + best-effort live DNS)."""
    import json as _json

    target = db.get_target(scan_id) or {}
    host = (target.get("host") or "").strip()
    authorized = target.get("authorized") is True
    arch = build_architecture(scan_id, db)

    subdomains = arch.get("subdomains", [])
    subdomains_by_host = {
        str(s.get("host") or "").strip().rstrip(".").lower(): s
        for s in subdomains if s.get("host")
    }
    subfinder_hosts = [s["host"] for s in subdomains]
    all_hosts = [host] + [h for h in subfinder_hosts if h != host]
    # Cap enrichment: DNSDumpster shows a bounded list; scanning 20k+
    # subfinder hosts with DNS+PTR+ASN lookups serially would hang the
    # endpoint. Keep the target first, then a reasonable number of subs.
    _MAX_HOSTS = 60
    all_hosts = all_hosts[:_MAX_HOSTS]
    total_subs = len(subfinder_hosts)

    services_all = _load_nmap_services(scan_id, db)
    banners_by_host = _load_endpoint_banners(scan_id, db)
    dnsrecon = _load_dnsrecon(scan_id, db)

    # ---- A Records: host -> {ip, rev_ip, asn, asn_name, country, services}
    a_records: List[Dict[str, Any]] = []
    ip_seen: Dict[str, bool] = {}
    dns_rev: Dict[str, str] = {}   # short host -> rev name (from dnsrecon PTR/A)
    for rec in dnsrecon:
        if rec.get("type") in ("AXFR", "AXFR-cut", "PTR") and rec.get("target"):
            dns_rev[rec["target"]] = rec.get("address") or ""

    import time as _time
    _deadline = _time.time() + 12.0  # hard budget for live enrichment
    seen_host_ips = set()
    for h in all_hosts:
        budget_ok = authorized and _time.time() < _deadline
        sub_info = subdomains_by_host.get(str(h).strip().rstrip(".").lower(), {})
        saved_ips = [str(ip) for ip in (sub_info.get("ips") or []) if ip]
        ips = saved_ips or (_resolve_a(h, timeout=0.8) if budget_ok else [])
        if not ips and authorized:
            ips = [h if ":" not in h else ""]
        elif not ips and h == host and target.get("ip"):
            # A literal IP supplied as the target is already stored; reusing it
            # is not a live lookup and is safe in passive-only mode.
            ips = [target["ip"]]
        ip_row = False
        for ip in ips:
            if not ip:
                continue
            ur = _asn_for(ip) if budget_ok else {}
            rev = dns_rev.get(ip) or (_resolve_ptr(ip) if budget_ok else "")
            key = f"{h}:{ip}"
            asn_code = ur.get("asn") or ""
            row = {
                "host": h,
                "ip": ip,
                "rev_ip": rev,
                "asn": asn_code,
                "asn_name": ur.get("asn_name") or "",
                "country": ur.get("country") or "",
                "asn_country": _asn_registry_country(asn_code) if (budget_ok and asn_code) else "",
                "alive": (target.get("reachable") if h == host
                          else sub_info.get("alive")),
                "sources": sub_info.get("sources") or [],
                "services": [],
            }
            if not row["ip"]:
                continue
            a_records.append(row)
            ip_row = True
            ip_seen[ip] = True
            seen_host_ips.add(key)
        # banner fallbacks per host
        if not ip_row and not ip_seen.get(h):
            a_records.append({"host": h, "ip": "", "rev_ip": "",
                              "asn": "", "asn_name": "", "country": "",
                              "alive": (target.get("reachable") if h == host
                                        else sub_info.get("alive")),
                              "sources": sub_info.get("sources") or [],
                              "services": banners_by_host.get(h, [])})

    # attach service banners to rows; nmap ports only apply to the scanned IP
    nmap_ips = {ip for ip in [target.get("ip") or ""] if ip}
    for row in a_records:
        if row.get("ip") in nmap_ips:
            # nmap ran against this exact host/IP; its ports are only valid
            # for the row that resolved to exactly that address.
            row["services"] = [
                {"port": s["port"], "proto": s["proto"],
                 "service": s["service"],
                 "product": s["product"] or s["service"],
                 "banner": s["banner"]}
                for s in services_all]
        elif not row.get("ip"):
            web = banners_by_host.get(row["host"], [])
            row["services"] = [
                {"port": None, "proto": None, "service": w, "product": w,
                 "banner": None} for w in web]
        else:
            row["services"] = []

    # ---- DNS records (A / MX / NS / TXT)
    a_dns, mx, ns, txt = [], [], [], []
    for rec in dnsrecon:
        rtype = rec.get("type")
        if rtype == "A":
            a_dns.append({"host": rec.get("name", ""), "ip": rec.get("address", "")})
        elif rtype == "AAAA":
            a_dns.append({"host": rec.get("name", ""), "ip": rec.get("address", ""),
                          "v6": True})
        elif rtype == "MX":
            mx.append({"priority": rec.get("preference") or rec.get("prio") or "",
                       "exchange": rec.get("exchange", ""),
                       "ip": rec.get("address", "")})
        elif rtype == "NS":
            ns.append({"target": rec.get("target", ""),
                       "ip": rec.get("address", "")})
        elif rtype == "TXT":
            txt.append({"text": rec.get("strings", "")})

    # roll-ups
    country_count: Dict[str, int] = defaultdict(int)
    network_count: Dict[str, Dict[str, Any]] = {}
    service_count: Dict[str, int] = defaultdict(int)
    for row in a_records:
        # Países: IP geolocation of each host/IP row. Always count the row so
        # the country totals close against summary.hosts.
        country = str(row.get("country") or "").strip().upper() or "Desconocido"
        country_count[country] += 1
        # Hosting/ASN: registration country of the ASN (not IP geolocation).
        # Keep a bucket for rows without ASN so this total closes too.
        net = (row.get("asn") or row.get("asn_name") or "").strip() or "Sin ASN"
        network_count.setdefault(net, {
            "count": 0,
            "country": (row.get("asn_country") or "Desconocido") if net != "Sin ASN" else "Desconocido",
            "asn": row.get("asn") or "",
            "name": row.get("asn_name") or "",
        })
        network_count[net]["count"] += 1
        for s in row.get("services") or []:
            svname = s.get("product") or s.get("service") or ""
            if svname:
                service_count[svname] += 1

    return {
        "host": host,
        "hosts": a_records,
        "dns": {
            "a": a_dns,
            "mx": sorted(mx, key=lambda x: str(x.get("priority") or "")),
            "ns": sorted(ns, key=lambda x: x.get("target", "")),
            "txt": txt,
        },
        "rollup": {
            "countries": dict(country_count),
            "networks": network_count,
            "services": dict(service_count),
            "total_hosts": len(a_records),
        },
        "tech_groups": arch.get("tech_groups", {}),
        "ports": arch.get("ports", []),
        "waf": arch.get("waf", []),
        "summary": {
            "hosts": len(a_records),
            "subdomains": total_subs,
            "subdomains_shown": len(all_hosts) - 1,
            "capped": total_subs > len(all_hosts) - 1,
            "records": {"a": len(a_dns), "mx": len(mx), "ns": len(ns),
                        "txt": len(txt)},
        },
    }


def _xlsx_dnsdumpster(data, fp) -> None:
    """Write a DNSDumpster-style workbook (A/MX/NS/TXT + rollups)."""
    import xlsxwriter
    wb = xlsxwriter.Workbook(fp)
    h_fmt = wb.add_format({"bold": True, "font_color": "#1FAE6D"})
    hdr = wb.add_format({"bold": True, "bg_color": "#141C20",
                         "font_color": "#E7ECEC"})
    def _sheet(name, headers, rows):
        ws = wb.add_worksheet(name)
        for c, h in enumerate(headers):
            ws.write(0, c, h, hdr)
        for r, row in enumerate(rows, start=1):
            for c, v in enumerate(row):
                ws.write(r, c, v)
        ws.autofilter(0, 0, max(len(rows), 1), len(headers) - 1)
        ws.freeze_panes(1, 0)

    hosts = data.get("hosts") or []
    _sheet("A Records", ["Host", "IP", "RevIP", "ASN", "ASN Name",
                         "Country", "Open Services"],
           [[h.get("host"), h.get("ip") or "", h.get("rev_ip") or "",
             h.get("asn") or "", h.get("asn_name") or "",
             h.get("country") or "",
             " | ".join((s.get("service") or "") for s in
                        (h.get("services") or []))] for h in hosts])
    dns = data.get("dns") or {}
    _sheet("MX Records", ["Priority", "Exchange", "IP"],
           [[r.get("priority", ""), r.get("exchange", ""),
             r.get("ip", "")] for r in dns.get("mx", [])])
    _sheet("NS Records", ["Target", "IP"],
           [[r.get("target", ""), r.get("ip", "")] for r in dns.get("ns", [])])
    _sheet("TXT Records", ["Value"],
           [[r.get("text", "")] for r in dns.get("txt", [])])
    roll = data.get("rollup") or {}
    _sheet("System Locations",
           ["Country", "Hosts"],
           [[k, v] for k, v in sorted((roll.get("countries") or {}).items(),
                                      key=lambda kv: -kv[1])])
    _sheet("Services",
           ["Service", "Count"],
           [[k, v] for k, v in sorted((roll.get("services") or {}).items(),
                                      key=lambda kv: -kv[1])][:50])
    wb.close()


def coverage(scan_id: str, db) -> Dict[str, Any]:
    """Capability coverage for a finished scan."""
    from ..engines.capabilities import (
        CAPABILITY_CATALOG, capability_status, covered_capabilities,
        missing_capabilities,
    )
    engines = db.get_engine_results(scan_id)
    findings = db.list_findings(scan_id)
    from ..core.priority import engine_finding_counts
    per_engine = engine_finding_counts(findings)
    covered = covered_capabilities(engines, findings=findings)
    missing = missing_capabilities(covered)
    matrix = capability_status()
    surface = build_surface(scan_id, db)
    total_findings = surface["stats"]["total_findings"]
    out = {
        "covered": covered,
        "missing": [{"capability": c, "description": CAPABILITY_CATALOG.get(c, "")}
                    for c in missing],
        "matrix": matrix,
        "engine_results": [{
            "engine": e["engine"], "state": e["state"],
            "findings": per_engine.get(e["engine"], 0),
            "endpoints": e.get("endpoints") or 0, "duration": e.get("duration"),
            "summary": e.get("summary") or "",
        } for e in engines],
        "summary": {
            "capabilities_covered": len(covered),
            "capabilities_missing": len(missing),
            "engines_run": len([e for e in engines if e.get("state") in ("completed", "partial")]),
            "total_findings": total_findings,
        },
    }
    return out

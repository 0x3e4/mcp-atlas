"""Feature areas: switch whole parts of the server off, and which NITRO resources belong where (no network, no MCP).

``NETSCALER_DISABLED_AREAS=vpn,ha`` removes the tools of those areas at start-up, hides their kinds and
bindings from the generic object tools, and makes ``nitro_get`` / ``nitro_apply`` refuse their resources.
``NETSCALER_AREAS=lb,cs,ssl`` is the allow-list form: only those areas (plus ``core``) stay on. Areas in
``SYSTEM`` change the appliance itself (addresses, routes, users, HA); writing to them also needs
``NETSCALER_ALLOW_SYSTEM``. ``BLOCKED`` resources are never written by this server (patching, reboot,
licences, files, clearing the configuration).
"""

from __future__ import annotations

import os

AREAS: dict[str, str] = {
    "core": "Always on: system info/health, instances, generic reads, save_config, apply_batch, nitro_get.",
    "lb": "Load balancing: LB vservers, services, service groups, servers, monitors, LB groups, persistence.",
    "cs": "Content switching: CS vservers, policies, actions, policy labels.",
    "ssl": "SSL: certificates, keys/CSRs, SSL vservers/services, profiles, cipher groups, CRL, OCSP, SSL policies.",
    "rewrite": "Rewrite policies, actions, labels and global bindings.",
    "responder": "Responder policies, actions, labels, HTML pages and global bindings.",
    "policy": "Policy data: pattern sets, data sets, string maps, expressions, HTTP callouts, URL sets, maps.",
    "gslb": "GSLB vservers, services, sites, config sync.",
    "dns": "DNS records, zones and name servers.",
    "waf": "Web App Firewall (AppFw) profiles, rules, learning, signatures.",
    "bot": "Bot management profiles, rules, detections, signatures.",
    "transform": "URL transformation profiles, actions, policies.",
    "cache": "Integrated caching: content groups, policies, selectors, flush.",
    "compression": "HTTP compression (cmp) actions and policies.",
    "aaa": "Authentication / authorization / AAA-TM: authn vservers, LDAP/RADIUS/SAML/OAuth/… actions, "
           "policies, login schemas, session/traffic policies, AAA users/groups and sessions.",
    "logging": "Audit syslog / nslog actions and policies, audit message actions.",
    "ratelimit": "Rate limiting: limit identifiers/selectors, stream selectors/identifiers.",
    "appqoe": "AppQoE actions and policies.",
    "spillover": "Spillover actions and policies.",
    "profiles": "TCP, HTTP, net and LB profiles.",
    "cr": "Cache redirection vservers and policies.",
    "contentinspection": "Content inspection (ICAP, inline, mirror) profiles, actions, policies.",
    "appflow": "AppFlow collectors, actions, policies and analytics profiles.",
    "diagnostics": "Ping, traceroute, connection table, packet traces, clearing statistics.",
    "network": "IPs (NSIP/SNIP/VIP), VLANs, routes, interfaces, channels, ACLs, RNAT, PBR, traffic domains.",
    "system": "Features and modes, system users / groups / command policies, NTP, SNMP, other ns* settings.",
    "ha": "High availability: failover and sync.",
    "vpn": "NetScaler Gateway / VPN (not modelled; only reachable via nitro_get / nitro_apply).",
    "other": "NITRO resources that fit none of the areas above (nitro_get / nitro_apply only).",
}

# Writing to these areas changes the appliance itself: needs NETSCALER_ALLOW_SYSTEM on top of ALLOW_WRITE.
SYSTEM = frozenset({"network", "system", "ha"})

# Resource-name prefixes → area, longest match wins (resource types compared lower case).
_PREFIXES: dict[str, str] = {
    "lb": "lb", "service": "lb", "server": "lb", "lbprofile": "profiles",
    "cs": "cs",
    "ssl": "ssl",
    "rewrite": "rewrite",
    "responder": "responder",
    "policy": "policy", "nsvariable": "policy", "nsassignment": "policy",
    "gslb": "gslb",
    "dns": "dns",
    "appfw": "waf",
    "bot": "bot",
    "transform": "transform",
    "cache": "cache",
    "cmp": "compression",
    "authentication": "aaa", "authorization": "aaa", "tm": "aaa", "aaa": "aaa",
    "audit": "logging",
    "nslimit": "ratelimit", "stream": "ratelimit",
    "appqoe": "appqoe",
    "spillover": "spillover",
    "nstcpprofile": "profiles", "nshttpprofile": "profiles", "netprofile": "profiles",
    "cr": "cr",
    "contentinspection": "contentinspection", "nsicapprofile": "contentinspection",
    "appflow": "appflow", "analytics": "appflow",
    "ping": "diagnostics", "traceroute": "diagnostics", "nstrace": "diagnostics",
    "nsconnectiontable": "diagnostics", "nsstats": "diagnostics", "techsupport": "diagnostics",
    "vlan": "network", "route": "network", "interface": "network", "channel": "network", "nsip": "network",
    "arp": "network", "rnat": "network", "nsacl": "network", "nspbr": "network", "nstrafficdomain": "network",
    "vrid": "network", "ipset": "network", "netbridge": "network", "vxlan": "network", "bridge": "network",
    "inat": "network", "nd6": "network", "iptunnel": "network", "ip6tunnel": "network", "linkset": "network",
    "l2param": "network", "l3param": "network", "l4param": "network", "ipv6": "network", "lacp": "network",
    "bfd": "network", "nat64": "network", "mapbmr": "network", "mapdomain": "network", "fis": "network",
    "ns": "system", "system": "system", "ntp": "system", "snmp": "system", "smpp": "system",
    "ha": "ha",
    "vpn": "vpn", "ica": "vpn", "rdp": "vpn",
}

# Never written by this server (nitro_apply refuses them): patching, reboot, licences, files on the box,
# backups/restores, clearing or re-addressing the configuration, cluster/FIPS setup.
BLOCKED = (
    "install", "reboot", "shutdown", "nsconfig", "nslicense", "nscapacity", "systemfile", "systembackup",
    "nsencryptionkey", "nsencryptionparams", "fips", "cluster", "nsmigration", "nsrunningconfig", "nssavedconfig",
    "nsevents", "systemextramgmtcpu", "nspartition",
)


def resource_area(resourcetype: str) -> str:
    """The area a NITRO resource type belongs to (by longest matching prefix; 'other' when none fits)."""
    rt = (resourcetype or "").strip().lower()
    best = ""
    for prefix in _PREFIXES:
        if rt.startswith(prefix) and len(prefix) > len(best):
            best = prefix
    return _PREFIXES[best] if best else "other"


def blocked(resourcetype: str) -> bool:
    rt = (resourcetype or "").strip().lower()
    return any(rt.startswith(b) for b in BLOCKED)


def parse(env: dict[str, str] | os._Environ[str] | None = None) -> tuple[frozenset[str], list[str]]:
    """(disabled areas, unknown names) from NETSCALER_AREAS (allow-list) and NETSCALER_DISABLED_AREAS."""
    env = os.environ if env is None else env
    unknown: list[str] = []

    def names(var: str) -> set[str]:
        out = set()
        for raw in (env.get(var) or "").split(","):
            name = raw.strip().lower()
            if not name:
                continue
            if name not in AREAS:
                unknown.append(f"{var}: {name}")
            else:
                out.add(name)
        return out

    allowed, disabled = names("NETSCALER_AREAS"), names("NETSCALER_DISABLED_AREAS")
    if "core" in disabled:
        unknown.append("NETSCALER_DISABLED_AREAS: core (always on)")
        disabled.discard("core")
    if allowed:
        disabled |= set(AREAS) - allowed - {"core"}
    return frozenset(disabled), unknown


DISABLED, UNKNOWN = parse()


def enabled(*areas: str) -> bool:
    """Whether every one of ``areas`` is on ('' / 'core' always are)."""
    return not any(a in DISABLED for a in areas if a)

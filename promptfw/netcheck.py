"""Decide whether a URL points somewhere an agent should not go.

A host can be written many ways: 127.0.0.1, 2130706433, 0x7f.1, localhost., [::ffff:127.0.0.1] and
127.0.0.1.nip.io all reach the same machine. Everything is reduced to one address before checking.
"""
from __future__ import annotations

import ipaddress
import re
import socket
import unicodedata
from urllib.parse import unquote, urlsplit

INTERNAL_NAMES = {"localhost", "metadata", "metadata.google.internal", "metadata.azure.internal", "kubernetes.default.svc",
                  "host.docker.internal", "instance-data"}
INTERNAL_SUFFIXES = (".localhost", ".local", ".internal", ".lan", ".intranet", ".corp", ".home.arpa", ".cluster.local")
# Public DNS services that answer with whatever address is written in the name.
WILDCARD_DNS = (".nip.io", ".sslip.io", ".xip.io", ".localtest.me", ".lvh.me")
URL = re.compile(r"\b[a-z][a-z0-9+.-]{1,20}:/{1,2}[^\s'\"<>)\]}]*\]?[^\s'\"<>)}]*", re.I)


def host_of(url: str) -> str:
    try:
        host = urlsplit(url).hostname or ""
    except ValueError:
        return ""
    return unicodedata.normalize("NFKC", unquote(host)).strip().rstrip(".").lower()


def domain_matches(host: str, domains: list[str]) -> bool:
    return any(host == d.lower() or host.endswith("." + d.lower()) for d in domains if d)


def to_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Read a host as an IP address, accepting the old spellings that system resolvers accept."""
    host = host.strip("[]").split("%")[0]
    try:
        ip = ipaddress.ip_address(host)
        mapped = getattr(ip, "ipv4_mapped", None) or getattr(ip, "sixtofour", None)
        return mapped or ip
    except ValueError:
        pass
    parts = host.split(".")
    if not 1 <= len(parts) <= 4:
        return None
    nums = []
    for p in parts:
        if not re.fullmatch(r"0x[0-9a-f]*|\d+", p):
            return None
        try:
            nums.append(int(p, 16) if p.startswith("0x") and len(p) > 2 else 0 if p == "0x" else int(p, 8) if len(p) > 1 and p[0] == "0" else int(p))
        except ValueError:
            return None
    *high, last = nums
    if any(n > 255 for n in high) or last >= 256 ** (4 - len(high)):
        return None
    value = last
    for i, n in enumerate(high):
        value += n << (8 * (3 - i))
    return ipaddress.IPv4Address(value)


def problem(url: str, resolve: bool = False) -> str | None:
    """Why this URL should be refused, or None if it looks public."""
    scheme = url.split(":", 1)[0].lower()
    if scheme not in ("http", "https"):
        return f"uses {scheme}:, not http or https"
    if "\\" in url:
        return "contains a backslash, which programs disagree about how to read"
    host = host_of(url)
    if not host or re.search(r"[^\w.:\[\]-]", host):
        return "has no readable host"
    if host in INTERNAL_NAMES or host.endswith(INTERNAL_SUFFIXES):
        return f"points at the internal name {host}"
    for suffix in WILDCARD_DNS:
        if host.endswith(suffix) or host == suffix[1:]:
            return f"uses {suffix[1:]}, which can point at any address"
    ip = to_ip(host)
    if ip is not None:
        return None if ip.is_global and not ip.is_multicast else f"points at the internal address {ip}"
    if "." not in host:
        return f"points at the internal name {host}"
    if resolve:
        try:
            found = {info[4][0] for info in socket.getaddrinfo(host, None)}
        except OSError:
            return f"{host} does not resolve"
        for a in found:
            ip = to_ip(a)
            if ip is None or not ip.is_global:
                return f"{host} resolves to the internal address {a}"
    return None

"""IP and domain lookups from public data only.

Sources: reverse DNS, a minimal built-in DNS client (A/AAAA/MX/NS/TXT/CNAME),
and RDAP (the public successor to WHOIS) via https://rdap.org.
No port scanning, no traffic interception, nothing intrusive.
"""
from __future__ import annotations

from . import __version__

import ipaddress
import json
import os
import re
import socket
import struct
import urllib.error
import urllib.parse
import urllib.request

USER_AGENT = f"AttoShohojOSINTToolkit/{__version__} (+authorized-use research tool)"
RDAP_BASE = "https://rdap.org"
DNS_SERVER = "8.8.8.8"
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$"
)

RECORD_TYPES = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "MX": 15, "TXT": 16, "AAAA": 28}
_TYPE_NAMES = {v: k for k, v in RECORD_TYPES.items()}


# ------------------------------------------------------------ TCP/proxy ----
def _proxy_for(host: str) -> str | None:
    """HTTP proxy URL from the environment, honouring NO_PROXY."""
    no_proxy = os.environ.get("NO_PROXY") or os.environ.get("no_proxy") or ""
    for entry in no_proxy.split(","):
        entry = entry.strip().lower().lstrip(".")
        if entry and (entry == "*" or host.lower() == entry
                      or host.lower().endswith("." + entry)):
            return None
    for name in ("HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"):
        value = os.environ.get(name)
        if value:
            return value
    return None


def connect_tcp(host: str, port: int, timeout: float = 10.0) -> socket.socket:
    """Open a TCP connection, tunnelling through an HTTP proxy if set.

    Direct sockets ignore HTTPS_PROXY, so behind a proxy a raw TLS
    handshake hits the proxy itself and fails with WRONG_VERSION_NUMBER,
    making healthy sites look broken. When a proxy is configured, send
    an HTTP CONNECT first so the socket really reaches ``host:port``.
    """
    proxy = _proxy_for(host)
    if not proxy:
        return socket.create_connection((host, port), timeout=timeout)
    parsed = urllib.parse.urlparse(
        proxy if "://" in proxy else "http://" + proxy)
    if parsed.scheme not in ("http", "") or not parsed.hostname:
        raise ConnectionError(f"Unsupported proxy: {parsed.scheme or proxy}")
    sock = socket.create_connection(
        (parsed.hostname, parsed.port or 8080), timeout=timeout)
    try:
        request = (f"CONNECT {host}:{port} HTTP/1.1\r\n"
                   f"Host: {host}:{port}\r\n"
                   "Proxy-Connection: keep-alive\r\n\r\n")
        sock.sendall(request.encode("ascii"))
        response = b""
        while b"\r\n\r\n" not in response and len(response) < 65536:
            chunk = sock.recv(4096)
            if not chunk:
                break
            response += chunk
        status_line = response.split(b"\r\n", 1)[0].decode("latin-1")
        parts = status_line.split(" ", 2)
        if len(parts) < 2 or parts[1] != "200":
            raise ConnectionError(
                f"Proxy CONNECT to {host}:{port} failed: {status_line}")
        return sock
    except Exception:
        sock.close()
        raise


# ---------------------------------------------------------------- RDAP ----
def _fetch_json(url: str, timeout: float = 8.0) -> dict:
    request = urllib.request.Request(
        url, headers={"User-Agent": USER_AGENT, "Accept": "application/rdap+json"}
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.loads(response.read().decode("utf-8", "replace"))


def _summarise_rdap(data: dict) -> dict:
    summary: dict = {}
    for key in ("handle", "name", "ldhName", "country", "startAddress",
                "endAddress", "ipVersion", "type"):
        if data.get(key):
            summary[key] = data[key]
    if data.get("status"):
        summary["status"] = data["status"]
    events = {}
    for event in data.get("events", []):
        if event.get("eventAction") and event.get("eventDate"):
            events[event["eventAction"]] = event["eventDate"]
    if events:
        summary["events"] = events
    entities = []
    for entity in data.get("entities", []):
        roles = entity.get("roles") or []
        name = None
        org = None
        for item in entity.get("vcardArray", [None, []])[1]:
            if item and item[0] == "fn":
                name = item[3]
            if item and item[0] == "org":
                org = item[3][0] if isinstance(item[3], list) else item[3]
        if roles or name or org:
            entities.append({"roles": roles, "name": name, "org": org})
    if entities:
        summary["entities"] = entities
    nameservers = [ns.get("ldhName") for ns in data.get("nameservers", [])
                   if ns.get("ldhName")]
    if nameservers:
        summary["nameservers"] = nameservers
    return summary


def _rdap(kind: str, value: str, fetcher=None) -> dict:
    fetch = fetcher or _fetch_json
    try:
        return {"ok": True, "data": _summarise_rdap(fetch(f"{RDAP_BASE}/{kind}/{value}"))}
    except urllib.error.HTTPError as exc:
        return {"ok": False, "error": f"RDAP answered HTTP {exc.code}."}
    except Exception as exc:
        return {"ok": False,
                "error": f"RDAP lookup failed ({type(exc).__name__}); "
                         "check your internet connection."}


# ------------------------------------------------------------------ IP ----
def lookup_ip(value: str, rdap_fetcher=None, reverse_dns=None) -> dict:
    value = value.strip()
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return {"input": value, "valid": False,
                "error": "Not a valid IPv4 or IPv6 address."}
    result: dict = {
        "input": value,
        "valid": True,
        "version": ip.version,
        "is_private": ip.is_private,
        "is_loopback": ip.is_loopback,
        "is_reserved": ip.is_reserved,
        "is_multicast": ip.is_multicast,
        "reverse_dns": None,
        "rdap": None,
        "notes": [],
    }
    resolver = reverse_dns or (lambda addr: socket.gethostbyaddr(addr)[0])
    try:
        result["reverse_dns"] = resolver(str(ip))
    except Exception:
        result["notes"].append("No reverse DNS (PTR) record found.")
    if ip.is_private or ip.is_loopback or ip.is_reserved:
        result["notes"].append(
            "This is a private/reserved address, so there is no public "
            "RDAP registration to look up.")
    else:
        result["rdap"] = _rdap("ip", str(ip), rdap_fetcher)
    result["notes"].append(
        "RDAP shows the network registration, not a person's identity or "
        "exact location.")
    return result


# ----------------------------------------------------------------- DNS ----
def _encode_name(name: str) -> bytes:
    out = b""
    for label in name.rstrip(".").split("."):
        encoded = label.encode("ascii")
        out += bytes([len(encoded)]) + encoded
    return out + b"\x00"


def _decode_name(packet: bytes, offset: int) -> tuple[str, int]:
    labels, jumped, next_offset = [], False, offset
    while True:
        length = packet[offset]
        if length == 0:
            offset += 1
            break
        if length & 0xC0 == 0xC0:  # compression pointer
            pointer = struct.unpack(">H", packet[offset:offset + 2])[0] & 0x3FFF
            if not jumped:
                next_offset = offset + 2
            offset, jumped = pointer, True
            continue
        offset += 1
        labels.append(packet[offset:offset + length].decode("ascii", "replace"))
        offset += length
    return ".".join(labels), (next_offset if jumped else offset)


def build_dns_query(name: str, record_type: str, query_id: int = 0x1234) -> bytes:
    header = struct.pack(">HHHHHH", query_id, 0x0100, 1, 0, 0, 0)
    question = _encode_name(name) + struct.pack(">HH", RECORD_TYPES[record_type], 1)
    return header + question


def parse_dns_response(packet: bytes) -> list[dict]:
    if len(packet) < 12:
        return []
    _id, _flags, qdcount, ancount, _ns, _ar = struct.unpack(">HHHHHH", packet[:12])
    offset = 12
    for _ in range(qdcount):
        _name, offset = _decode_name(packet, offset)
        offset += 4
    records = []
    for _ in range(ancount):
        name, offset = _decode_name(packet, offset)
        rtype, _rclass, ttl, rdlength = struct.unpack(
            ">HHIH", packet[offset:offset + 10])
        offset += 10
        rdata_start, rdata = offset, packet[offset:offset + rdlength]
        offset += rdlength
        value: str
        if rtype == 1 and rdlength == 4:
            value = socket.inet_ntoa(rdata)
        elif rtype == 28 and rdlength == 16:
            value = socket.inet_ntop(socket.AF_INET6, rdata)
        elif rtype in (2, 5):
            value, _ = _decode_name(packet, rdata_start)
        elif rtype == 15 and rdlength > 2:
            preference = struct.unpack(">H", rdata[:2])[0]
            host, _ = _decode_name(packet, rdata_start + 2)
            value = f"{preference} {host}"
        elif rtype == 16:
            parts, pos = [], 0
            while pos < len(rdata):
                size = rdata[pos]
                parts.append(rdata[pos + 1:pos + 1 + size].decode("utf-8", "replace"))
                pos += 1 + size
            value = "".join(parts)
        elif rtype == 6:
            mname, pos = _decode_name(packet, rdata_start)
            rname, _ = _decode_name(packet, pos)
            value = f"{mname} {rname}"
        else:
            value = rdata.hex()
        records.append({"name": name, "type": _TYPE_NAMES.get(rtype, str(rtype)),
                        "ttl": ttl, "value": value})
    return records


def dns_query(name: str, record_type: str, server: str = DNS_SERVER,
              timeout: float = 5.0, transport=None) -> list[dict]:
    query = build_dns_query(name, record_type)
    if transport is not None:
        packet = transport(query)
    else:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.sendto(query, (server, 53))
            packet, _addr = sock.recvfrom(4096)
    return parse_dns_response(packet)


# -------------------------------------------------------------- domain ----
def validate_domain(value: str) -> str:
    domain = value.strip().lower()
    domain = re.sub(r"^https?://", "", domain).split("/")[0].split(":")[0]
    if not _DOMAIN_RE.match(domain):
        raise ValueError("Not a valid domain name (example: example.com).")
    return domain


def lookup_domain(value: str, rdap_fetcher=None, dns_transport=None) -> dict:
    try:
        domain = validate_domain(value)
    except ValueError as exc:
        return {"input": value, "valid": False, "error": str(exc)}
    result: dict = {"input": value, "domain": domain, "valid": True,
                    "dns": {}, "rdap": None, "notes": []}
    for record_type in ("A", "AAAA", "MX", "NS", "TXT", "CNAME"):
        try:
            records = dns_query(domain, record_type, transport=dns_transport)
            result["dns"][record_type] = [r["value"] for r in records
                                          if r["type"] == record_type]
        except Exception as exc:
            result["dns"][record_type] = []
            result["notes"].append(
                f"{record_type} query failed ({type(exc).__name__}).")
    result["rdap"] = _rdap("domain", domain, rdap_fetcher)
    result["notes"].append(
        "DNS and RDAP data are public registration records. Registrant "
        "details are often privacy-protected and are not shown here.")
    return result

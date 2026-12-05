from __future__ import annotations

import ipaddress
import asyncio
import socket
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

import yaml


class OutOfScope(Exception):
    pass


def normalize(target: str) -> str:
    if not isinstance(target, str):
        return ""
    value = target.strip()
    if not value or any(ord(char) < 32 for char in value):
        return ""
    try:
        ip = ipaddress.ip_address(value)
        if getattr(ip, "scope_id", None):
            return ""
        return ip.compressed
    except ValueError:
        pass
    if "://" not in value:
        value = "//" + value
    try:
        parsed = urlsplit(value)
        if parsed.scheme and parsed.scheme.lower() not in {"http", "https"}:
            return ""
        if not parsed.netloc or parsed.username is not None or parsed.password is not None:
            return ""
        port = parsed.port
        if port is not None and not 1 <= port <= 65535:
            return ""
        host = parsed.hostname or ""
    except ValueError:
        return ""
    host = host.rstrip(".").lower()
    if not host:
        return ""
    try:
        ip = ipaddress.ip_address(host)
        if getattr(ip, "scope_id", None):
            return ""
        return ip.compressed
    except ValueError:
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError:
            return ""
        if len(host) > 253:
            return ""
        labels = host.split(".")
        if any(not label or len(label) > 63 or label.startswith("-") or
               label.endswith("-") or not all(c.isalnum() or c == "-" for c in label)
               for label in labels):
            return ""
        return host


def _match(host: str, pattern: str) -> bool:
    pattern = pattern.strip().lower().rstrip(".")
    if pattern.startswith("*."):
        base = normalize(pattern[2:])
        if not base:
            return False
        return host.endswith("." + base) and host != base
    normalized = normalize(pattern)
    if not normalized:
        return False
    return host == normalized


@dataclass
class Scope:
    program: str = ""
    allow: list[str] = field(default_factory=list)
    deny: list[str] = field(default_factory=list)
    cidrs: list = field(default_factory=list)
    cloud: dict = field(default_factory=dict)
    auth: dict = field(default_factory=dict)

    def check(self, target: str) -> str:
        host = normalize(target)
        if not host:
            raise OutOfScope(f"unparseable: {target!r}")
        if any(_match(host, d) for d in self.deny):
            raise OutOfScope(f"{host} denied")
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            ip = None
        if ip is not None and self._ip_denied(ip):
            raise OutOfScope(f"{host} denied")
        if ip is not None:
            if any(ip in n for n in self.cidrs):
                return host
            raise OutOfScope(f"{host} not in CIDR")
        if any(_match(host, a) for a in self.allow):
            return host
        raise OutOfScope(f"{host} not allowed")

    def _ip_denied(self, ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
        for value in self.deny:
            try:
                if ip in ipaddress.ip_network(value, strict=False):
                    return True
            except ValueError:
                continue
        return False

    def validate_addresses(self, host: str, addresses: list[str]) -> list[str]:
        host = self.check(host)
        if not addresses:
            raise OutOfScope(f"{host} did not resolve to an address")
        validated = []
        for value in addresses:
            try:
                address = ipaddress.ip_address(value.split("%", 1)[0])
            except ValueError as exc:
                raise OutOfScope(f"{host} resolved to an invalid IP address") from exc
            if self._ip_denied(address):
                raise OutOfScope(f"{host} resolved to denied address {address}")
            explicitly_allowed = any(address in network for network in self.cidrs)
            if not address.is_global and not explicitly_allowed:
                raise OutOfScope(
                    f"{host} resolved to non-public address {address}; add its CIDR explicitly"
                )
            validated.append(address.compressed)
        return validated

    async def resolve_addresses(self, host: str, port: int = 443) -> list[str]:
        host = self.check(host)
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            ip = None
        if ip is not None:
            return self.validate_addresses(host, [ip.compressed])
        try:
            records = await asyncio.get_running_loop().getaddrinfo(
                host, port, type=socket.SOCK_STREAM
            )
        except (OSError, socket.gaierror) as exc:
            raise OutOfScope(f"{host} DNS resolution failed: {exc}") from exc
        addresses = list(dict.fromkeys(item[4][0] for item in records))
        return self.validate_addresses(host, addresses)

    def allows(self, target: str) -> bool:
        try:
            self.check(target)
            return True
        except OutOfScope:
            return False

    def roots(self) -> list[str]:
        roots = set()
        for allowed in self.allow:
            if allowed.startswith("*."):
                continue
            host = normalize(allowed)
            if host and not any(_match(host, denied) for denied in self.deny):
                roots.add(host)
        return sorted(roots)

    def recon_roots(self) -> list[str]:
        roots = {
            host for host in (normalize(a[2:]) for a in self.allow if a.startswith("*."))
            if host and not any(_match(host, denied) for denied in self.deny)
        }
        return sorted(roots - set(self.roots()))

    def is_recon_seed(self, target: str) -> bool:
        host = normalize(target)
        return bool(host and host in self.recon_roots())


def load(path) -> Scope:
    data = yaml.safe_load(Path(path).read_text()) or {}
    cidrs = []
    for c in data.get("allow_cidrs") or []:
        try:
            cidrs.append(ipaddress.ip_network(str(c), strict=False))
        except ValueError as exc:
            raise ValueError(f"invalid allow_cidrs entry: {c!r}") from exc
    allow = [str(a) for a in (data.get("allow") or [])]
    deny = [str(d) for d in (data.get("deny") or [])]
    for pattern in allow + deny:
        candidate = pattern[2:] if pattern.startswith("*.") else pattern
        if any(char in candidate for char in ("://", "/", "?", "#", "@")):
            try:
                ipaddress.ip_network(candidate, strict=False)
            except ValueError as exc:
                raise ValueError(f"scope entries must be host patterns, not URLs: {pattern!r}") from exc
        if not normalize(candidate):
            try:
                ipaddress.ip_network(candidate, strict=False)
            except ValueError as exc:
                raise ValueError(f"invalid scope pattern: {pattern!r}") from exc
    return Scope(
        program=str(data.get("program") or ""),
        allow=allow,
        deny=deny,
        cidrs=cidrs,
        cloud=data.get("cloud") or {},
        auth=data.get("auth") or {},
    )

#!/usr/bin/env python3
#
# app/manager/settings.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Validation of the public address and the trusted proxies; nothing is trusted by default."""

import ipaddress
import re
from collections.abc import Iterable
from dataclasses import dataclass
from urllib.parse import urlsplit

MAX_TRUSTED_PROXIES = 16
MAX_URL = 300
URL_RULE = (
    "Use the https address of the reverse proxy, such as https://mail.example.test, with a valid port and "
    "without path, query or credentials."
)
LOOPBACK_HOSTS = ("localhost", "127.0.0.1", "::1")
IPV6_SOURCE_PREFIX = 64
DEFAULT_PORTS = {"https": 443, "http": 80}
LABEL = r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?"
NETLOC = re.compile(rf"(?:\[[0-9a-f:.]+\]|{LABEL}(?:\.{LABEL})*\.?)(?::[0-9]+)?", re.IGNORECASE)

type Address = ipaddress.IPv4Address | ipaddress.IPv6Address


def _address(value: str) -> Address:
    address = ipaddress.ip_address(value)
    mapped = getattr(address, "ipv4_mapped", None)
    return mapped or address


@dataclass(frozen=True)
class Settings:
    """`public_origin` None keeps every route except liveness closed."""

    public_origin: str | None = None
    public_host: str | None = None
    trusted_proxies: frozenset[Address] = frozenset()

    @classmethod
    def parse(cls, url: str | None = None, proxies: Iterable[str] = ()) -> Settings:
        """Raise ValueError on an unsafe or malformed value."""
        origin = host = None
        if url := (url or "").strip():
            # urlsplit drops tabs and newlines silently, so they are refused before it sees them.
            if len(url) > MAX_URL or not url.isascii() or not url.isprintable() or " " in url:
                raise ValueError(URL_RULE)
            try:
                parts = urlsplit(url)
                port = parts.port
                bracketed = parts.netloc.startswith("[")
                name = ipaddress.IPv6Address(parts.hostname).compressed if bracketed else parts.hostname
            except ValueError as error:
                raise ValueError(URL_RULE) from error
            secure = parts.scheme == "https" or (parts.scheme == "http" and parts.hostname in LOOPBACK_HOSTS)
            if (
                not secure
                or not parts.hostname
                or parts.username is not None
                or parts.path not in ("", "/")
                or parts.query
                or parts.fragment
                or port == 0
                or not NETLOC.fullmatch(parts.netloc)
            ):
                raise ValueError(URL_RULE)
            host = f"[{name}]" if bracketed else name
            if port not in (None, DEFAULT_PORTS[parts.scheme]):
                host = f"{host}:{port}"
            origin = f"{parts.scheme}://{host}"
        items = [item.strip() for item in proxies if item.strip()]
        try:
            trusted = frozenset(_address(item) for item in items)
        except ValueError as error:
            message = "Trusted proxies are single IP addresses."
            raise ValueError(message) from error
        if len(trusted) > MAX_TRUSTED_PROXIES:
            message = f"List at most {MAX_TRUSTED_PROXIES} trusted proxies."
            raise ValueError(message)
        if any(proxy.is_loopback or proxy.is_unspecified for proxy in trusted):
            message = "Loopback and unspecified addresses cannot be trusted proxies."
            raise ValueError(message)
        return cls(origin, host, trusted)

    def source(self, peer: str, forwarded_for: list[str]) -> str:
        """The throttling source: the peer, or the last untrusted hop a trusted proxy reports."""
        try:
            address = _address(peer)
        except ValueError:
            return "unknown"
        if address in self.trusted_proxies:
            for hop in reversed(",".join(forwarded_for).split(",")):
                try:
                    candidate = _address(hop.strip())
                except ValueError:
                    break
                address = candidate
                if candidate not in self.trusted_proxies:
                    break
        if isinstance(address, ipaddress.IPv6Address):
            return str(ipaddress.ip_network((address, IPV6_SOURCE_PREFIX), strict=False))
        return str(address)

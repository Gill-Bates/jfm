#!/usr/bin/env python3
#
# app/manager/settings.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Explicit public URL and trusted proxies; nothing is trusted by default."""

import ipaddress
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass
from urllib.parse import urlsplit

PUBLIC_URL = "JFM_PUBLIC_URL"
TRUSTED_PROXIES = "JFM_TRUSTED_PROXIES"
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
    def from_env(cls, environ: Mapping[str, str] | None = None) -> Settings:
        """Raise ValueError on an unsafe or malformed value."""
        environ = os.environ if environ is None else environ
        origin = host = None
        if url := environ.get(PUBLIC_URL, "").strip():
            message = f"{PUBLIC_URL} must be an https origin with a valid port and without path, query or credentials"
            # urlsplit drops tabs and newlines silently, so they are refused before it sees them.
            if not url.isascii() or not url.isprintable() or " " in url:
                raise ValueError(message)
            try:
                parts = urlsplit(url)
                port = parts.port
                bracketed = parts.netloc.startswith("[")
                name = ipaddress.IPv6Address(parts.hostname).compressed if bracketed else parts.hostname
            except ValueError as error:
                raise ValueError(message) from error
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
                raise ValueError(message)
            host = f"[{name}]" if bracketed else name
            if port not in (None, DEFAULT_PORTS[parts.scheme]):
                host = f"{host}:{port}"
            origin = f"{parts.scheme}://{host}"
        try:
            proxies = frozenset(
                _address(item.strip()) for item in environ.get(TRUSTED_PROXIES, "").split(",") if item.strip()
            )
        except ValueError as error:
            message = f"{TRUSTED_PROXIES} must list single IP addresses"
            raise ValueError(message) from error
        if any(proxy.is_loopback or proxy.is_unspecified for proxy in proxies):
            message = f"{TRUSTED_PROXIES} must not list loopback or unspecified addresses"
            raise ValueError(message)
        return cls(origin, host, proxies)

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

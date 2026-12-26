"""Strict SSRF validation for user-supplied checkout URLs and subresource requests."""

from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlsplit, urlunsplit

MAX_URL_LENGTH = 1024
_BLOCKED_HOST_SUFFIXES = (".localhost", ".local", ".internal", ".home.arpa", ".lan", ".arpa")
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")


class SSRFError(ValueError):
    """Raised when a URL fails strict public-target validation."""


def _is_forbidden_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return _is_forbidden_ip(ip_obj.ipv4_mapped)
    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        return True
    if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in _CGNAT_NET:
        return True
    return False


def _is_ip_literal(hostname: str) -> bool:
    try:
        ipaddress.ip_address(hostname.strip("[]"))
        return True
    except ValueError:
        return False


def _resolve_and_check(hostname: str, port: int) -> None:
    try:
        infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise SSRFError(f"DNS resolution failed for host '{hostname}': {exc}") from exc

    if not infos:
        raise SSRFError(f"Host '{hostname}' did not resolve to any IP addresses.")

    for info in infos:
        addr = info[4][0]
        try:
            ip_obj = ipaddress.ip_address(addr)
        except ValueError as exc:
            raise SSRFError(f"Invalid resolved IP address '{addr}' for host '{hostname}'.") from exc
        if _is_forbidden_ip(ip_obj):
            raise SSRFError(
                f"Host '{hostname}' resolves to non-public IP address ({addr}); scanning blocked."
            )


def is_public_hostname(hostname: str | None) -> bool:
    """Return True iff hostname is a syntactically valid public DNS name resolving solely to public IPs."""
    if not hostname:
        return False
    host = hostname.strip().lower().rstrip(".")
    if not host or len(host) > 253:
        return False
    if host == "localhost" or host.endswith(_BLOCKED_HOST_SUFFIXES):
        return False
    if _is_ip_literal(host):
        return False
    if "." not in host:
        return False
    try:
        _resolve_and_check(host, 443)
    except SSRFError:
        return False
    return True


def validate_target_url(raw_url: str, *, allow_private_for_testing: bool = False) -> str:
    """Validate and normalize a target checkout URL.

    By default enforces https://, default port 443, no userinfo, no raw IP literals,
    no local/internal domains, and DNS resolution strictly to globally routable public IPs.
    """
    if not isinstance(raw_url, str):
        raise SSRFError("URL must be a string.")
    cleaned = raw_url.strip()
    if not cleaned:
        raise SSRFError("Please enter a payment or checkout page URL.")
    if len(cleaned) > MAX_URL_LENGTH:
        raise SSRFError(f"URL exceeds maximum length of {MAX_URL_LENGTH} characters.")
    if any(ch in cleaned for ch in ("\r", "\n", "\t", " ")):
        raise SSRFError("URL contains invalid whitespace or control characters.")

    parts = urlsplit(cleaned)
    scheme = parts.scheme.lower()
    if allow_private_for_testing:
        if scheme not in ("https", "http"):
            raise SSRFError("Only http:// or https:// URLs are allowed in test mode.")
    else:
        if scheme != "https":
            raise SSRFError("Only https:// payment page URLs are permitted.")

    if parts.username is not None or parts.password is not None:
        raise SSRFError("Embedded credentials in URLs are not permitted.")

    hostname = (parts.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        raise SSRFError("URL must include a valid hostname.")

    port = parts.port
    if not allow_private_for_testing:
        if port not in (None, 443):
            raise SSRFError("Only default HTTPS port 443 is permitted.")
        if _is_ip_literal(hostname):
            raise SSRFError("Raw IP address URLs are not permitted; provide a domain name.")
        if hostname == "localhost" or hostname.endswith(_BLOCKED_HOST_SUFFIXES):
            raise SSRFError(f"Internal or localhost hostname '{hostname}' is not permitted.")
        if "." not in hostname:
            raise SSRFError("Hostname must be a fully qualified public domain name.")
        _resolve_and_check(hostname, 443)

    path = parts.path or "/"
    netloc = hostname if port is None or (scheme == "https" and port == 443) or (scheme == "http" and port == 80) else f"{hostname}:{port}"
    return urlunsplit((scheme, netloc, path, parts.query, ""))

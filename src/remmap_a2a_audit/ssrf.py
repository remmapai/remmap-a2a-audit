"""SSRF-safe URL validation and bounded live HTTPS fetcher for A2A Agent Cards."""

from __future__ import annotations

import ipaddress
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any

# CGNAT (RFC 6598, including Tailscale 100.64.0.0/10) and cloud metadata ranges
CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
CLOUD_METADATA_IPS = {
    ipaddress.ip_address("169.254.169.254"),
    ipaddress.ip_address("169.254.170.2"),
    ipaddress.ip_address("100.100.100.200"),
    ipaddress.ip_address("fd00:ec2::254"),
}
INTERNAL_HOST_SUFFIXES = (
    ".local",
    ".localhost",
    ".internal",
    ".lan",
    ".home",
    ".home.arpa",
    ".corp",
    ".localdomain",
    ".ts.net",
)
INTERNAL_HOSTNAMES = {
    "localhost",
    "metadata.google.internal",
    "metadata.goog",
    "metadata",
    "instance-data",
    "host.docker.internal",
    "kubernetes.default.svc",
}


class SsrfBlockedError(ValueError):
    """Raised when a URL or resolved IP fails SSRF safety checks."""


def is_blocked_ip(ip_str: str) -> tuple[bool, str]:
    """Return (blocked, reason) for an IPv4/IPv6 literal."""
    try:
        ip = ipaddress.ip_address(ip_str.strip("[]"))
    except ValueError:
        return False, ""
    if ip in CLOUD_METADATA_IPS:
        return True, f"cloud metadata IP ({ip})"
    if ip.is_loopback:
        return True, f"loopback IP ({ip})"
    if ip.is_link_local:
        return True, f"link-local IP ({ip})"
    if ip.is_private:
        return True, f"private IP ({ip})"
    if ip.is_multicast:
        return True, f"multicast IP ({ip})"
    if ip.is_reserved or ip.is_unspecified:
        return True, f"reserved/unspecified IP ({ip})"
    if isinstance(ip, ipaddress.IPv4Address) and ip in CGNAT_NET:
        return True, f"CGNAT/shared-address-space IP ({ip})"
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return is_blocked_ip(str(ip.ipv4_mapped))
    return False, ""


def is_blocked_host_static(hostname: str) -> tuple[bool, str]:
    """Static (offline) check for loopback, private IP literals, and internal hostnames."""
    host = hostname.strip().rstrip(".").lower()
    if not host:
        return True, "empty hostname"
    if host in INTERNAL_HOSTNAMES:
        return True, f"internal hostname ({host})"
    if any(host.endswith(suf) for suf in INTERNAL_HOST_SUFFIXES):
        return True, f"internal/local domain ({host})"
    blocked, reason = is_blocked_ip(host)
    if blocked:
        return True, reason
    return False, ""


def validate_url_live(url: str) -> tuple[urllib.parse.ParseResult, list[str]]:
    """Validate URL scheme, hostname, and all resolved DNS A/AAAA addresses before connecting."""
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https":
        raise SsrfBlockedError(f"Live fetch requires https:// scheme (got {parsed.scheme or 'none'})")
    hostname = parsed.hostname
    if not hostname:
        raise SsrfBlockedError("URL has no hostname")
    blocked, reason = is_blocked_host_static(hostname)
    if blocked:
        raise SsrfBlockedError(f"Blocked host '{hostname}': {reason}")
    port = parsed.port or 443
    try:
        infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise SsrfBlockedError(f"DNS resolution failed for '{hostname}': {exc}") from exc
    resolved: list[str] = []
    for info in infos:
        ip_str = info[4][0]
        ip_blocked, ip_reason = is_blocked_ip(ip_str)
        if ip_blocked:
            raise SsrfBlockedError(f"Host '{hostname}' resolved to blocked address: {ip_reason}")
        if ip_str not in resolved:
            resolved.append(ip_str)
    if not resolved:
        raise SsrfBlockedError(f"Host '{hostname}' resolved to no addresses")
    return parsed, resolved


@dataclass
class LiveFetchResult:
    requested_url: str
    final_url: str
    status: int
    headers: dict[str, str]
    body: str
    redirect_chain: list[str]


class _SsrfSafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self, max_redirects: int = 3) -> None:
        super().__init__()
        self.max_redirects = max_redirects
        self.chain: list[str] = []

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        if len(self.chain) >= self.max_redirects:
            raise SsrfBlockedError(f"Exceeded maximum redirects ({self.max_redirects})")
        resolved_new = urllib.parse.urljoin(req.full_url, newurl)
        validate_url_live(resolved_new)
        self.chain.append(resolved_new)
        return super().redirect_request(req, fp, code, msg, headers, resolved_new)


def fetch_agent_card_live(
    target: str,
    *,
    timeout: float = 10.0,
    max_bytes: int = 512 * 1024,
    max_redirects: int = 3,
) -> LiveFetchResult:
    """SSRF-safe live fetch of an A2A Agent Card URL or origin."""
    parsed = urllib.parse.urlparse(target)
    candidate_urls: list[str]
    if parsed.path in ("", "/"):
        base = f"{parsed.scheme}://{parsed.netloc}"
        candidate_urls = [
            f"{base}/.well-known/agent-card.json",
            f"{base}/.well-known/agent.json",
        ]
    else:
        candidate_urls = [target]

    ctx = ssl.create_default_context()
    last_error: Exception | None = None
    for url in candidate_urls:
        validate_url_live(url)
        redirect_handler = _SsrfSafeRedirectHandler(max_redirects=max_redirects)
        opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=ctx),
            redirect_handler,
        )
        req = urllib.request.Request(
            url,
            headers={
                "Accept": "application/json",
                "User-Agent": "remmap-a2a-audit/0.1.0 (+https://remmap.com/tools)",
            },
        )
        try:
            with opener.open(req, timeout=timeout) as resp:
                raw = resp.read(max_bytes + 1)
                if len(raw) > max_bytes:
                    raise ValueError(f"Agent Card response exceeded {max_bytes} byte limit")
                hdrs = {k.lower(): v for k, v in resp.headers.items()}
                return LiveFetchResult(
                    requested_url=url,
                    final_url=resp.geturl(),
                    status=int(getattr(resp, "status", 200)),
                    headers=hdrs,
                    body=raw.decode("utf-8", errors="replace"),
                    redirect_chain=redirect_handler.chain,
                )
        except urllib.error.HTTPError as exc:
            last_error = exc
            if exc.code == 404 and url != candidate_urls[-1]:
                continue
            raise
    assert last_error is not None
    raise last_error

import ipaddress
import os
import re
import socket
from urllib.parse import urlparse

import requests
from requests.adapters import HTTPAdapter
from urllib3.connection import HTTPConnection, HTTPSConnection
from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool

ALLOWED_PORTS = {80, 443}
_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.\-]*://")

# Python's is_global wrongly treats these IPv6 ranges as public, but they carry an
# IPv4 address inside:
#  - NAT64 (64:ff9b::/96): used on mobile / IPv6-only networks. The real destination
#    is the IPv4 address in the last 32 bits, so we judge THAT address.
#  - old IPv4-compatible form (::/96): never needed today, always refused.
_NAT64 = ipaddress.ip_network("64:ff9b::/96")
_V4_COMPATIBLE = ipaddress.ip_network("::/96")


class TargetError(Exception):
    """URL is invalid or points somewhere we refuse to scan."""

    def __init__(self, message: str, status_code: int = 400):
        super().__init__(message)
        self.message = message
        self.status_code = status_code


def is_public_ip(value: str) -> bool:
    ip = ipaddress.ip_address(value.split("%")[0])
    if ip.version == 6:
        if ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        elif ip in _NAT64:
            # 64:ff9b::7f00:1 hides 127.0.0.1 (blocked); 64:ff9b::a335:4c56 hides a public address (allowed)
            ip = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
        elif ip in _V4_COMPATIBLE:
            return False
    if ip.is_multicast:
        return False
    return ip.is_global


def validate_target(raw: str) -> str:
    """Normalise the URL and refuse anything that points to a non-public address."""
    raw = (raw or "").strip()
    if not raw:
        raise TargetError("URL is required")

    if not _SCHEME_RE.match(raw):
        raw = "https://" + raw

    try:
        parsed = urlparse(raw)
        host = parsed.hostname
        port = parsed.port
    except ValueError:
        raise TargetError("Invalid URL")

    if parsed.scheme not in ("http", "https") or not host:
        raise TargetError("Only http:// and https:// URLs are allowed")
    if parsed.username or parsed.password:
        raise TargetError("Credentials in URL are not allowed")

    port = port or (443 if parsed.scheme == "https" else 80)
    if port not in ALLOWED_PORTS:
        raise TargetError("Only ports 80 and 443 are allowed")

    try:
        infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, UnicodeError):
        # UnicodeError happens for hostnames that cannot be encoded (e.g. empty labels)
        raise TargetError("Could not resolve host")

    for info in infos:
        if not is_public_ip(info[4][0]):
            raise TargetError(
                "Scanning private or internal addresses is not allowed", 403
            )

    return raw


# ------------------------------------------------ connection-time IP check
def _check_peer(sock):
    ip = sock.getpeername()[0]
    if not is_public_ip(ip):
        sock.close()
        raise OSError("Blocked connection to a non-public address")


class _SafeHTTPConnection(HTTPConnection):
    def _new_conn(self):
        sock = super()._new_conn()
        _check_peer(sock)
        return sock


class _SafeHTTPSConnection(HTTPSConnection):
    def _new_conn(self):
        sock = super()._new_conn()
        _check_peer(sock)
        return sock


class _SafeHTTPPool(HTTPConnectionPool):
    ConnectionCls = _SafeHTTPConnection


class _SafeHTTPSPool(HTTPSConnectionPool):
    ConnectionCls = _SafeHTTPSConnection


class _SafeAdapter(HTTPAdapter):
    def init_poolmanager(self, *args, **kwargs):
        super().init_poolmanager(*args, **kwargs)
        self.poolmanager.pool_classes_by_scheme = {
            "http": _SafeHTTPPool,
            "https": _SafeHTTPSPool,
        }


def make_safe_session() -> requests.Session:
    session = requests.Session()
    session.trust_env = False  # ignore proxy env vars and .netrc (a proxy would hide the real peer IP)
    # trust_env=False also skips the CA-bundle env vars, so honour them explicitly
    # (needed on networks that use a custom/inspection CA).
    ca_bundle = os.environ.get("REQUESTS_CA_BUNDLE") or os.environ.get("CURL_CA_BUNDLE")
    session.verify = ca_bundle if ca_bundle else True
    adapter = _SafeAdapter(max_retries=0)
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    return session

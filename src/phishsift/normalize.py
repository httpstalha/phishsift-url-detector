"""URL parsing / normalisation. Pure text handling: nothing here
resolves DNS, opens a socket, or fetches the URL.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, unquote, urlsplit

from .config import MULTI_PART_SUFFIXES

_SCHEME_RE = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.-]*):(.*)$", re.DOTALL)
_HOSTPORT_SCHEME_RE = re.compile(r"^[a-zA-Z0-9.-]+:\d+([/?#].*)?$")


@dataclass
class ParsedURL:
    raw: str
    normalized: str
    scheme: str
    assumed_scheme: bool
    host: str                     # lower-cased, trailing dot removed
    decoded_host: str             # punycode labels IDNA-decoded when possible
    port: int | None
    userinfo: str
    path: str
    query: str
    query_params: list[tuple[str, str]] = field(default_factory=list)
    fragment: str = ""
    labels: list[str] = field(default_factory=list)
    registrable_domain: str = ""
    subdomains: list[str] = field(default_factory=list)
    tld: str = ""
    is_ip: bool = False
    is_private_ip: bool = False

    @property
    def registrable_label(self) -> str:
        """The label directly left of the public suffix, e.g.
        'jazzcash' in 'login.jazzcash.com.pk'."""
        if not self.registrable_domain:
            return ""
        return self.registrable_domain.split(".")[0]

    @property
    def subdomain_text(self) -> str:
        return ".".join(self.subdomains)


def _decode_label(label: str) -> str:
    if label.startswith("xn--"):
        try:
            return label.encode("ascii").decode("idna")
        except (UnicodeError, ValueError):
            return label
    return label


def split_registrable(host: str) -> tuple[str, list[str], str]:
    """Return (registrable_domain, subdomains, tld) for a host.

    Heuristic: last two labels, or last three when the last two form
    a known multi-part suffix such as com.pk / co.uk.
    """
    labels = [label for label in host.split(".") if label]
    if len(labels) < 2:
        return host, [], labels[-1] if labels else ""
    last_two = ".".join(labels[-2:])
    if last_two in MULTI_PART_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:]), labels[:-3], last_two
    return last_two, labels[:-2], labels[-1]


def parse_url(raw: str) -> ParsedURL:
    """Parse a user-supplied URL string.

    Accepts URLs with or without a scheme ("example.com/login" is
    treated as https for analysis and flagged via assumed_scheme).
    Raises ValueError for empty input or input with no host at all
    (dangerous schemes such as data:/javascript: are returned with
    an empty host so scoring can flag them instead).
    """
    if raw is None or not str(raw).strip():
        raise ValueError("URL is empty")
    text = str(raw).strip().strip("<>\"'")
    # Messages often wrap links in brackets / trailing punctuation.
    text = text.rstrip(".,;")
    if not text:
        raise ValueError("URL is empty")

    assumed_scheme = False
    scheme_match = _SCHEME_RE.match(text)
    if scheme_match and not _HOSTPORT_SCHEME_RE.match(text):
        scheme = scheme_match.group(1).lower()
        rest = scheme_match.group(2)
        if scheme in {"data", "javascript", "vbscript", "file", "blob",
                      "mailto", "tel", "sms"}:
            return ParsedURL(
                raw=raw, normalized=text, scheme=scheme,
                assumed_scheme=False, host="", decoded_host="",
                port=None, userinfo="", path=rest, query="",
            )
        candidate = text
    else:
        scheme = "https"
        assumed_scheme = True
        candidate = "https://" + text.lstrip("/")

    parts = urlsplit(candidate)
    host = (parts.hostname or "").lower().rstrip(".")
    if not host:
        raise ValueError(f"could not find a host in URL: {raw!r}")
    try:
        port = parts.port
    except ValueError:
        port = -1  # out-of-range / malformed port: scoring flags it

    userinfo = ""
    if "@" in parts.netloc:
        userinfo = parts.netloc.rsplit("@", 1)[0]

    is_ip = False
    is_private = False
    try:
        ip = ipaddress.ip_address(host)
        is_ip = True
        is_private = ip.is_private or ip.is_loopback
    except ValueError:
        pass

    labels = [label for label in host.split(".") if label] if not is_ip else []
    if is_ip:
        registrable, subdomains, tld = host, [], ""
    else:
        registrable, subdomains, tld = split_registrable(host)
    decoded_host = ".".join(_decode_label(label) for label in host.split("."))

    normalized = candidate
    if assumed_scheme:
        normalized = candidate
    return ParsedURL(
        raw=raw,
        normalized=normalized,
        scheme=(parts.scheme or scheme).lower(),
        assumed_scheme=assumed_scheme,
        host=host,
        decoded_host=decoded_host,
        port=port,
        userinfo=unquote(userinfo),
        path=parts.path or "",
        query=parts.query or "",
        query_params=parse_qsl(parts.query, keep_blank_values=True),
        fragment=parts.fragment or "",
        labels=labels,
        registrable_domain=registrable,
        subdomains=subdomains,
        tld=tld,
        is_ip=is_ip,
        is_private_ip=is_private,
    )

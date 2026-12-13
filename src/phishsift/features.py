"""Lexical feature extraction from a parsed URL.

Every feature is computed from the URL string alone. The URL is
never fetched, resolved or followed — that is the point of the tool:
it is safe to paste a suspicious link into it.
"""

from __future__ import annotations

import math
import re
import unicodedata
from collections import Counter
from urllib.parse import unquote

from .config import (
    CREDENTIAL_KEYWORDS,
    DOCUMENT_EXTENSIONS,
    EXECUTABLE_EXTENSIONS,
    FREE_HOSTING_SUFFIXES,
    REDIRECT_PARAMS,
    SUSPICIOUS_TLDS,
    URL_SHORTENERS,
)
from .normalize import ParsedURL

_PERCENT_RE = re.compile(r"%[0-9a-fA-F]{2}")
_DOUBLE_ENCODED_RE = re.compile(r"%25[0-9a-fA-F]{2}")
_NUMERIC_HOST_RE = re.compile(r"^(0x[0-9a-fA-F]+|\d{6,})$")


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _scripts(text: str) -> set[str]:
    scripts = set()
    for char in text:
        if char.isascii() or not char.isalpha():
            continue
        name = unicodedata.name(char, "")
        if name:
            scripts.add(name.split(" ")[0])
    return scripts


def extract_features(parsed: ParsedURL) -> dict:
    host = parsed.host
    label = parsed.registrable_label
    full = parsed.normalized
    decoded_path = unquote(parsed.path)
    haystack = f"{host} {decoded_path} {unquote(parsed.query)}".lower()

    squashed_haystack = re.sub(r"[^a-z0-9]", "", haystack)
    matched = [
        kw for kw in CREDENTIAL_KEYWORDS
        if re.search(r"(?<![a-z])" + re.escape(kw) + r"(?![a-z])", haystack)
        or kw.replace("-", "") in squashed_haystack
    ]
    # "login" and "log-in" are the same keyword; keep one spelling.
    by_squashed: dict[str, str] = {}
    for kw in sorted(matched, key=lambda k: ("-" in k, k)):
        by_squashed.setdefault(kw.replace("-", ""), kw)
    keywords_found = sorted(by_squashed.values())

    redirect_params = []
    for name, value in parsed.query_params:
        if name.lower() in REDIRECT_PARAMS:
            decoded_value = unquote(value)
            redirect_params.append({
                "name": name,
                "points_offsite": bool(
                    re.match(r"^(https?:)?//", decoded_value.strip())
                ),
            })

    path_segments = [s for s in decoded_path.split("/") if s]
    last_segment = path_segments[-1].lower() if path_segments else ""
    extensions = last_segment.split(".")[1:] if "." in last_segment else []
    double_extension = bool(
        len(extensions) >= 2
        and extensions[-2] in DOCUMENT_EXTENSIONS
        and extensions[-1] in EXECUTABLE_EXTENSIONS
    )
    executable_extension = bool(
        extensions and extensions[-1] in EXECUTABLE_EXTENSIONS
    )

    digit_count = sum(c.isdigit() for c in label)
    percent_count = len(_PERCENT_RE.findall(full))

    return {
        "url_length": len(full),
        "host_length": len(host),
        "path_length": len(parsed.path),
        "subdomain_count": len(parsed.subdomains),
        "is_ip_host": parsed.is_ip,
        "is_private_ip": parsed.is_private_ip,
        "is_encoded_ip_host": bool(_NUMERIC_HOST_RE.match(host)),
        "has_userinfo_at_sign": bool(parsed.userinfo),
        "is_punycode": any(l.startswith("xn--") for l in parsed.labels),
        "host_scripts": sorted(_scripts(parsed.decoded_host)),
        "host_has_non_ascii": not parsed.decoded_host.isascii(),
        "host_entropy": round(shannon_entropy(label), 3),
        "path_entropy": round(shannon_entropy(decoded_path), 3),
        "hyphen_count_label": label.count("-"),
        "digit_count_label": digit_count,
        "digit_ratio_label": round(digit_count / len(label), 3) if label else 0.0,
        "underscore_in_host": "_" in host,
        "suspicious_tld": parsed.tld in SUSPICIOUS_TLDS,
        "is_shortener": parsed.registrable_domain in URL_SHORTENERS,
        "free_hosting_suffix": next(
            (s for s in FREE_HOSTING_SUFFIXES
             if host == s or host.endswith("." + s)), None),
        "credential_keywords": keywords_found,
        "redirect_params": redirect_params,
        "percent_encoding_count": percent_count,
        "encoded_host": bool(_PERCENT_RE.search(host)),
        "double_encoded": bool(_DOUBLE_ENCODED_RE.search(full)),
        "port": parsed.port,
        "nonstandard_port": parsed.port not in (None, 80, 443),
        "plain_http": parsed.scheme == "http",
        "double_extension": double_extension,
        "executable_extension": executable_extension,
        "assumed_scheme": parsed.assumed_scheme,
    }

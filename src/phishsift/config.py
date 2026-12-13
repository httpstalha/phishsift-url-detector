"""Configuration for PhishSift: brands, lists, keywords and weights.

Everything here is plain data so the rules stay auditable. The core
engine is pure standard library and never makes a network request:
an analysed URL is treated as text, never fetched, resolved or
followed.
"""

from __future__ import annotations

import os

# Band thresholds on the 0-100 risk score.
SUSPICIOUS_THRESHOLD = 35
HIGH_RISK_THRESHOLD = 65

# Brand token -> official registrable domains. A URL that mentions a
# brand anywhere except on one of these domains is impersonation
# evidence. Tokens are matched as substrings of host labels / path
# segments after removing separators, so "secure-jazzcash-login"
# matches the "jazzcash" token.
BRANDS: dict[str, dict] = {
    "jazzcash": {"name": "JazzCash", "domains": {"jazzcash.com.pk"}},
    "easypaisa": {"name": "EasyPaisa", "domains": {"easypaisa.com.pk"}},
    "meezanbank": {"name": "Meezan Bank", "domains": {"meezanbank.com"}},
    "hbl": {"name": "HBL", "domains": {"hbl.com"}},
    "ubl": {"name": "UBL", "domains": {"ubldirect.com", "ubl.com.pk"}},
    "mcb": {"name": "MCB Bank", "domains": {"mcb.com.pk"}},
    "alliedbank": {"name": "Allied Bank", "domains": {"abl.com", "alliedbank.com.pk"}},
    "bankalfalah": {"name": "Bank Alfalah", "domains": {"bankalfalah.com"}},
    "statebank": {"name": "State Bank of Pakistan", "domains": {"sbp.org.pk"}},
    "nadra": {"name": "NADRA", "domains": {"nadra.gov.pk"}},
    "fbr": {"name": "FBR", "domains": {"fbr.gov.pk"}},
    "daraz": {"name": "Daraz", "domains": {"daraz.pk", "daraz.com"}},
    "tcs": {"name": "TCS", "domains": {"tcs.com.pk"}},
    "leopardscourier": {"name": "Leopards Courier", "domains": {"leopardscourier.com"}},
    "paypal": {"name": "PayPal", "domains": {"paypal.com"}},
    "amazon": {"name": "Amazon", "domains": {"amazon.com", "amazon.co.uk", "amazon.de"}},
    "google": {"name": "Google", "domains": {"google.com", "google.com.pk", "youtube.com"}},
    "microsoft": {"name": "Microsoft", "domains": {"microsoft.com", "live.com", "outlook.com"}},
    "apple": {"name": "Apple", "domains": {"apple.com", "icloud.com"}},
    "netflix": {"name": "Netflix", "domains": {"netflix.com"}},
    "facebook": {"name": "Facebook", "domains": {"facebook.com", "fb.com", "meta.com"}},
    "instagram": {"name": "Instagram", "domains": {"instagram.com"}},
    "whatsapp": {"name": "WhatsApp", "domains": {"whatsapp.com", "wa.me"}},
    "binance": {"name": "Binance", "domains": {"binance.com"}},
}

# TLDs that are cheap / abused often enough to be a weak signal on
# their own. Never decisive alone: worth 15 of 100 points.
SUSPICIOUS_TLDS = {
    "xyz", "top", "click", "link", "work", "buzz", "quest", "rest",
    "cfd", "sbs", "icu", "monster", "fit", "loan", "men", "party",
    "review", "science", "trade", "webcam", "win", "bid", "stream",
    "download", "zip", "mov", "gq", "tk", "ml", "cf", "ga", "su",
    "cam", "beauty", "hair", "skin", "makeup", "autos", "boats",
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "rebrand.ly", "cutt.ly", "shorturl.at", "rb.gy",
    "tiny.cc", "s.id", "bl.ink", "short.io", "v.gd", "qr.ae",
}

# Free / throwaway hosting suffixes frequently used for credential
# harvest pages. Weak signal only.
FREE_HOSTING_SUFFIXES = {
    "pages.dev", "netlify.app", "vercel.app", "github.io",
    "web.app", "firebaseapp.com", "herokuapp.com", "glitch.me",
    "repl.co", "000webhostapp.com", "weebly.com", "wixsite.com",
    "blogspot.com", "wordpress.com", "sites.google.com",
}

# Credential-harvest vocabulary. Each distinct keyword found in the
# host/path/query adds points, capped in scoring.
CREDENTIAL_KEYWORDS = {
    "login", "log-in", "signin", "sign-in", "verify", "verification",
    "secure", "security", "account", "update", "confirm", "password",
    "passwd", "otp", "pin", "wallet", "billing", "recover", "recovery",
    "unlock", "suspended", "suspend", "validate", "authenticate",
    "credential", "credentials", "kyc", "cnic", "iban", "prize",
    "winner", "free-gift", "refund", "cashback", "bonus",
}

# Query parameters commonly abused for open redirects.
REDIRECT_PARAMS = {
    "redirect", "redirect_url", "redirect_uri", "url", "next",
    "return", "return_url", "returnurl", "goto", "target",
    "continue", "dest", "destination", "redir", "forward", "link",
}

EXECUTABLE_EXTENSIONS = {
    "exe", "scr", "bat", "cmd", "msi", "apk", "jar", "com", "pif",
    "vbs", "js", "ps1", "dmg", "pkg", "deb", "rpm",
}

DOCUMENT_EXTENSIONS = {
    "pdf", "doc", "docx", "xls", "xlsx", "jpg", "jpeg", "png",
    "gif", "txt", "zip", "html", "htm",
}

# Schemes that should never arrive as a "click this link" message.
DANGEROUS_SCHEMES = {"data", "javascript", "vbscript", "file", "blob"}

# Multi-part public suffixes handled by the registrable-domain
# heuristic (a small built-in subset; no public-suffix list download,
# the tool is offline by design).
MULTI_PART_SUFFIXES = {
    "com.pk", "gov.pk", "org.pk", "net.pk", "edu.pk", "co.pk",
    "gob.pk", "gop.pk", "co.uk", "org.uk", "ac.uk", "gov.uk",
    "com.au", "net.au", "org.au", "co.in", "com.br", "com.cn",
    "co.jp", "com.tr", "com.sg", "com.my", "co.za", "com.ng",
    "com.bd", "com.np", "com.lk", "co.ke", "com.eg", "com.sa",
    "com.ae", "co.nz", "com.mx", "com.ar", "com.co", "com.pe",
}

# Default allow/block lists. Reserved example domains are allowlisted
# so documentation links never alarm; one fictional blocklist entry
# demonstrates the override. Extend via environment variables
# PHISHSIFT_ALLOWLIST / PHISHSIFT_BLOCKLIST (comma-separated hosts)
# or per-call arguments.
DEFAULT_ALLOWLIST = {"example.com", "example.org", "example.net"}
DEFAULT_BLOCKLIST = {"known-phish.example"}


def _env_hosts(name: str) -> set[str]:
    raw = os.environ.get(name, "")
    return {h.strip().lower().rstrip(".") for h in raw.split(",") if h.strip()}


def get_allowlist(extra: set[str] | None = None) -> set[str]:
    hosts = set(DEFAULT_ALLOWLIST) | _env_hosts("PHISHSIFT_ALLOWLIST")
    if extra:
        hosts |= {h.strip().lower().rstrip(".") for h in extra if h.strip()}
    return hosts


def get_blocklist(extra: set[str] | None = None) -> set[str]:
    hosts = set(DEFAULT_BLOCKLIST) | _env_hosts("PHISHSIFT_BLOCKLIST")
    if extra:
        hosts |= {h.strip().lower().rstrip(".") for h in extra if h.strip()}
    return hosts


# Signal weights (points on the 0-100 scale). Kept in one place so
# the README table and the code cannot drift apart silently; a test
# checks every weight key is documented in scoring.
WEIGHTS = {
    "dangerous_scheme": 70,
    "ip_host": 25,
    "encoded_ip_host": 25,
    "at_sign_userinfo": 20,
    "punycode_host": 15,
    "mixed_script_host": 15,
    "excessive_subdomains": 15,
    "many_subdomains": 8,
    "long_url": 10,
    "medium_long_url": 5,
    "high_entropy_host": 10,
    "high_entropy_path": 5,
    "many_hyphens": 10,
    "some_hyphens": 5,
    "many_digits": 10,
    "some_digits": 5,
    "suspicious_tld": 15,
    "url_shortener": 20,
    "free_hosting": 8,
    "brand_impersonation": 30,
    "typosquat_close": 30,
    "typosquat_near": 20,
    "credential_keywords_cap": 24,
    "credential_keyword_each": 8,
    "open_redirect_param": 15,
    "redirect_param_present": 8,
    "percent_encoding": 10,
    "encoded_host": 15,
    "double_encoding": 10,
    "nonstandard_port": 10,
    "plain_http": 8,
    "double_extension": 20,
    "executable_extension": 15,
    "underscore_host": 8,
    "long_host": 5,
}

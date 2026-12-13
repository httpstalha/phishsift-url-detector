"""Explainable weighted scoring.

Each rule that fires becomes a Signal with a stable name, its points
and a plain-language explanation a non-technical user can act on.
The score is the capped sum of signal points; bands are
safe (<35), suspicious (35-64) and high_risk (>=65).
"""

from __future__ import annotations

from dataclasses import dataclass

from .brands import BrandHit, is_official_domain
from .config import DANGEROUS_SCHEMES, HIGH_RISK_THRESHOLD, SUSPICIOUS_THRESHOLD, WEIGHTS
from .normalize import ParsedURL


@dataclass
class Signal:
    name: str
    points: int
    explanation: str

    def to_dict(self) -> dict:
        return {"name": self.name, "points": self.points,
                "explanation": self.explanation}


def band_for_score(score: int) -> str:
    if score >= HIGH_RISK_THRESHOLD:
        return "high_risk"
    if score >= SUSPICIOUS_THRESHOLD:
        return "suspicious"
    return "safe"


RECOMMENDATIONS = {
    "safe": (
        "No strong phishing signals found in the URL text. Still open "
        "banking/wallet links from the official app or by typing the "
        "address yourself, and never enter an OTP or PIN from a link "
        "someone sent you."
    ),
    "suspicious": (
        "Treat this link with caution: do not enter passwords, OTPs or "
        "card details. Verify through the organisation's official app "
        "or helpline number printed on your card/statement."
    ),
    "high_risk": (
        "Do not open this link and do not enter any details. It shows "
        "multiple hallmarks of a phishing/scam URL. Report it to the "
        "organisation it impersonates and delete the message."
    ),
}


def score_url(parsed: ParsedURL, features: dict,
              brand_hits: list[BrandHit]) -> tuple[int, str, list[Signal]]:
    signals: list[Signal] = []
    w = WEIGHTS

    def add(name: str, points: int, explanation: str) -> None:
        signals.append(Signal(name, points, explanation))

    if parsed.scheme in DANGEROUS_SCHEMES:
        add("dangerous_scheme", w["dangerous_scheme"],
            f"The link uses the '{parsed.scheme}:' scheme, which can run "
            "code or embed a fake page directly instead of opening a "
            "real website.")

    official = is_official_domain(parsed)
    if official:
        add("official_brand_domain", 0,
            f"The domain is an official {official} domain.")

    if features["is_ip_host"]:
        where = "private/local " if features["is_private_ip"] else ""
        add("ip_host", w["ip_host"],
            f"The host is a raw {where}IP address ({parsed.host}) instead "
            "of a domain name; legitimate banks and wallets do not send "
            "login links like this.")
    elif features["is_encoded_ip_host"]:
        add("encoded_ip_host", w["encoded_ip_host"],
            "The host is a number-encoded IP address, a trick to hide "
            "the real destination.")

    if features["has_userinfo_at_sign"]:
        add("at_sign_userinfo", w["at_sign_userinfo"],
            "The URL contains '@' before the host, so everything before "
            "it is decoration — the real destination is what follows "
            "the '@'.")

    if features["is_punycode"]:
        add("punycode_host", w["punycode_host"],
            f"The host uses punycode (decoded: {parsed.decoded_host}), "
            "which can disguise look-alike letters from other alphabets.")
    if features["host_has_non_ascii"]:
        scripts = ", ".join(features["host_scripts"]) or "non-Latin"
        add("mixed_script_host", w["mixed_script_host"],
            f"The decoded host contains {scripts} characters that can "
            "visually imitate Latin letters (homograph attack).")

    if features["subdomain_count"] >= 3:
        add("excessive_subdomains", w["excessive_subdomains"],
            f"The host stacks {features['subdomain_count']} subdomains "
            f"('{parsed.subdomain_text}') in front of "
            f"'{parsed.registrable_domain}' to look official.")
    elif features["subdomain_count"] == 2:
        add("many_subdomains", w["many_subdomains"],
            f"The host has 2 subdomains in front of "
            f"'{parsed.registrable_domain}'.")

    if features["url_length"] > 100:
        add("long_url", w["long_url"],
            f"The URL is {features['url_length']} characters long; "
            "phishing links pad length to bury the real domain.")
    elif features["url_length"] > 75:
        add("medium_long_url", w["medium_long_url"],
            f"The URL is {features['url_length']} characters long.")

    if features["host_entropy"] >= 3.8 and len(parsed.registrable_label) >= 12:
        add("high_entropy_host", w["high_entropy_host"],
            "The domain label looks randomly generated "
            f"(entropy {features['host_entropy']}), typical of "
            "throwaway phishing domains.")
    if features["path_entropy"] >= 4.5 and features["path_length"] >= 20:
        add("high_entropy_path", w["high_entropy_path"],
            "The path looks like a random token string rather than "
            "readable page names.")

    if features["hyphen_count_label"] >= 3:
        add("many_hyphens", w["many_hyphens"],
            f"The domain label contains {features['hyphen_count_label']} "
            "hyphens, a common way to glue brand + urgency words "
            "together (e.g. secure-bank-login-verify).")
    elif features["hyphen_count_label"] == 2:
        add("some_hyphens", w["some_hyphens"],
            "The domain label contains 2 hyphens.")

    if features["digit_ratio_label"] > 0.3 and features["digit_count_label"] >= 3:
        add("many_digits", w["many_digits"],
            "Digits make up a large share of the domain label.")
    elif features["digit_count_label"] >= 3:
        add("some_digits", w["some_digits"],
            f"The domain label contains {features['digit_count_label']} digits.")

    if features["suspicious_tld"]:
        add("suspicious_tld", w["suspicious_tld"],
            f"The '.{parsed.tld}' ending is cheap and heavily abused "
            "for scam sites; banks/wallets use their country or "
            "well-known domains.")
    if features["is_shortener"]:
        add("url_shortener", w["url_shortener"],
            f"'{parsed.registrable_domain}' is a link shortener, so the "
            "real destination is hidden until clicked.")
    if features["free_hosting_suffix"]:
        add("free_hosting", w["free_hosting"],
            f"The page sits on free hosting "
            f"({features['free_hosting_suffix']}), which anyone can "
            "create in minutes.")

    for hit in brand_hits:
        if hit.kind == "impersonation":
            add("brand_impersonation", w["brand_impersonation"],
                hit.detail + ".")
        elif hit.kind == "typosquat_close":
            add("typosquat_close", w["typosquat_close"], hit.detail + ".")
        else:
            add("typosquat_near", w["typosquat_near"], hit.detail + ".")

    keywords = features["credential_keywords"]
    if keywords and not official:
        points = min(w["credential_keywords_cap"],
                     w["credential_keyword_each"] * len(keywords))
        add("credential_keywords", points,
            "Credential-harvest wording in the URL: "
            + ", ".join(keywords) + ".")

    for param in features["redirect_params"]:
        if param["points_offsite"]:
            add("open_redirect_param", w["open_redirect_param"],
                f"The '{param['name']}' parameter redirects to another "
                "site, hiding the final destination.")
        else:
            add("redirect_param_present", w["redirect_param_present"],
                f"The URL carries a '{param['name']}' redirect parameter.")
        break  # one redirect signal is enough

    if features["encoded_host"]:
        add("encoded_host", w["encoded_host"],
            "The host itself is percent-encoded, disguising its real "
            "spelling.")
    elif features["percent_encoding_count"] >= 3:
        add("percent_encoding", w["percent_encoding"],
            f"The URL contains {features['percent_encoding_count']} "
            "percent-encoded characters, often used to slip past "
            "simple filters.")
    if features["double_encoded"]:
        add("double_encoding", w["double_encoding"],
            "The URL is double percent-encoded (%25..), an evasion trick.")

    if features["nonstandard_port"]:
        add("nonstandard_port", w["nonstandard_port"],
            f"The URL uses non-standard port {features['port']}; real "
            "banking sites use the default HTTPS port.")
    if features["plain_http"]:
        add("plain_http", w["plain_http"],
            "The link is plain http://, not https://, so anything typed "
            "on the page travels unencrypted.")

    if features["double_extension"]:
        add("double_extension", w["double_extension"],
            "The file name has a double extension (document-looking "
            "name ending in an executable), a classic malware lure.")
    elif features["executable_extension"]:
        add("executable_extension", w["executable_extension"],
            "The link points directly at an executable/app file.")

    if features["underscore_in_host"]:
        add("underscore_host", w["underscore_host"],
            "The host contains an underscore, which real registered "
            "domain names cannot contain.")
    if features["host_length"] > 30:
        add("long_host", w["long_host"],
            f"The host name is {features['host_length']} characters long.")

    signals.sort(key=lambda s: -s.points)
    score = max(0, min(100, sum(s.points for s in signals)))
    return score, band_for_score(score), signals

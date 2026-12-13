"""Brand impersonation and typosquat detection.

Two distinct tricks are checked:

1. Brand mention off-domain: the brand token appears in the
   subdomain, registrable label, path or query, but the registrable
   domain is not one of the brand's official domains
   (``secure-jazzcash-login.xyz``, ``jazzcash.example-verify.top``).
2. Typosquat: the registrable label is a small edit distance from a
   brand token / official label, including digit-for-letter swaps
   (``paypa1``, ``g00gle``, ``jazzca5h``).
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .config import BRANDS
from .normalize import ParsedURL

# Common English words that sit one edit away from a brand token;
# flagging them would be noise.
_SAFE_WORDS = {"apply", "apples", "grape", "tcsx", "hblx"}

_DIGIT_SWAPS = str.maketrans({
    "0": "o", "1": "l", "3": "e", "4": "a", "5": "s",
    "7": "t", "8": "b", "@": "a", "$": "s",
})


@dataclass
class BrandHit:
    brand_token: str
    brand_name: str
    kind: str            # "impersonation" | "typosquat_close" | "typosquat_near"
    detail: str


def levenshtein(a: str, b: str) -> int:
    """Classic dynamic-programming edit distance (pure stdlib)."""
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    previous = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        current = [i]
        for j, cb in enumerate(b, 1):
            current.append(min(
                previous[j] + 1,                    # deletion
                current[j - 1] + 1,                 # insertion
                previous[j - 1] + (ca != cb),       # substitution
            ))
        previous = current
    return previous[-1]


def _squash(text: str) -> str:
    """Lower-case and drop separators so 'jazz-cash' -> 'jazzcash'."""
    return re.sub(r"[^a-z0-9]", "", text.lower())


def is_official_domain(parsed: ParsedURL) -> str | None:
    """Return the brand name if the registrable domain is official."""
    for info in BRANDS.values():
        if parsed.registrable_domain in info["domains"]:
            return info["name"]
    return None


def find_brand_hits(parsed: ParsedURL) -> list[BrandHit]:
    hits: list[BrandHit] = []
    if not parsed.host or parsed.is_ip:
        return hits

    registrable = parsed.registrable_domain
    label = parsed.registrable_label
    squashed_label = _squash(label)
    # Where a brand mention is suspicious: anywhere except the
    # registrable domain itself being official.
    mention_zones = {
        "subdomain": _squash(parsed.subdomain_text),
        "domain": squashed_label,
        "path": _squash(parsed.path),
        "query": _squash(parsed.query),
    }

    for token, info in BRANDS.items():
        if registrable in info["domains"]:
            continue  # official domain: mentions are expected
        # Short tokens (hbl, ubl, mcb, tcs, fbr) only count in the
        # host, where a substring match is meaningful; in a path
        # they appear by accident too easily.
        zones = mention_zones if len(token) >= 5 else {
            k: mention_zones[k] for k in ("subdomain", "domain")
        }
        for zone, text in zones.items():
            if token in text:
                hits.append(BrandHit(
                    brand_token=token,
                    brand_name=info["name"],
                    kind="impersonation",
                    detail=(
                        f"'{info['name']}' appears in the {zone} but the "
                        f"domain is '{registrable}', not an official "
                        f"{info['name']} domain"
                    ),
                ))
                break

    # Typosquat check on the registrable label and each hyphenated
    # part of it, so "jazzca5h-verify" is caught, not just "paypa1".
    label_parts = {_squash(part) for part in re.split(r"[-_]", label)}
    label_parts.add(squashed_label)
    candidates: dict[str, str] = {}
    for token, info in BRANDS.items():
        candidates[token] = info["name"]
        for domain in info["domains"]:
            candidates[domain.split(".")[0]] = info["name"]
    for part in sorted(label_parts):
        if not part or part in _SAFE_WORDS:
            continue
        swapped = part.translate(_DIGIT_SWAPS)
        for candidate, brand_name in candidates.items():
            if len(candidate) < 5:
                continue
            if registrable in BRANDS.get(candidate, {}).get("domains", set()):
                continue
            if part == candidate:
                continue  # exact mention handled above / official
            if swapped == candidate:
                hits.append(BrandHit(
                    brand_token=candidate, brand_name=brand_name,
                    kind="typosquat_close",
                    detail=(
                        f"domain label '{label}' mimics '{candidate}' "
                        f"({brand_name}) with digit/letter swaps"
                    ),
                ))
                continue
            # Only compare similar-length strings; edit distance on
            # very different lengths is noise.
            if abs(len(part) - len(candidate)) > 2:
                continue
            distance = levenshtein(part, candidate)
            max_distance = 1 if len(candidate) < 7 else 2
            if 0 < distance <= max_distance:
                # A label that merely contains the brand is
                # impersonation (already reported), not a typosquat.
                if candidate in part:
                    continue
                kind = "typosquat_close" if distance == 1 else "typosquat_near"
                hits.append(BrandHit(
                    brand_token=candidate, brand_name=brand_name,
                    kind=kind,
                    detail=(
                        f"domain label '{label}' is {distance} edit(s) "
                        f"away from '{candidate}' ({brand_name})"
                    ),
                ))
    # One hit per (brand, kind) is enough for scoring.
    seen: set[tuple[str, str]] = set()
    unique: list[BrandHit] = []
    for hit in hits:
        key = (hit.brand_name, hit.kind)
        if key not in seen:
            seen.add(key)
            unique.append(hit)
    return unique

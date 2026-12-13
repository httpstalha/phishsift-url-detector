"""Service layer: analyse one URL, a batch, or evaluate the sample set.

Offline guarantee: analysis is pure lexical inspection of the URL
string. No DNS lookup, no HTTP request, no redirect following — it
is always safe to paste a suspicious link here.
"""

from __future__ import annotations

import csv
from pathlib import Path

from .brands import find_brand_hits
from .config import get_allowlist, get_blocklist
from .features import extract_features
from .normalize import parse_url
from .scoring import RECOMMENDATIONS, Signal, band_for_score, score_url

MAX_BATCH = 500


def default_sample_path() -> Path:
    return Path(__file__).resolve().parents[2] / "data" / "sample_urls.csv"


def _host_matches(host: str, entries: set[str]) -> str | None:
    for entry in entries:
        if host == entry or host.endswith("." + entry):
            return entry
    return None


def analyze_url(url: str, allowlist: set[str] | None = None,
                blocklist: set[str] | None = None) -> dict:
    """Analyse one URL string and return an explainable verdict."""
    parsed = parse_url(url)
    features = extract_features(parsed)
    brand_hits = find_brand_hits(parsed)
    score, band, signals = score_url(parsed, features, brand_hits)

    allow_entry = _host_matches(parsed.host, get_allowlist(allowlist))
    block_entry = _host_matches(parsed.host, get_blocklist(blocklist))
    override = None
    if block_entry:
        override = "blocklist"
        signals.insert(0, Signal(
            "blocklist_override", 0,
            f"The host matches blocklist entry '{block_entry}'."))
        score, band = 100, "high_risk"
    elif allow_entry:
        override = "allowlist"
        signals.insert(0, Signal(
            "allowlist_override", 0,
            f"The host matches allowlist entry '{allow_entry}'; "
            "score capped."))
        score = min(score, 5)
        band = band_for_score(score)

    return {
        "url": url,
        "normalized_url": parsed.normalized,
        "scheme": parsed.scheme,
        "assumed_scheme": parsed.assumed_scheme,
        "host": parsed.host,
        "decoded_host": parsed.decoded_host,
        "registrable_domain": parsed.registrable_domain,
        "risk_score": score,
        "band": band,
        "signals": [s.to_dict() for s in signals],
        "features": features,
        "override": override,
        "recommendation": RECOMMENDATIONS[band],
        "method": "lexical_only_no_fetch",
    }


def analyze_batch(urls: list[str], allowlist: set[str] | None = None,
                  blocklist: set[str] | None = None) -> list[dict]:
    if not urls:
        raise ValueError("batch is empty")
    if len(urls) > MAX_BATCH:
        raise ValueError(f"batch too large: max {MAX_BATCH} URLs")
    results = []
    for url in urls:
        try:
            results.append(analyze_url(url, allowlist, blocklist))
        except ValueError as exc:
            results.append({"url": url, "error": str(exc),
                            "risk_score": None, "band": "invalid",
                            "signals": []})
    return results


def load_sample_rows(path: Path | None = None) -> list[dict]:
    path = path or default_sample_path()
    with path.open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def evaluate(path: Path | None = None) -> dict:
    """Binary evaluation on the curated sample set.

    A row counts as predicted-phishing when its band is suspicious
    or high_risk (score >= 35). This is a small hand-curated sample,
    not a real-world accuracy claim.
    """
    rows = load_sample_rows(path)
    tp = fp = tn = fn = 0
    band_counts: dict[str, int] = {}
    mistakes = []
    for row in rows:
        result = analyze_url(row["url"])
        predicted_phishing = result["band"] in {"suspicious", "high_risk"}
        actual_phishing = row["label"].strip().lower() == "phishing"
        band_counts[result["band"]] = band_counts.get(result["band"], 0) + 1
        if predicted_phishing and actual_phishing:
            tp += 1
        elif predicted_phishing and not actual_phishing:
            fp += 1
            mistakes.append({"url": row["url"], "label": row["label"],
                             "score": result["risk_score"],
                             "band": result["band"]})
        elif not predicted_phishing and actual_phishing:
            fn += 1
            mistakes.append({"url": row["url"], "label": row["label"],
                             "score": result["risk_score"],
                             "band": result["band"]})
        else:
            tn += 1
    total = tp + fp + tn + fn
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = (2 * precision * recall / (precision + recall)
          if precision + recall else 0.0)
    return {
        "dataset_rows": total,
        "phishing_rows": tp + fn,
        "safe_rows": tn + fp,
        "accuracy": round((tp + tn) / total, 4) if total else 0.0,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "confusion_matrix": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
        "band_counts": band_counts,
        "mistakes": mistakes,
        "note": ("Curated sample set of fictional/example URLs; "
                 "figures show rule coverage on this sample, not "
                 "real-world detection accuracy."),
    }

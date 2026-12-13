"""Validate data/sample_urls.csv: schema, labels, duplicates.

Run:  python scripts/check_data.py
"""

from __future__ import annotations

import csv
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from phishsift.normalize import parse_url  # noqa: E402

DATA = Path(__file__).resolve().parents[1] / "data" / "sample_urls.csv"


def main() -> int:
    with DATA.open(newline="", encoding="utf-8") as handle:
        reader = csv.DictReader(handle)
        assert reader.fieldnames == ["url", "label", "note"], reader.fieldnames
        rows = list(reader)
    urls = [row["url"] for row in rows]
    assert len(urls) == len(set(urls)), "duplicate URLs in sample set"
    labels = {row["label"] for row in rows}
    assert labels <= {"safe", "phishing"}, labels
    for row in rows:
        parse_url(row["url"])  # raises on unparseable rows
    safe = sum(r["label"] == "safe" for r in rows)
    print(f"OK: {len(rows)} rows ({safe} safe, {len(rows) - safe} phishing), "
          "no duplicates, all parse.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Command-line interface.

Examples:
    phishsift https://secure-jazzcash-login.xyz/verify
    phishsift https://www.jazzcash.com.pk --json
    phishsift --batch urls.csv --output scored.csv

Batch input CSV needs a `url` column. Exit code: 0 when the single
URL is safe/suspicious or batch completes, 1 when a single URL is
high_risk, 2 on usage/input errors. URLs are never fetched.
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path

from .service import analyze_batch, analyze_url


def _parse_hosts(value: str | None) -> set[str] | None:
    if not value:
        return None
    return {h.strip() for h in value.split(",") if h.strip()}


def _print_human(result: dict) -> None:
    print(f"URL          : {result['url']}")
    print(f"Host         : {result['host']} "
          f"(domain: {result['registrable_domain']})")
    print(f"Risk score   : {result['risk_score']}/100")
    print(f"Band         : {result['band']}")
    if result["signals"]:
        print("Signals:")
        for signal in result["signals"]:
            print(f"  [{signal['points']:>3}] {signal['name']}: "
                  f"{signal['explanation']}")
    else:
        print("Signals      : none")
    print(f"Recommendation: {result['recommendation']}")


def _run_batch(input_path: str, output_path: str | None,
               allowlist: set[str] | None,
               blocklist: set[str] | None) -> int:
    with Path(input_path).open(newline="", encoding="utf-8") as handle:
        reader = csv.DictReader(handle)
        if reader.fieldnames is None or "url" not in reader.fieldnames:
            print("error: batch CSV must have a 'url' column",
                  file=sys.stderr)
            return 2
        rows = list(reader)
    results = analyze_batch([row["url"] for row in rows],
                            allowlist, blocklist)
    fieldnames = ["url", "host", "registrable_domain", "risk_score",
                  "band", "signals", "recommendation"]
    out_handle = (Path(output_path).open("w", newline="", encoding="utf-8")
                  if output_path else sys.stdout)
    try:
        writer = csv.DictWriter(out_handle, fieldnames=fieldnames)
        writer.writeheader()
        for result in results:
            writer.writerow({
                "url": result["url"],
                "host": result.get("host", ""),
                "registrable_domain": result.get("registrable_domain", ""),
                "risk_score": result.get("risk_score", ""),
                "band": result["band"],
                "signals": ";".join(s["name"] for s in result["signals"]),
                "recommendation": result.get("recommendation",
                                             result.get("error", "")),
            })
    finally:
        if output_path:
            out_handle.close()
    if output_path:
        print(f"wrote {len(results)} rows to {output_path}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="phishsift",
        description="Explainable offline phishing/scam URL checker "
                    "(lexical only; URLs are never fetched).")
    parser.add_argument("url", nargs="?", help="single URL to analyse")
    parser.add_argument("--batch", metavar="CSV",
                        help="CSV file with a 'url' column")
    parser.add_argument("--output", metavar="CSV",
                        help="batch output CSV (default: stdout)")
    parser.add_argument("--json", action="store_true",
                        help="print JSON instead of human-readable text")
    parser.add_argument("--allowlist", metavar="HOSTS",
                        help="comma-separated extra allowlisted hosts")
    parser.add_argument("--blocklist", metavar="HOSTS",
                        help="comma-separated extra blocklisted hosts")
    args = parser.parse_args(argv)

    allowlist = _parse_hosts(args.allowlist)
    blocklist = _parse_hosts(args.blocklist)

    if args.batch:
        try:
            return _run_batch(args.batch, args.output, allowlist, blocklist)
        except (OSError, ValueError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
    if not args.url:
        parser.print_usage(sys.stderr)
        print("error: provide a URL or --batch CSV", file=sys.stderr)
        return 2
    try:
        result = analyze_url(args.url, allowlist, blocklist)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        _print_human(result)
    return 1 if result["band"] == "high_risk" else 0


if __name__ == "__main__":
    raise SystemExit(main())

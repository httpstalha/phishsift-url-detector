"""Offline evaluation on the curated sample set.

Run:  python eval/run_eval.py
Writes eval/results.json (git-ignored generated artifact).

Honest framing: data/sample_urls.csv is a small hand-curated set of
safe official URLs and fictional phishing-style URLs. The figures
show rule coverage on that sample, not real-world accuracy.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from phishsift.service import evaluate  # noqa: E402


def main() -> None:
    metrics = evaluate()
    cm = metrics["confusion_matrix"]
    print(f"dataset rows : {metrics['dataset_rows']} "
          f"(phishing {metrics['phishing_rows']}, "
          f"safe {metrics['safe_rows']})")
    print(f"accuracy     : {metrics['accuracy']:.2%}")
    print(f"precision    : {metrics['precision']:.4f}")
    print(f"recall       : {metrics['recall']:.4f}")
    print(f"F1           : {metrics['f1']:.4f}")
    print(f"confusion    : TP={cm['tp']} FP={cm['fp']} "
          f"TN={cm['tn']} FN={cm['fn']}")
    print(f"band counts  : {metrics['band_counts']}")
    if metrics["mistakes"]:
        print("\nmistakes:")
        for mistake in metrics["mistakes"]:
            print(f"  label={mistake['label']} score={mistake['score']} "
                  f"band={mistake['band']} {mistake['url']}")
    print(f"\n{metrics['note']}")
    out = Path(__file__).resolve().parent / "results.json"
    out.write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    print(f"wrote {out}")


if __name__ == "__main__":
    main()

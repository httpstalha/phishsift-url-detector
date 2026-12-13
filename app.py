"""Streamlit UI for PhishSift.

Run:  streamlit run app.py
The pasted URL is analysed as text only; it is never fetched.
"""

from __future__ import annotations

import csv
import io
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))

import streamlit as st  # noqa: E402

from phishsift.service import analyze_batch, analyze_url  # noqa: E402

st.set_page_config(page_title="PhishSift URL Detector", page_icon="🛡️")
st.title("🛡️ PhishSift — Phishing URL Checker")
st.caption(
    "Paste a suspicious link from WhatsApp/SMS/email. It is checked "
    "by its text only — the link is never opened or fetched."
)

url = st.text_input(
    "URL to check",
    placeholder="https://secure-jazzcash-login.xyz/verify",
)
if st.button("Check URL", type="primary") and url.strip():
    try:
        result = analyze_url(url.strip())
    except ValueError as exc:
        st.error(str(exc))
    else:
        band = result["band"]
        colour = {"safe": "green", "suspicious": "orange",
                  "high_risk": "red"}[band]
        st.markdown(f"### Risk score: :{colour}[{result['risk_score']}/100] "
                    f"— {band.replace('_', ' ')}")
        st.write(f"**Host:** `{result['host']}`  ·  "
                 f"**Domain:** `{result['registrable_domain']}`")
        if result["signals"]:
            st.table([{"points": s["points"], "signal": s["name"],
                       "why it matters": s["explanation"]}
                      for s in result["signals"]])
        else:
            st.success("No phishing signals found in the URL text.")
        st.info(result["recommendation"])

st.divider()
st.subheader("Batch check (CSV with a `url` column)")
uploaded = st.file_uploader("Upload CSV", type=["csv"])
if uploaded is not None:
    rows = list(csv.DictReader(io.StringIO(uploaded.read().decode("utf-8"))))
    if rows and "url" in rows[0]:
        results = analyze_batch([row["url"] for row in rows])
        st.table([{"url": r["url"], "score": r.get("risk_score"),
                   "band": r["band"],
                   "signals": ", ".join(s["name"] for s in r["signals"])}
                  for r in results])
    else:
        st.error("CSV must have a `url` column.")

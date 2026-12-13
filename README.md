# PhishSift — Phishing / Scam URL Detector

[![CI](https://github.com/httpstalha/phishsift-url-detector/actions/workflows/ci.yml/badge.svg)](https://github.com/httpstalha/phishsift-url-detector/actions/workflows/ci.yml)

An explainable, fully offline checker for suspicious links. Scam
messages on WhatsApp, SMS and email impersonate banks, mobile
wallets, couriers and government portals — *"your account is
suspended, verify now"* — and the link is the trap. PhishSift inspects
the URL **as text only**: it never fetches, resolves or follows the
link, so it is always safe to paste a suspicious URL into it. Every
verdict comes with a 0–100 risk score, a band
(`safe` / `suspicious` / `high_risk`), and a list of named signals
with plain-language explanations a non-technical user can act on.

Pure-Python core (standard library only), no API keys, no external
threat-intelligence feed, deterministic output. Served three ways:
FastAPI REST API, Streamlit UI, and a CLI with batch CSV support.

## Table of Contents

- [The Problem](#the-problem)
- [Features](#features)
- [How Scoring Works](#how-scoring-works)
- [Quickstart](#quickstart)
- [API](#api)
- [CLI](#cli)
- [Dataset](#dataset)
- [Evaluation](#evaluation)
- [Project Structure](#project-structure)
- [Configuration](#configuration)
- [Limitations](#limitations)
- [Roadmap](#roadmap)
- [Author](#author)
- [License](#license)

## The Problem

Phishing in Pakistan (and everywhere) rarely arrives as an obvious
malware attachment; it arrives as a link in a message that looks like
it came from a wallet, bank, courier or government office, asking the
victim to "verify", "update KYC" or "pay a redelivery fee". The real
destination hides behind tricks most people were never taught to spot:
the brand name sitting in a subdomain of a stranger's domain
(`jazzcash.secure-verify.top`), a look-alike spelling (`paypa1.com`),
a link shortener, an `@` sign that makes the first part of the URL
pure decoration, or a cheap `.xyz` domain registered an hour ago.

Existing answers are heavy: browser blocklists only know URLs already
reported, and commercial threat-intel APIs need keys, money and
sending the URL to a third party. PhishSift takes the opposite
approach — transparent lexical rules that run anywhere, offline, and
*explain themselves*, so a support agent, SME owner or family member
can see exactly why a link looks wrong.

## Features

| Feature | Detail |
|---|---|
| Never fetches the URL | Pure lexical analysis of the string; no DNS, no HTTP, no redirect following |
| Brand impersonation | 24 brands (JazzCash, EasyPaisa, Meezan, HBL, UBL, MCB, NADRA, FBR, Daraz, TCS, PayPal, Google, …) detected in subdomain/domain/path/query when the registrable domain is not official |
| Typosquat detection | Levenshtein edit distance + digit-for-letter swaps (`paypa1`, `g00gle`, `jazzca5h-verify`) |
| Explainable score | 0–100, banded safe / suspicious / high_risk, every point traced to a named signal with an explanation |
| ~25 lexical signals | IP host, `@` userinfo trick, punycode/homographs, stacked subdomains, entropy, hyphens/digits, suspicious TLDs, shorteners, free hosting, credential-harvest wording, open-redirect params, percent/double encoding, non-standard ports, plain HTTP, double extensions, dangerous schemes (`data:`, `javascript:`) |
| Allow/block lists | Overrides via env vars or per-call arguments; reserved example domains allowlisted by default |
| Batch mode | CSV in → scored CSV out via CLI, `POST /analyze/batch`, or Streamlit upload |
| Three interfaces | FastAPI REST API, Streamlit UI, argparse CLI with `--json` and meaningful exit codes |
| Honest evaluation | Curated 68-row sample set with confusion matrix and an explicit not-real-world-accuracy caveat |

## How Scoring Works

Each rule that fires adds its points; the total is capped at 100.
Bands: **safe** < 35, **suspicious** 35–64, **high_risk** ≥ 65.
No single weak signal can condemn a URL — it takes a combination,
which is how real phishing links look.

| Signal | Points | What it catches |
|---|---:|---|
| `dangerous_scheme` | 70 | `data:` / `javascript:` / `vbscript:` / `file:` links |
| `brand_impersonation` | 30 | Brand name present but domain not official |
| `typosquat_close` | 30 | Domain label 1 edit (or a digit swap) from a brand |
| `ip_host` / `encoded_ip_host` | 25 | Raw or number-encoded IP instead of a domain |
| `credential_keywords` | 8 each, cap 24 | login / verify / secure / otp / kyc / suspended … |
| `at_sign_userinfo` | 20 | `@` trick hiding the real host |
| `typosquat_near` | 20 | Domain label 2 edits from a brand |
| `double_extension` | 20 | `invoice.pdf.exe`-style malware lure |
| `url_shortener` | 20 | bit.ly / tinyurl / t.co … hiding the destination |
| `punycode_host` | 15 | `xn--…` host (decoded form shown) |
| `mixed_script_host` | 15 | Cyrillic/Greek look-alike letters (homograph) |
| `excessive_subdomains` | 15 | 3+ subdomains stacked to look official |
| `suspicious_tld` | 15 | `.xyz`, `.top`, `.click`, `.zip`, … |
| `open_redirect_param` | 15 | `?redirect=https://…` to another site |
| `encoded_host` | 15 | Percent-encoded host disguising its spelling |
| `executable_extension` | 15 | Link straight to `.exe` / `.apk` / `.scr` … |
| `long_url` | 10 | Over 100 characters |
| `high_entropy_host` | 10 | Random-looking generated domain label |
| `many_hyphens` / `many_digits` | 10 | Keyword-stuffed or digit-heavy label |
| `percent_encoding` / `double_encoding` | 10 | `%6c%6f…` / `%25…` filter evasion |
| `nonstandard_port` | 10 | e.g. `:8080` on a "banking" link |
| `many_subdomains` | 8 | 2 subdomains |
| `free_hosting` | 8 | pages.dev / netlify.app / github.io … |
| `redirect_param_present` | 8 | Redirect parameter present |
| `plain_http` | 8 | Not HTTPS |
| `underscore_host` | 8 | Impossible in a real registered domain |
| `medium_long_url` / `some_hyphens` / `some_digits` / `high_entropy_path` / `long_host` | 5 | Weak supporting evidence |

Allowlist matches cap the score at 5; blocklist matches force 100.
Both are reported as explicit override signals, never silently.

### Example

```text
$ phishsift https://secure-jazzcash-login.xyz/verify
URL          : https://secure-jazzcash-login.xyz/verify
Host         : secure-jazzcash-login.xyz (domain: secure-jazzcash-login.xyz)
Risk score   : 84/100
Band         : high_risk
Signals:
  [ 30] brand_impersonation: 'JazzCash' appears in the domain but the domain is 'secure-jazzcash-login.xyz', not an official JazzCash domain.
  [ 24] credential_keywords: Credential-harvest wording in the URL: login, secure, verify.
  [ 15] suspicious_tld: The '.xyz' ending is cheap and heavily abused for scam sites; banks/wallets use their country or well-known domains.
  [ 10] high_entropy_host: The domain label looks randomly generated (entropy 3.821), typical of throwaway phishing domains.
  [  5] some_hyphens: The domain label contains 2 hyphens.
Recommendation: Do not open this link and do not enter any details. ...
```

## Quickstart

```bash
git clone https://github.com/httpstalha/phishsift-url-detector.git
cd phishsift-url-detector
pip install -r requirements.txt

# CLI (no install needed)
PYTHONPATH=src python -m phishsift.cli https://secure-jazzcash-login.xyz/verify
PYTHONPATH=src python -m phishsift.cli https://www.jazzcash.com.pk --json

# API
PYTHONPATH=src uvicorn phishsift.api:app --reload
# → http://127.0.0.1:8000/docs

# Streamlit UI
streamlit run app.py

# Tests + evaluation
python -m pytest -q
python eval/run_eval.py
```

Docker:

```bash
docker compose up --build
# API → http://localhost:8000/docs   UI → http://localhost:8501
```

## API

| Endpoint | Description |
|---|---|
| `GET /health` | Status, version, analysis method |
| `POST /analyze` | `{"url": "..."}` → score, band, signals, features, recommendation |
| `POST /analyze/batch` | `{"urls": [...]}` (max 500) → per-URL results; invalid rows reported, not fatal |
| `GET /metrics` | Evaluation on the bundled curated sample set |

## CLI

```bash
phishsift <url>                      # human-readable verdict
phishsift <url> --json               # machine-readable
phishsift --batch urls.csv --output scored.csv
phishsift <url> --allowlist example.com --blocklist evil.xyz
```

Batch input needs a `url` column; output adds host, domain, score,
band, signal names and recommendation. Exit codes: `0` safe /
suspicious / batch done, `1` single URL is high_risk, `2` input error
— so it drops into scripts and CI checks.

## Dataset

`data/sample_urls.csv` — 68 curated rows (32 safe, 36 phishing-style)
with a note per row. Safe rows are official brand/government/news
URLs and reserved example domains. Phishing rows are **fictional**
hosts built to exercise each detection pattern; no real malicious
URL is included. `scripts/check_data.py` validates schema,
duplicates and parseability.

## Evaluation

`python eval/run_eval.py` scores the sample set (predicted phishing =
suspicious or high_risk band):

```text
dataset rows : 68 (phishing 36, safe 32)
accuracy     : 100.00%
precision    : 1.0000
recall       : 1.0000
F1           : 1.0000
confusion    : TP=36 FP=0 TN=32 FN=0
band counts  : {'safe': 32, 'high_risk': 24, 'suspicious': 12}
```

**Honest caveat:** this is a small hand-curated sample written
alongside the rules, so a perfect score mainly proves the rules cover
the patterns in the sample — it is **not** a real-world detection
accuracy claim. Real phishing also uses compromised legitimate sites
and fresh domains with clean-looking URLs, which lexical analysis
alone cannot catch (see Limitations).

## Project Structure

```text
phishsift-url-detector/
├── app.py                     # Streamlit UI
├── data/sample_urls.csv       # 68 curated labeled examples
├── eval/run_eval.py           # sample-set evaluation → results.json
├── scripts/check_data.py      # dataset validation
├── src/phishsift/
│   ├── config.py              # brands, TLDs, shorteners, keywords, weights
│   ├── normalize.py           # URL parsing, registrable-domain heuristic
│   ├── features.py            # lexical feature extraction
│   ├── brands.py              # impersonation + Levenshtein typosquats
│   ├── scoring.py             # weighted signals, bands, recommendations
│   ├── service.py             # analyze / batch / evaluate, allow-block lists
│   ├── schemas.py             # API request models
│   ├── api.py                 # FastAPI app
│   └── cli.py                 # argparse CLI (single + batch CSV)
├── tests/                     # pytest suite (114 tests)
├── Dockerfile / docker-compose.yml
├── pyproject.toml / requirements.txt
└── .github/workflows/ci.yml
```

## Configuration

| Variable | Purpose |
|---|---|
| `PHISHSIFT_ALLOWLIST` | Comma-separated extra hosts to always trust (score capped at 5) |
| `PHISHSIFT_BLOCKLIST` | Comma-separated extra hosts to always block (score forced to 100) |

See `.env.example`. Brands, suspicious TLDs, shorteners, keywords and
signal weights are plain data in `src/phishsift/config.py` — audit or
extend them for your own organisation's brands.

## Limitations

- **Lexical only.** The URL is never fetched, so page content,
  certificates, domain age and reputation are not checked. A phishing
  page on a compromised legitimate domain can score "safe".
- **Not a guarantee.** A safe band means "no strong signals in the
  URL text", not "this link is trustworthy". Always open banking and
  wallet services from the official app, and never share an OTP/PIN
  from a link someone sent you.
- The brand list and registrable-domain heuristic (built-in subset of
  multi-part suffixes like `com.pk`, `co.uk`) are intentionally small
  and offline; unusual suffixes may split a domain imperfectly.
- Shorteners are flagged, not unshortened — by design, since
  unshortening would mean fetching the URL.
- Weights are hand-tuned rules, not a trained model; treat the score
  as triage evidence, not a probability.

## Roadmap

- Optional, explicitly opt-in redirect expansion in a sandboxed mode
- Larger brand registry (regional banks, telcos, couriers) as data file
- Urdu/Roman-Urdu explanations for end users
- Browser-extension / WhatsApp-bot front ends on the same core
- Evaluation against a public phishing feed snapshot for honest
  real-world metrics

## Author

**Muhammad Talha Mazhar** — building AI & automation projects with
Python. GitHub: [@httpstalha](https://github.com/httpstalha)

## License

MIT — see [LICENSE](LICENSE).

import csv
import json

import pytest

from phishsift.cli import main
from phishsift.service import analyze_batch, analyze_url, evaluate, load_sample_rows

PHISH = "https://secure-jazzcash-login.xyz/verify"
SAFE = "https://www.jazzcash.com.pk/"


def test_analyze_shape():
    result = analyze_url(PHISH)
    for key in ("url", "host", "registrable_domain", "risk_score",
                "band", "signals", "features", "recommendation", "method"):
        assert key in result
    assert result["method"] == "lexical_only_no_fetch"
    assert 0 <= result["risk_score"] <= 100


def test_deterministic():
    assert analyze_url(PHISH) == analyze_url(PHISH)


def test_allowlist_override_caps_score():
    result = analyze_url(PHISH, allowlist={"secure-jazzcash-login.xyz"})
    assert result["override"] == "allowlist"
    assert result["risk_score"] <= 5
    assert result["band"] == "safe"


def test_default_allowlist_example_domain():
    result = analyze_url("https://example.com/login/verify/password")
    assert result["override"] == "allowlist"
    assert result["band"] == "safe"


def test_blocklist_override_forces_high_risk():
    result = analyze_url(SAFE, blocklist={"jazzcash.com.pk"})
    assert result["override"] == "blocklist"
    assert result["risk_score"] == 100
    assert result["band"] == "high_risk"


def test_default_blocklist_entry():
    result = analyze_url("https://known-phish.example/login")
    assert result["override"] == "blocklist"
    assert result["band"] == "high_risk"


def test_env_allowlist(monkeypatch):
    monkeypatch.setenv("PHISHSIFT_ALLOWLIST", "secure-jazzcash-login.xyz")
    assert analyze_url(PHISH)["override"] == "allowlist"


def test_batch_mixed_with_invalid():
    results = analyze_batch([SAFE, PHISH, ""])
    assert [r["band"] for r in results] == ["safe", "high_risk", "invalid"]
    assert results[2]["risk_score"] is None


def test_batch_empty_raises():
    with pytest.raises(ValueError):
        analyze_batch([])


def test_batch_too_large_raises():
    with pytest.raises(ValueError):
        analyze_batch([SAFE] * 501)


def test_sample_set_size_and_labels():
    rows = load_sample_rows()
    assert len(rows) >= 60
    assert {r["label"] for r in rows} == {"safe", "phishing"}
    assert len({r["url"] for r in rows}) == len(rows)


def test_eval_metrics_consistent():
    metrics = evaluate()
    cm = metrics["confusion_matrix"]
    assert cm["tp"] + cm["fp"] + cm["tn"] + cm["fn"] == metrics["dataset_rows"]
    assert metrics["accuracy"] >= 0.90
    assert "not" in metrics["note"]  # honest caveat present


# --- API ---------------------------------------------------------------

def test_api_health(client):
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_api_analyze_phishing(client):
    response = client.post("/analyze", json={"url": PHISH})
    assert response.status_code == 200
    body = response.json()
    assert body["band"] == "high_risk"
    assert body["signals"]


def test_api_analyze_safe(client):
    response = client.post("/analyze", json={"url": SAFE})
    assert response.json()["band"] == "safe"


def test_api_analyze_empty_rejected(client):
    assert client.post("/analyze", json={"url": ""}).status_code == 422


def test_api_analyze_hostless_rejected(client):
    response = client.post("/analyze", json={"url": "https:///no-host"})
    assert response.status_code == 422


def test_api_batch(client):
    response = client.post("/analyze/batch", json={"urls": [SAFE, PHISH]})
    assert response.status_code == 200
    body = response.json()
    assert body["count"] == 2
    assert body["results"][1]["band"] == "high_risk"


def test_api_metrics(client):
    response = client.get("/metrics")
    assert response.status_code == 200
    assert response.json()["dataset_rows"] >= 60


# --- CLI ---------------------------------------------------------------

def test_cli_safe_exit_zero(capsys):
    assert main([SAFE]) == 0
    out = capsys.readouterr().out
    assert "safe" in out
    assert "Risk score" in out


def test_cli_high_risk_exit_one(capsys):
    assert main([PHISH]) == 1
    assert "high_risk" in capsys.readouterr().out


def test_cli_json(capsys):
    assert main([PHISH, "--json"]) == 1
    body = json.loads(capsys.readouterr().out)
    assert body["band"] == "high_risk"
    assert body["host"] == "secure-jazzcash-login.xyz"


def test_cli_no_args_exit_two(capsys):
    assert main([]) == 2


def test_cli_invalid_url_exit_two(capsys):
    assert main(["https:///no-host"]) == 2


def test_cli_batch_csv(tmp_path, capsys):
    src = tmp_path / "urls.csv"
    dst = tmp_path / "scored.csv"
    src.write_text(f"url\n{SAFE}\n{PHISH}\n", encoding="utf-8")
    assert main(["--batch", str(src), "--output", str(dst)]) == 0
    rows = list(csv.DictReader(dst.open(encoding="utf-8")))
    assert [r["band"] for r in rows] == ["safe", "high_risk"]
    assert "brand_impersonation" in rows[1]["signals"]


def test_cli_batch_missing_url_column(tmp_path):
    src = tmp_path / "bad.csv"
    src.write_text("link\nhttps://example.com\n", encoding="utf-8")
    assert main(["--batch", str(src)]) == 2


def test_cli_allowlist_flag(capsys):
    code = main([PHISH, "--allowlist", "secure-jazzcash-login.xyz"])
    assert code == 0
    assert "allowlist_override" in capsys.readouterr().out

import pytest

from phishsift.config import WEIGHTS
from phishsift.features import extract_features, shannon_entropy
from phishsift.normalize import parse_url
from phishsift.scoring import band_for_score
from phishsift.service import analyze_url


def features(url):
    return extract_features(parse_url(url))


def signal_names(result):
    return {s["name"] for s in result["signals"]}


def test_entropy_empty_and_uniform():
    assert shannon_entropy("") == 0.0
    assert shannon_entropy("aaaa") == 0.0
    assert shannon_entropy("abcd") == 2.0


def test_ip_feature():
    f = features("http://185.220.10.44/login")
    assert f["is_ip_host"] is True


def test_encoded_ip_feature():
    f = features("http://2130706433/login")
    assert f["is_encoded_ip_host"] is True


def test_shortener_feature():
    assert features("https://bit.ly/abc")["is_shortener"] is True
    assert features("https://example.com/")["is_shortener"] is False


def test_suspicious_tld_feature():
    assert features("https://verify-now.xyz/")["suspicious_tld"] is True
    assert features("https://example.com/")["suspicious_tld"] is False


def test_keywords_found_and_deduped():
    f = features("https://verify-now.xyz/login?x=log-in")
    assert "login" in f["credential_keywords"]
    assert "log-in" not in f["credential_keywords"]
    assert "verify" in f["credential_keywords"]


def test_redirect_param_offsite():
    f = features("https://example.com/?redirect=https://evil.xyz/phish")
    assert f["redirect_params"][0]["points_offsite"] is True


def test_redirect_param_relative():
    f = features("https://example.com/?next=/dashboard")
    assert f["redirect_params"][0]["points_offsite"] is False


def test_percent_encoding_count():
    f = features("https://example.com/%6c%6f%67%69%6e")
    assert f["percent_encoding_count"] == 5


def test_double_encoding():
    assert features("https://example.com/%256cogin")["double_encoded"] is True


def test_double_extension():
    assert features("https://x.xyz/invoice.pdf.exe")["double_extension"] is True
    assert features("https://x.xyz/invoice.pdf")["double_extension"] is False


def test_executable_extension():
    assert features("https://x.top/winner.apk")["executable_extension"] is True


def test_nonstandard_port():
    assert features("http://x.xyz:8080/")["nonstandard_port"] is True
    assert features("https://example.com:443/")["nonstandard_port"] is False


def test_plain_http():
    assert features("http://example.com/")["plain_http"] is True
    assert features("https://example.com/")["plain_http"] is False


def test_underscore_host():
    assert features("https://secure_login.xyz/")["underscore_in_host"] is True


def test_free_hosting():
    f = features("https://jazzcash-verify.pages.dev/login")
    assert f["free_hosting_suffix"] == "pages.dev"


def test_mixed_script_host():
    # Cyrillic 'а' (U+0430) imitating Latin 'a' in "paypal".
    f = features("https://p\u0430ypal.com/login")
    assert f["host_has_non_ascii"] is True
    assert "CYRILLIC" in f["host_scripts"]


def test_punycode_feature():
    assert features("https://xn--mnchen-3ya.de/")["is_punycode"] is True


@pytest.mark.parametrize("score,band", [
    (0, "safe"), (34, "safe"), (35, "suspicious"),
    (64, "suspicious"), (65, "high_risk"), (100, "high_risk"),
])
def test_band_thresholds(score, band):
    assert band_for_score(score) == band


def test_all_weights_positive():
    assert all(points > 0 for points in WEIGHTS.values())


def test_official_site_scores_safe():
    result = analyze_url("https://www.jazzcash.com.pk/")
    assert result["band"] == "safe"
    assert result["risk_score"] == 0
    assert "official_brand_domain" in signal_names(result)


def test_classic_phishing_high_risk():
    result = analyze_url("https://secure-jazzcash-login.xyz/verify")
    assert result["band"] == "high_risk"
    assert result["risk_score"] >= 65
    names = signal_names(result)
    assert "brand_impersonation" in names
    assert "suspicious_tld" in names
    assert "credential_keywords" in names


def test_score_capped_at_100():
    result = analyze_url(
        "http://www.jazzcash.com.pk@185.220.10.44:8080/"
        "secure-login-verify-account-update-password/invoice.pdf.exe")
    assert result["risk_score"] == 100
    assert result["band"] == "high_risk"


def test_signals_sorted_by_points_desc():
    result = analyze_url("https://secure-jazzcash-login.xyz/verify")
    points = [s["points"] for s in result["signals"]]
    assert points == sorted(points, reverse=True)


def test_every_signal_explained():
    result = analyze_url("http://hbl-account-update.xyz/confirm")
    assert result["signals"]
    for signal in result["signals"]:
        assert signal["name"]
        assert len(signal["explanation"]) > 20


@pytest.mark.parametrize("url", [
    "data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==",
    "javascript:alert(document.cookie)",
])
def test_dangerous_scheme_high_risk(url):
    result = analyze_url(url)
    assert result["band"] == "high_risk"
    assert "dangerous_scheme" in signal_names(result)


def test_at_sign_signal():
    result = analyze_url("https://www.jazzcash.com.pk@evil-verify.xyz/login")
    assert "at_sign_userinfo" in signal_names(result)
    assert result["host"] == "evil-verify.xyz"


def test_shortener_alone_is_not_high_risk():
    result = analyze_url("https://bit.ly/3AbCdEf")
    assert result["band"] in {"safe", "suspicious"}
    assert "url_shortener" in signal_names(result)


def test_plain_http_adds_points():
    https = analyze_url("https://verify-account-now.com/login")
    http = analyze_url("http://verify-account-now.com/login")
    assert http["risk_score"] > https["risk_score"]


def test_long_url_signal():
    url = "https://example.com/" + "a" * 120
    assert "long_url" in signal_names(analyze_url(url))


def test_excessive_subdomains_signal():
    result = analyze_url("http://login.verify.secure.update-account.xyz/")
    assert "excessive_subdomains" in signal_names(result)

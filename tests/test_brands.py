import pytest

from phishsift.brands import find_brand_hits, is_official_domain, levenshtein
from phishsift.normalize import parse_url


@pytest.mark.parametrize("a,b,distance", [
    ("paypal", "paypal", 0),
    ("paypa1", "paypal", 1),
    ("netfliix", "netflix", 1),
    ("microsfot", "microsoft", 2),
    ("", "abc", 3),
    ("abc", "", 3),
    ("kitten", "sitting", 3),
])
def test_levenshtein(a, b, distance):
    assert levenshtein(a, b) == distance


def hits(url):
    return find_brand_hits(parse_url(url))


def test_official_domain_no_hits():
    assert hits("https://www.jazzcash.com.pk/login") == []
    assert is_official_domain(parse_url("https://www.jazzcash.com.pk/")) == "JazzCash"


def test_brand_in_domain_impersonation():
    result = hits("https://secure-jazzcash-login.xyz/verify")
    assert any(h.kind == "impersonation" and h.brand_name == "JazzCash"
               for h in result)


def test_brand_in_subdomain_impersonation():
    result = hits("https://jazzcash.secure-verify.top/login")
    assert any(h.kind == "impersonation" for h in result)


def test_brand_in_path_impersonation():
    result = hits("https://secure-verify.top/jazzcash/login")
    assert any(h.kind == "impersonation" and "path" in h.detail
               for h in result)


def test_brand_with_separators_matched():
    result = hits("https://jazz-cash-verify.xyz/")
    assert any(h.brand_name == "JazzCash" for h in result)


def test_short_token_in_path_not_flagged():
    # "hbl" in a path is too weak; only host mentions count.
    assert hits("https://www.example.org/hbl/news") == []


def test_short_token_in_domain_flagged():
    result = hits("http://hbl-account-update.xyz/confirm")
    assert any(h.brand_name == "HBL" for h in result)


@pytest.mark.parametrize("url", [
    "https://www.paypa1.com/login",
    "https://g00gle.com/login",
    "https://jazzca5h-verify.xyz/",
])
def test_digit_swap_typosquat(url):
    assert any(h.kind == "typosquat_close" for h in hits(url))


def test_typosquat_distance_one():
    assert any(h.kind == "typosquat_close"
               for h in hits("https://netfliix.com/billing"))


def test_typosquat_distance_two_is_near():
    assert any(h.kind == "typosquat_near"
               for h in hits("https://microsfot.com/login"))


def test_safe_word_not_typosquat():
    assert hits("https://apply.example.org/jobs") == []


def test_unrelated_domain_no_hits():
    assert hits("https://www.dawn.com/news") == []


def test_ip_host_no_brand_hits():
    assert hits("http://185.220.10.44/jazzcash/login") == []

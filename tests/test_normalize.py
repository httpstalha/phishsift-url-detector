import pytest

from phishsift.normalize import parse_url, split_registrable


def test_full_url():
    p = parse_url("https://www.jazzcash.com.pk/login?next=/home")
    assert p.scheme == "https"
    assert p.host == "www.jazzcash.com.pk"
    assert p.registrable_domain == "jazzcash.com.pk"
    assert p.subdomains == ["www"]
    assert p.tld == "com.pk"
    assert p.assumed_scheme is False


def test_no_scheme_assumes_https():
    p = parse_url("secure-jazzcash-login.xyz/verify")
    assert p.assumed_scheme is True
    assert p.scheme == "https"
    assert p.host == "secure-jazzcash-login.xyz"


def test_uppercase_host_lowercased():
    p = parse_url("HTTPS://WWW.Example.COM/Path")
    assert p.host == "www.example.com"
    assert p.scheme == "https"


def test_trailing_dot_removed():
    p = parse_url("https://www.example.com./")
    assert p.host == "www.example.com"


def test_port_parsed():
    p = parse_url("http://wallet-verify.xyz:8080/login")
    assert p.port == 8080
    assert p.host == "wallet-verify.xyz"


def test_host_port_without_scheme():
    p = parse_url("example.com:8443/login")
    assert p.host == "example.com"
    assert p.port == 8443
    assert p.assumed_scheme is True


def test_userinfo_at_sign():
    p = parse_url("https://www.jazzcash.com.pk@evil-verify.xyz/login")
    assert p.userinfo == "www.jazzcash.com.pk"
    assert p.host == "evil-verify.xyz"


def test_punycode_decoded():
    p = parse_url("https://xn--mnchen-3ya.de/")
    assert p.decoded_host == "münchen.de"


def test_ip_host():
    p = parse_url("http://185.220.10.44/login")
    assert p.is_ip is True
    assert p.registrable_domain == "185.220.10.44"


def test_private_ip_flagged():
    assert parse_url("http://192.168.1.10/admin").is_private_ip is True
    assert parse_url("http://127.0.0.1:8000/").is_private_ip is True


def test_public_ip_not_private():
    assert parse_url("http://185.220.10.44/").is_private_ip is False


@pytest.mark.parametrize("raw", ["", "   ", None])
def test_empty_raises(raw):
    with pytest.raises(ValueError):
        parse_url(raw)


def test_hostless_raises():
    with pytest.raises(ValueError):
        parse_url("https:///just-a-path")


@pytest.mark.parametrize("raw,scheme", [
    ("data:text/html,<script>alert(1)</script>", "data"),
    ("javascript:alert(document.cookie)", "javascript"),
    ("vbscript:msgbox(1)", "vbscript"),
    ("file:///etc/passwd", "file"),
])
def test_dangerous_schemes_parse_with_empty_host(raw, scheme):
    p = parse_url(raw)
    assert p.scheme == scheme
    assert p.host == ""


def test_wrapped_link_punctuation_stripped():
    p = parse_url("<https://www.example.com/path>.")
    assert p.host == "www.example.com"


def test_query_params_parsed():
    p = parse_url("https://example.com/?redirect=https://evil.xyz&x=1")
    assert ("redirect", "https://evil.xyz") in p.query_params


@pytest.mark.parametrize("host,registrable,subdomains", [
    ("www.example.com", "example.com", ["www"]),
    ("a.b.c.example.com", "example.com", ["a", "b", "c"]),
    ("login.jazzcash.com.pk", "jazzcash.com.pk", ["login"]),
    ("www.bbc.co.uk", "bbc.co.uk", ["www"]),
    ("example.com", "example.com", []),
    ("localhost", "localhost", []),
])
def test_split_registrable(host, registrable, subdomains):
    reg, subs, _tld = split_registrable(host)
    assert reg == registrable
    assert subs == subdomains


def test_registrable_label():
    assert parse_url("https://login.jazzcash.com.pk/").registrable_label == "jazzcash"

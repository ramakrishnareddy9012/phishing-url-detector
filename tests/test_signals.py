from phishing_detector.signals import analyse, edit_distance
from phishing_detector.url_parts import parse, refang


def names(url: str) -> set[str]:
    return {signal.name for signal in analyse(url)}


def test_refang():
    assert refang("hxxp://evil[.]tk") == "http://evil.tk"


def test_registrable_domain_handles_multi_part_suffix():
    assert parse("https://login.sbi.co.in/x").registrable_domain == "sbi.co.in"
    assert parse("https://a.b.example.com").registrable_domain == "example.com"


def test_ip_literal():
    assert "ip_literal_host" in names("http://192.168.4.10/login.php")


def test_punycode():
    assert "punycode_host" in names("https://xn--pypal-4ve.com/login")


def test_userinfo_trick():
    assert "userinfo_trick" in names("http://paypal.com@evil.tk/signin")


def test_brand_in_subdomain():
    assert "brand_in_subdomain" in names("https://paypal.com.secure-verify.tk/login")


def test_typosquat():
    assert "typosquat_domain" in names("https://paypa1.com/login")


def test_homoglyph_typosquat():
    assert "typosquat_domain" in names("https://paypaI.com/login")


def test_brand_prefix_domain():
    assert "brand_prefix_domain" in names("https://paypal-secure.com/login")


def test_subdomain_depth():
    assert "excessive_subdomains" in names("https://a.b.c.example.com/")


def test_suspicious_tld():
    assert "suspicious_tld" in names("https://collect-data.xyz/")


def test_credential_keywords():
    assert "credential_keywords" in names("https://x.example.com/account/verify?password=1")


def test_shortener():
    assert "url_shortener" in names("https://bit.ly/3xYz")


def test_nonstandard_port():
    assert "nonstandard_port" in names("http://example.com:8081/login")


def test_encoded_characters():
    assert "encoded_characters" in names("https://example.com/a%2fb%00")


def test_no_tls():
    assert "no_tls" in names("http://example.com/")


def test_dangerous_scheme():
    assert "dangerous_scheme" in names("javascript:alert(document.cookie)")


def test_hyphenated_host():
    assert "hyphenated_host" in names("https://paypal-secure-login-update.tk/")


def test_clean_url_has_no_signals():
    assert names("https://www.google.com/search?q=login+page") == set()


def test_brand_domain_is_not_flagged_for_brand():
    assert "brand_in_subdomain" not in names("https://www.paypal.com/signin")
    assert "typosquat_domain" not in names("https://www.paypal.com/signin")


def test_edit_distance():
    assert edit_distance("paypal", "paypal") == 0
    assert edit_distance("paypa1", "paypal") == 1
    assert edit_distance("", "abc") == 3

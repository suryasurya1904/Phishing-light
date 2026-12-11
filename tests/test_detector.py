from __future__ import annotations

import pytest

from app.detector import analyze_url, normalize_url


def flag_names(result):
    return {flag["name"] for flag in result["flags"]}


def test_normalize_adds_scheme():
    assert normalize_url("example.com/login") == "http://example.com/login"
    assert normalize_url("  https://example.com  ") == "https://example.com"
    assert normalize_url("") == ""


@pytest.mark.parametrize("value", ["", "   "])
def test_empty_input_returns_error(value):
    result = analyze_url(value)
    assert result["ok"] is False
    assert result["error"]


@pytest.mark.parametrize(
    "value",
    [
        "not a url !!",
        "hello",
        "http://",
        "ftp://example.com/file",
        "http://exa mple.com",
    ],
)
def test_invalid_inputs_return_errors(value):
    result = analyze_url(value)
    assert result["ok"] is False
    assert isinstance(result["error"], str) and result["error"]


def test_input_length_cap():
    too_long = "http://example.com/" + ("a" * 2048)
    result = analyze_url(too_long)
    assert result["ok"] is False
    assert "too long" in result["error"].lower()


def test_trusted_domain_is_safe():
    result = analyze_url("https://www.google.com")
    assert result["ok"] is True
    assert result["verdict"] == "safe"
    assert result["score_percent"] == 0
    assert "trusted_domain" in flag_names(result)


def test_ip_host_is_likely_phishing():
    result = analyze_url("http://192.168.0.1/login")
    assert result["ok"] is True
    assert result["verdict"] == "likely_phishing"
    assert "ip_host" in flag_names(result)
    assert result["score"] >= 0.7


def test_shortener_is_caution():
    result = analyze_url("http://bit.ly/3xYz")
    assert result["ok"] is True
    assert result["verdict"] == "caution"
    assert "shortener" in flag_names(result)
    assert "no_https" in flag_names(result)


def test_lookalike_domain_is_likely_phishing():
    result = analyze_url("http://secure-login.paypal-verify.xyz/account")
    assert result["ok"] is True
    assert result["verdict"] == "likely_phishing"
    names = flag_names(result)
    assert {"brand_impersonation", "risky_tld", "many_hyphens", "suspicious_keywords"} <= names


def test_at_symbol_flag():
    result = analyze_url("http://example.com@evil.xyz/login")
    assert result["ok"] is True
    assert "at_symbol" in flag_names(result)


def test_punycode_flag():
    result = analyze_url("https://xn--pple-43d.com/login")
    assert result["ok"] is True
    assert "punycode" in flag_names(result)


def test_https_is_not_flagged():
    result = analyze_url("https://example.org/about")
    assert result["ok"] is True
    assert "no_https" not in flag_names(result)
    assert "no_signals" in flag_names(result)
    assert result["flags"]


def test_score_bounds_are_respected():
    result = analyze_url(
        "http://secure-account-update-login-verify-bank.paypal-verify.xyz/"
        "account/login/verify/secure/update/bank/paypal"
    )
    assert result["ok"] is True
    assert 0.0 <= result["score"] <= 1.0
    assert 0 <= result["score_percent"] <= 100
    assert result["verdict"] == "likely_phishing"

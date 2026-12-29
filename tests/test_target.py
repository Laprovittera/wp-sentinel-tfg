"""Target validation tests."""

import pytest

from wpsentinel.target import TargetError, build_target


def test_valid_hostname():
    t = build_target("example.com")
    assert t.host == "example.com"
    assert t.base_url == "https://example.com"
    assert t.is_ip is False


def test_url_with_http_scheme():
    t = build_target("http://example.com:8080")
    assert t.scheme == "http"
    assert t.port == 8080
    assert t.base_url == "http://example.com:8080"


def test_ip_target():
    t = build_target("93.184.216.34")
    assert t.is_ip is True
    assert t.ip == "93.184.216.34"
    assert t.is_private() is False


def test_private_ip_detected():
    t = build_target("192.168.1.10")
    assert t.is_private() is True


def test_invalid_hostname_rejected():
    with pytest.raises(TargetError):
        build_target("not a host!!!")


def test_loopback_rejected():
    with pytest.raises(TargetError):
        build_target("localhost")


def test_bad_scheme_rejected():
    with pytest.raises(TargetError):
        build_target("ftp://example.com")


def test_empty_rejected():
    with pytest.raises(TargetError):
        build_target("")


def test_assume_scheme():
    t = build_target("example.com", assume_scheme="http")
    assert t.scheme == "http"
    assert t.base_url == "http://example.com"


def test_trailing_slash_stripped():
    t = build_target("https://example.com/")
    assert t.base_url == "https://example.com"

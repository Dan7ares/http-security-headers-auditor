"""Tests for headers_auditor. No network access required."""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from headers_auditor import (  # noqa: E402
    AuditResult,
    evaluate_headers,
    format_report,
    result_to_dict,
)


def test_evaluate_headers_all_good() -> None:
    """A response with all secure headers correctly set should score 100."""
    headers = {
        "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
        "Content-Security-Policy": "default-src 'self'",
        "X-Frame-Options": "DENY",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
        "Permissions-Policy": "geolocation=()",
        "Set-Cookie": "session=abc; Secure; HttpOnly",
    }
    result = AuditResult(url="https://example.com", status_code=200, checks=evaluate_headers(headers))
    assert result.score == 100
    assert result.grade == "A"


def test_evaluate_headers_missing_all() -> None:
    """A response with no security headers should score 0 and grade F."""
    result = AuditResult(url="https://example.com", status_code=200, checks=evaluate_headers({}))
    assert result.score == 0
    assert result.grade == "F"
    assert all(not c.present for c in result.checks)


def test_hsts_missing_max_age_flagged_as_issue() -> None:
    """HSTS present but without max-age should be flagged with an issue."""
    headers = {"Strict-Transport-Security": "includeSubDomains"}
    checks = evaluate_headers(headers)
    hsts = next(c for c in checks if c.name == "Strict-Transport-Security")
    assert hsts.present is True
    assert hsts.issue is not None


def test_csp_unsafe_inline_flagged() -> None:
    """A CSP using unsafe-inline should be flagged as weakened."""
    headers = {"Content-Security-Policy": "default-src 'self'; script-src 'unsafe-inline'"}
    checks = evaluate_headers(headers)
    csp = next(c for c in checks if c.name == "Content-Security-Policy")
    assert csp.issue is not None


def test_cookie_without_flags_flagged() -> None:
    """A Set-Cookie header missing Secure/HttpOnly flags should be flagged."""
    headers = {"Set-Cookie": "session=abc"}
    checks = evaluate_headers(headers)
    cookie = next(c for c in checks if c.name.startswith("Set-Cookie"))
    assert cookie.issue is not None
    assert "Secure" in cookie.issue
    assert "HttpOnly" in cookie.issue


def test_cookie_absent_is_not_penalized() -> None:
    """No Set-Cookie header at all should not count as an issue."""
    headers = {"X-Content-Type-Options": "nosniff"}
    checks = evaluate_headers(headers)
    cookie = next(c for c in checks if c.name.startswith("Set-Cookie"))
    assert cookie.issue is None


def test_format_report_contains_key_sections() -> None:
    """The text report should include URL, score and grade."""
    result = AuditResult(url="https://example.com", status_code=200, checks=evaluate_headers({}))
    report = format_report(result)
    assert "https://example.com" in report
    assert "Puntaje:" in report
    assert "Grado F" in report


def test_result_to_dict_is_json_serializable() -> None:
    """result_to_dict should produce a plain dict usable with json.dumps."""
    import json

    result = AuditResult(url="https://example.com", status_code=200, checks=evaluate_headers({}))
    data = result_to_dict(result)
    serialized = json.dumps(data)
    assert "https://example.com" in serialized
    assert data["grade"] == "F"

"""End-to-end: scan the vulnerable fixture server and assert on findings."""

import pytest

from vulnhawk.core.http import HttpClient, ClientConfig
from vulnhawk.core.target import Target
from vulnhawk.core.scanner import Scanner
from vulnhawk.checks import registry
from vulnhawk.checks import command_injection, blind_sql_injection
from vulnhawk.report.reporter import to_json, to_html


def _scan(url, checks, headers=None, cookies=None):
    client = HttpClient(ClientConfig(delay=0.0, headers=headers or {},
                                     cookies=cookies or {}))
    target = Target.from_url(url)
    return Scanner(client, target, checks, max_pages=20, max_depth=2).run()


def test_crawler_finds_params_and_forms(live_server):
    result = _scan(live_server, registry.PASSIVE)
    assert any("q" in p for p in result.crawl.param_urls.values())
    assert any(f.method == "post" for f in result.crawl.forms)


def test_detects_sql_injection(live_server):
    result = _scan(live_server, [registry.BY_NAME["sql-injection"]])
    titles = [f.title for f in result.findings]
    assert any("SQL injection" in t for t in titles)


def test_detects_reflected_xss(live_server):
    result = _scan(live_server, [registry.BY_NAME["reflected-xss"]])
    assert any("Reflected input" in f.title for f in result.findings)


def test_detects_exposed_env_file(live_server):
    result = _scan(live_server, [registry.BY_NAME["info-disclosure"]])
    assert any(".env" in f.title for f in result.findings)


def test_flags_missing_security_headers(live_server):
    result = _scan(live_server, [registry.BY_NAME["security-headers"]])
    assert any("content-security-policy" in f.title for f in result.findings)


def test_flags_csrf_on_post_form(live_server):
    result = _scan(live_server, [registry.BY_NAME["csrf"]])
    assert any("CSRF" in f.title for f in result.findings)


def test_detects_path_traversal(live_server):
    result = _scan(live_server, [registry.BY_NAME["path-traversal"]])
    assert any("path traversal" in f.title.lower() for f in result.findings)


def test_detects_open_redirect(live_server):
    result = _scan(live_server, [registry.BY_NAME["open-redirect"]])
    assert any("open redirect" in f.title.lower() for f in result.findings)


def test_detects_file_upload_form(live_server):
    result = _scan(live_server, [registry.BY_NAME["file-upload"]])
    assert any("file upload" in f.title.lower() for f in result.findings)


def test_detects_boolean_blind_sqli(live_server):
    result = _scan(live_server, [registry.BY_NAME["blind-sql-injection"]])
    assert any("blind sqli" in f.title.lower() for f in result.findings)


def test_detects_command_injection_time_based(live_server, monkeypatch):
    # Shrink the detection margin so the fixture's short sleep trips it quickly.
    monkeypatch.setattr(command_injection, "MARGIN", 1.0)
    result = _scan(live_server, [registry.BY_NAME["command-injection"]])
    assert any("command injection" in f.title.lower() for f in result.findings)


def test_authenticated_scan_sends_headers(live_server):
    # Header/cookie plumbing should not break a scan.
    result = _scan(live_server, registry.PASSIVE,
                   headers={"Authorization": "Bearer t"}, cookies={"sid": "x"})
    assert result.requests_sent > 0


def test_reports_render(live_server):
    result = _scan(live_server, registry.ALL)
    assert '"findings"' in to_json(result)
    assert "VulnHawk" in to_html(result)


def test_scope_blocks_offsite_requests():
    target = Target.from_url("http://127.0.0.1:1/")
    # An offsite URL must be rejected by scope, never requested.
    assert not target.in_scope("http://attacker.example/")

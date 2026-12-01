"""End-to-end: scan the vulnerable fixture server and assert on findings."""

from vulnhawk.core.http import HttpClient, ClientConfig
from vulnhawk.core.target import Target
from vulnhawk.core.scanner import Scanner
from vulnhawk.checks import registry
from vulnhawk.report.reporter import to_json, to_html


def _scan(url, checks):
    client = HttpClient(ClientConfig(delay=0.0))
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


def test_reports_render(live_server):
    result = _scan(live_server, registry.ALL)
    assert '"findings"' in to_json(result)
    assert "VulnHawk" in to_html(result)


def test_scope_blocks_offsite_requests():
    target = Target.from_url("http://127.0.0.1:1/")
    # An offsite URL must be rejected by scope, never requested.
    assert not target.in_scope("http://attacker.example/")

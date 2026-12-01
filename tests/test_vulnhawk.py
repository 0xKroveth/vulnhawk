"""End-to-end tests for the single-file scanner against a vulnerable fixture."""

import pytest


def _scan(vh, url, checks, headers=None, cookies=None):
    vh.HEADERS = headers or {}
    vh.COOKIES = cookies or {}
    vh.MAX_PAGES, vh.MAX_DEPTH = 20, 2
    client = vh.HttpClient()
    target = vh.Target.from_url(url)
    return vh.scan(client, target, checks)


# --- core units -------------------------------------------------------
def test_target_scope(vh):
    t = vh.Target.from_url("example.com/path?a=1")
    assert t.host == "example.com"
    assert t.in_scope("http://example.com/x")
    assert not t.in_scope("http://evil.com/")


def test_target_rejects_non_http(vh):
    with pytest.raises(ValueError):
        vh.Target.from_url("ftp://example.com")


def test_grade_tracks_worst(vh):
    assert vh.grade([]) == "A"
    crit = vh.Finding("c", "t", vh.Severity.CRITICAL, "u", "d")
    assert vh.grade([crit]) == "F"


# --- detection --------------------------------------------------------
def test_crawler_finds_params_and_forms(vh, live_server):
    r = _scan(vh, live_server, vh.PASSIVE)
    assert r.crawl.param_urls
    assert any(f.method == "post" for f in r.crawl.forms)


def test_sql_injection(vh, live_server):
    r = _scan(vh, live_server, [vh.SqlInjection])
    assert any("SQL injection" in f.title for f in r.findings)


def test_reflected_xss(vh, live_server):
    r = _scan(vh, live_server, [vh.ReflectedXss])
    assert any("Reflected XSS" in f.title for f in r.findings)


def test_path_traversal(vh, live_server):
    r = _scan(vh, live_server, [vh.PathTraversal])
    assert any("path traversal" in f.title.lower() for f in r.findings)


def test_open_redirect(vh, live_server):
    r = _scan(vh, live_server, [vh.OpenRedirect])
    assert any("open redirect" in f.title.lower() for f in r.findings)


def test_file_upload(vh, live_server):
    r = _scan(vh, live_server, [vh.FileUpload])
    assert any("file upload" in f.title.lower() for f in r.findings)


def test_boolean_blind_sqli(vh, live_server):
    r = _scan(vh, live_server, [vh.BlindSqlInjection])
    assert any("blind sqli" in f.title.lower() for f in r.findings)


def test_command_injection_time_based(vh, live_server, monkeypatch):
    monkeypatch.setattr(vh, "_CMD_MARGIN", 1.0)
    r = _scan(vh, live_server, [vh.CommandInjection])
    assert any("command injection" in f.title.lower() for f in r.findings)


def test_exposed_env_and_headers(vh, live_server):
    r = _scan(vh, live_server, [vh.InfoDisclosure, vh.SecurityHeaders])
    assert any(".env" in f.title for f in r.findings)
    assert any("content-security-policy" in f.title.lower() for f in r.findings)


def test_csrf(vh, live_server):
    r = _scan(vh, live_server, [vh.Csrf])
    assert any("CSRF" in f.title for f in r.findings)


def test_authenticated_scan_sends(vh, live_server):
    r = _scan(vh, live_server, vh.PASSIVE,
              headers={"Authorization": "Bearer t"}, cookies={"sid": "x"})
    assert r.requests_sent > 0


def test_cors_reflects_origin(vh, live_server):
    r = _scan(vh, live_server, [vh.Cors])
    assert any("cors" in f.title.lower() for f in r.findings)


def test_ssti(vh, live_server):
    r = _scan(vh, live_server, [vh.Ssti])
    assert any("template injection" in f.title.lower() for f in r.findings)


def test_sqli_via_post_form(vh, live_server):
    r = _scan(vh, live_server, [vh.SqlInjection])
    assert any("POST 'user'" in f.url for f in r.findings)


def test_reflected_xss_via_post_form(vh, live_server):
    r = _scan(vh, live_server, [vh.ReflectedXss])
    assert any(f.check == "reflected-xss" and "POST 'user'" in f.url for f in r.findings)


def test_injection_points_cover_forms(vh, live_server):
    client = vh.HttpClient()
    crawl = vh.Crawler(client, vh.Target.from_url(live_server)).crawl()
    pts = vh.build_points(crawl)
    assert any(p.method == "post" and p.param == "user" for p in pts)
    assert any(p.method == "get" for p in pts)


def test_private_ip_disclosure(vh, live_server):
    r = _scan(vh, live_server, [vh.InfoDisclosure])
    assert any("private IP" in f.title for f in r.findings)


def test_reports_render(vh, live_server):
    r = _scan(vh, live_server, vh.PASSIVE + vh.ACTIVE_CHECKS)
    assert '"findings"' in vh.report_json(r)
    assert "VulnHawk" in vh.report_html(r)

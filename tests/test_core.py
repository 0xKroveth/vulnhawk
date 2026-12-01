from vulnhawk.core.target import Target
from vulnhawk.core.findings import Finding, Severity, grade


def test_target_parses_and_scopes():
    t = Target.from_url("example.com/path?a=1")
    assert t.host == "example.com"
    assert t.scheme == "http"
    assert t.in_scope("http://example.com/other")
    assert not t.in_scope("http://evil.com/")


def test_target_rejects_non_http():
    import pytest
    with pytest.raises(ValueError):
        Target.from_url("ftp://example.com")


def test_grade_tracks_worst_finding():
    assert grade([]) == "A"
    low = Finding("c", "t", Severity.LOW, "u", "d")
    crit = Finding("c", "t", Severity.CRITICAL, "u", "d")
    assert grade([low]) == "B"
    assert grade([low, crit]) == "F"


def test_finding_serializes_severity_as_label():
    f = Finding("c", "t", Severity.HIGH, "u", "d")
    assert f.to_dict()["severity"] == "High"

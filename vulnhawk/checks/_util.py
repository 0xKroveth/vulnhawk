"""Shared helpers for parameter-based active checks."""

from __future__ import annotations

from urllib.parse import urlparse, parse_qs, urlencode, urlunparse


def mutate_param(url: str, param: str, value: str) -> str:
    """Return url with a single query parameter replaced by value."""
    parts = urlparse(url)
    query = parse_qs(parts.query)
    query[param] = [value]
    new_query = urlencode(query, doseq=True)
    return urlunparse(parts._replace(query=new_query))

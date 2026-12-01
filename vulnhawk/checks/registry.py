"""Central list of available checks, split into passive and active groups."""

from __future__ import annotations

from .security_headers import SecurityHeadersCheck
from .cookies import CookieFlagsCheck
from .info_disclosure import InfoDisclosureCheck
from .csrf import CsrfCheck
from .file_upload import FileUploadCheck
from .sql_injection import SqlInjectionCheck
from .blind_sql_injection import BlindSqlInjectionCheck
from .reflected_xss import ReflectedXssCheck
from .path_traversal import PathTraversalCheck
from .open_redirect import OpenRedirectCheck
from .command_injection import CommandInjectionCheck

# Passive: only reads what the server already returns.
PASSIVE = [
    SecurityHeadersCheck,
    CookieFlagsCheck,
    InfoDisclosureCheck,
    CsrfCheck,
    FileUploadCheck,
]

# Active: sends crafted input to parameters to probe for a vulnerability.
ACTIVE = [
    SqlInjectionCheck,
    BlindSqlInjectionCheck,
    ReflectedXssCheck,
    PathTraversalCheck,
    OpenRedirectCheck,
    CommandInjectionCheck,
]

ALL = PASSIVE + ACTIVE

BY_NAME = {cls.name: cls for cls in ALL}

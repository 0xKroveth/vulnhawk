"""Central list of available checks, split into passive and active groups."""

from __future__ import annotations

from .security_headers import SecurityHeadersCheck
from .cookies import CookieFlagsCheck
from .info_disclosure import InfoDisclosureCheck
from .csrf import CsrfCheck
from .sql_injection import SqlInjectionCheck
from .reflected_xss import ReflectedXssCheck

# Passive: only reads what the server already returns.
PASSIVE = [SecurityHeadersCheck, CookieFlagsCheck, InfoDisclosureCheck, CsrfCheck]

# Active: sends crafted input to parameters to probe for a vulnerability.
ACTIVE = [SqlInjectionCheck, ReflectedXssCheck]

ALL = PASSIVE + ACTIVE

BY_NAME = {cls.name: cls for cls in ALL}

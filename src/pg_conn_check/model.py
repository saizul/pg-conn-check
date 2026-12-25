from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class Attempt:
    """One address of the host."""

    address: str
    tcp: str = ""  # open, refused, timeout, unreachable, missing, no-permission or error-...
    ms: int = 0
    tls: str = ""  # version such as TLSv1.3, "not offered", "failed", or empty if it was not asked
    result: str = ""  # auth, logged-in, error, closed, not-postgres, silent
    auth: str = ""
    code: str = ""  # SQLSTATE
    message: str = ""


@dataclass
class Cause:
    kind: str
    title: str
    why: str
    check: list[str] = field(default_factory=list)


@dataclass
class Report:
    target: str
    user: str
    database: str
    ok: bool = False
    verdict: str = ""
    dns: str = ""  # empty, not-found or temporary
    attempts: list[Attempt] = field(default_factory=list)
    login_tested: bool = False
    server_version: str = ""
    listening: list[str] | None = None
    sockets: list[str] = field(default_factory=list)
    container: str = ""
    causes: list[Cause] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

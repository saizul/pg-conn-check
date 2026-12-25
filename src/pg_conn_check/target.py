"""Where to connect: a host, a URL or the usual PG* variables. The password is kept out of every text."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from urllib.parse import parse_qs, unquote, urlsplit

SSLMODES = ("disable", "allow", "prefer", "require", "verify-ca", "verify-full")


class TargetError(ValueError):
    """The text never contains the input, because a URL can hold a password."""


@dataclass
class Target:
    host: str = "localhost"
    port: int = 5432
    user: str = "postgres"
    database: str = ""
    sslmode: str = "prefer"
    password: str = field(default="", repr=False)

    @property
    def socket_dir(self) -> bool:
        return self.host.startswith("/")

    @property
    def where(self) -> str:
        if self.socket_dir:
            return self.socket_path
        return f"[{self.host}]:{self.port}" if ":" in self.host else f"{self.host}:{self.port}"

    @property
    def socket_path(self) -> str:
        return f"{self.host.rstrip('/')}/.s.PGSQL.{self.port}"


def port_number(text: str) -> int:
    try:
        port = int(text)
    except ValueError:
        port = 0
    if not 1 <= port <= 65535:
        raise TargetError("the port must be a number from 1 to 65535")
    return port


def parse(
    text: str, env: Mapping[str, str], port: str = "", user: str = "", database: str = "", sslmode: str = ""
) -> Target:
    """Options win over the text. Empty parts come from PGHOST, PGPORT, PGUSER, PGDATABASE and PGSSLMODE."""
    t = Target(
        host=env.get("PGHOST") or "localhost",
        port=port_number(env.get("PGPORT") or "5432"),
        user=env.get("PGUSER") or "postgres",
        database=env.get("PGDATABASE") or "",
        sslmode=env.get("PGSSLMODE") or "prefer",
        password=env.get("PGPASSWORD") or "",
    )
    text = text.strip()
    if "://" in text:
        _url(t, text)
    elif text.startswith("/"):
        t.host = text
    elif text.startswith("["):
        host, _, rest = text[1:].partition("]")
        t.host = host
        if rest:
            t.port = port_number(rest.removeprefix(":"))
    elif text.count(":") == 1:
        host, _, number = text.partition(":")
        t.host, t.port = host or t.host, port_number(number)
    elif text:
        t.host = text
    t.port = port_number(port) if port else t.port
    t.user = user or t.user
    t.database = database or t.database
    t.sslmode = sslmode or t.sslmode
    if not t.host or any(c.isspace() or c in "@,=" for c in t.host):
        raise TargetError("this is not a host name (give one host, not a list)")
    if t.sslmode not in SSLMODES:
        raise TargetError("sslmode must be one of: " + ", ".join(SSLMODES))
    if "\0" in t.user + t.database:
        raise TargetError("a name contains a zero byte")
    t.database = t.database or t.user
    return t


def _url(t: Target, text: str) -> None:
    try:
        u = urlsplit(text)
        scheme, host, port = u.scheme, u.hostname, u.port
    except ValueError:
        raise TargetError(
            "the URL cannot be read; special characters in the password must be percent-encoded"
        ) from None
    if scheme.split("+")[0] not in ("postgresql", "postgres"):
        raise TargetError("the URL must start with postgresql:// or postgres://")
    query = {k: v[-1] for k, v in parse_qs(u.query).items()}
    t.host = unquote(host or query.get("host") or t.host)
    t.port = port or (port_number(query["port"]) if "port" in query else t.port)
    t.user = unquote(u.username or query.get("user") or t.user)
    t.password = unquote(u.password or query.get("password") or t.password)
    t.database = unquote(u.path.lstrip("/")) or query.get("dbname") or t.database
    t.sslmode = query.get("sslmode") or t.sslmode

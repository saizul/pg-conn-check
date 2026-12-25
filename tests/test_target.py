from __future__ import annotations

import pytest

from pg_conn_check.target import TargetError, parse


@pytest.mark.parametrize(
    ("text", "host", "port"),
    [
        ("", "localhost", 5432),
        ("db.example.com", "db.example.com", 5432),
        ("db:5433", "db", 5433),
        (":5433", "localhost", 5433),
        ("[::1]:5433", "::1", 5433),
        ("::1", "::1", 5432),
        ("/var/run/postgresql", "/var/run/postgresql", 5432),
        ("postgres://db/app", "db", 5432),
        ("postgresql+psycopg://u:p@db:6432/app", "db", 6432),
        ("postgresql:///app?host=/tmp", "/tmp", 5432),
    ],
)
def test_places(text: str, host: str, port: int) -> None:
    t = parse(text, {})
    assert (t.host, t.port) == (host, port)


def test_url_parts() -> None:
    t = parse("postgresql://me:p%40ss@db/shop?sslmode=require", {})
    assert (t.user, t.password, t.database, t.sslmode) == ("me", "p@ss", "shop", "require")
    assert "p@ss" not in repr(t)


def test_environment_and_options() -> None:
    env = {"PGHOST": "a", "PGPORT": "1", "PGUSER": "u", "PGPASSWORD": "p", "PGSSLMODE": "disable"}
    t = parse("", env)
    assert (t.host, t.port, t.user, t.database, t.password, t.sslmode) == ("a", 1, "u", "u", "p", "disable")
    t = parse("", env, port="2", user="v", sslmode="require")
    assert (t.port, t.user, t.database, t.sslmode) == (2, "v", "v", "require")


@pytest.mark.parametrize(
    "text",
    [
        "mysql://u:hunter2@db/x",
        "postgresql://u:hun/ter2@db/x",
        "db:hunter2",
        "u:hunter2@db",
        "db,hunter2",
        "postgres://db/x?sslmode=hunter2",
        "postgres://u:hunter2@db:99999/x",
    ],
)
def test_errors_never_show_the_input(text: str) -> None:
    with pytest.raises(TargetError) as e:
        parse(text, {})
    assert "hun" not in str(e.value)
    assert e.value.__cause__ is None

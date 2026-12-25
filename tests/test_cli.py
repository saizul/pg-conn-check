from __future__ import annotations

import io
import json

import pytest

from pg_conn_check.causes import MESSAGES, TEXTS, kind_of
from pg_conn_check.cli import main

REFUSED = (
    'psql: error: connection to server at "db" (10.0.0.5), port 5432 failed: Connection refused\n'
    "\tIs the server running on that host and accepting TCP/IP connections?"
)


@pytest.fixture(autouse=True)
def clean(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("PGHOST", "PGPORT", "PGUSER", "PGPASSWORD", "PGDATABASE", "PGSSLMODE"):
        monkeypatch.delenv(name, raising=False)


@pytest.mark.parametrize(
    ("text", "kind"),
    [
        (REFUSED, "refused"),
        ("Error: connect ECONNREFUSED 127.0.0.1:5432", "refused"),
        ('connection to server on socket "/tmp/.s.PGSQL.5432" failed: No such file or directory', "no-socket"),
        ('FATAL:  no pg_hba.conf entry for host "1.2.3.4", user "a", database "b", no encryption', "no-hba"),
        ('FATAL:  Peer authentication failed for user "postgres"', "peer"),
        ("FATAL:  remaining connection slots are reserved for roles with the SUPERUSER attribute", "too-many"),
        ('could not translate host name "db" to address: Name or service not known', "dns"),
        ("server closed the connection unexpectedly", "closed"),
        ("connection to server at x failed: timeout expired", "timeout"),
        ("good morning", "other"),
    ],
)
def test_messages(text: str, kind: str) -> None:
    assert kind_of(text) == kind


def test_every_kind_has_a_text() -> None:
    assert {k for _, k in MESSAGES} <= set(TEXTS)


def test_explain(capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch) -> None:
    assert main(["--explain", REFUSED]) == 0
    assert "Nothing accepts connections" in capsys.readouterr().out
    monkeypatch.setattr("sys.stdin", io.StringIO(REFUSED))
    assert main(["--explain", "-", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["kind"] == "refused"
    assert main(["--explain", "hello"]) == 1


def test_url_from_environment(serve, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    from test_check import ASK_SCRAM

    s = serve(ASK_SCRAM)
    monkeypatch.setenv("DATABASE_URL", f"postgres://me:hunter2@127.0.0.1:{s.port}/shop")
    assert main(["--url-env", "DATABASE_URL"]) == 0
    out = capsys.readouterr().out
    assert "me, shop" in out
    assert "hunter2" not in out


@pytest.mark.parametrize(
    "args",
    [["-p", "x"], ["--url-env", "NOT_SET_X"], ["db", "--url-env", "X"], ["--timeout", "0"], ["--login", "db"]],
)
def test_bad_arguments(args: list[str], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("sys.stdin", io.StringIO(""))
    with pytest.raises(SystemExit) as e:
        main(args)
    assert e.value.code == 2


def test_problem_exit_code(closed_port: int, capsys: pytest.CaptureFixture[str]) -> None:
    assert main([f"127.0.0.1:{closed_port}"]) == 1
    assert "PROBLEM" in capsys.readouterr().out

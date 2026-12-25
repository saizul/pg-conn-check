from __future__ import annotations

import hashlib
import socket
import struct
import time
from pathlib import Path

import pytest

from conftest import READY, error, scram_server
from pg_conn_check import check
from pg_conn_check.check import run
from pg_conn_check.model import Report
from pg_conn_check.protocol import message
from pg_conn_check.target import Target

ASK_SCRAM = message(b"R", struct.pack(">I", 10) + b"SCRAM-SHA-256\0\0")
NO_HBA = 'no pg_hba.conf entry for host "10.0.0.7", user "app", database "app", no encryption'


def kinds(r: Report) -> list[str]:
    return [c.kind for c in r.causes]


def test_ready_without_login(serve) -> None:
    s = serve(ASK_SCRAM)
    r = run(s.target(password="secret"), 2)
    assert (r.ok, r.attempts[-1].auth) == (True, "scram-sha-256")
    assert not any(b"secret" in x for x in s.seen)
    assert "secret" not in str(r.to_dict())


def test_scram_login(serve) -> None:
    r = run(serve(scram_server("right")).target(password="right"), 2, login=True)
    assert (r.ok, r.server_version, r.verdict) == (True, "16.9", "The login works.")


def test_scram_wrong_password(serve) -> None:
    r = run(serve(scram_server("right")).target(password="wrong"), 2, login=True)
    assert kinds(r) == ["wrong-password"]


def test_scram_server_without_the_password(serve) -> None:
    r = run(serve(scram_server("right", honest=False)).target(password="right"), 2, login=True)
    assert r.attempts[-1].result == "auth"
    assert "could not prove" in r.notes[0]


def test_md5_login(serve) -> None:
    seen = []

    def server(c: socket.socket) -> None:
        c.sendall(message(b"R", struct.pack(">I", 5) + b"abcd"))
        seen.append(c.recv(4096))
        c.sendall(READY)

    assert run(serve(server).target(password="pw"), 2, login=True).ok
    inner = hashlib.md5(b"pwpostgres").hexdigest().encode()
    assert seen[0][5:-1] == b"md5" + hashlib.md5(inner + b"abcd").hexdigest().encode()


def test_plain_password_is_not_sent_in_the_open(serve) -> None:
    got = []

    def server(c: socket.socket) -> None:
        c.sendall(message(b"R", struct.pack(">I", 3)))
        got.append(c.recv(4096))

    r = run(serve(server).target(password="secret"), 2, login=True)
    time.sleep(0.1)
    assert got == [b""]
    assert "plain text" in r.notes[0]


@pytest.mark.parametrize(
    ("code", "text", "kind"),
    [
        ("28000", NO_HBA, "no-hba"),
        ("28000", 'pg_hba.conf rejects connection for host "10.0.0.7"', "hba-reject"),
        ("57P03", "the database system is starting up", "starting"),
        ("57P03", "the database system is shutting down", "stopping"),
        ("57P03", "the database system is not accepting connections", "recovery"),
        ("53300", "sorry, too many clients already", "too-many"),
        ("28000", 'role "bob" does not exist', "no-role"),
        ("3D000", 'database "x" does not exist', "no-database"),
        ("28P01", "Passwort-Authentifizierung fehlgeschlagen", "wrong-password"),
        ("XX000", "something new", "other"),
    ],
)
def test_server_errors(serve, code: str, text: str, kind: str) -> None:
    r = run(serve(error(code, text)).target(), 2)
    assert (r.ok, kinds(r), r.attempts[-1].code) == (False, [kind], code)


def test_not_postgres(serve) -> None:
    assert kinds(run(serve(b"", tls=b"S\0H").target(sslmode="disable"), 1)) == ["closed"]
    assert kinds(run(serve(b"HTTP/1.1 400 Bad Request\r\n\r\n", tls=b"H").target(), 1)) == ["not-postgres"]
    assert kinds(run(serve(b"SSH-2.0-x\r\n").target(sslmode="disable"), 1)) == ["not-postgres"]


def test_ssh_server_is_not_tls(serve) -> None:
    assert kinds(run(serve(b"", tls=b"SSH-2.0-OpenSSH_9.6\r\n").target(), 1)) == ["not-postgres"]


def test_silent(serve) -> None:
    assert kinds(run(serve(lambda c: time.sleep(1)).target(), 0.3)) == ["silent"]


def test_tls_required_but_not_offered(serve) -> None:
    assert kinds(run(serve(ASK_SCRAM).target(sslmode="require"), 1)) == ["no-tls"]


def test_broken_tls(serve) -> None:
    assert kinds(run(serve(b"garbage garbage", tls=b"S").target(), 1)) == ["tls-failed"]


def test_refused_here(root: Path, closed_port: int) -> None:
    assert kinds(run(Target("127.0.0.1", closed_port), 1, root=root)) == ["refused-here"]


def test_refused_in_container(root: Path, closed_port: int) -> None:
    (root / ".dockerenv").touch()
    assert kinds(run(Target("127.0.0.1", closed_port), 1, root=root)) == ["in-container"]


def test_other_port(root: Path, closed_port: int) -> None:
    (root / "var/run/postgresql/.s.PGSQL.5433").touch()
    r = run(Target("127.0.0.1", closed_port), 1, root=root)
    assert kinds(r) == ["other-port"]
    assert "127.0.0.1:5433" in r.causes[0].check[0]


def test_other_address(root: Path, closed_port: int) -> None:
    line = f"   0: 0500000A:{closed_port:04X} 00000000:0000 0A 0 0\n"
    (root / "proc/net/tcp").write_text("header\n" + line)
    r = run(Target("127.0.0.1", closed_port), 1, root=root)
    assert kinds(r) == ["wrong-address"]
    assert r.listening == ["10.0.0.5"]


@pytest.mark.parametrize(
    ("error_", "kind"),
    [(ConnectionRefusedError(), "refused"), (TimeoutError(), "timeout"), (OSError(65, "x"), "unreachable")],
)
def test_remote(monkeypatch: pytest.MonkeyPatch, root: Path, error_: OSError, kind: str) -> None:
    def connect(*_: object) -> None:
        raise error_

    monkeypatch.setattr(check, "connect", connect)
    monkeypatch.setattr(check, "NO_WAY", (65,))
    assert kinds(run(Target("192.0.2.1"), 1, root=root)) == [kind]


@pytest.mark.parametrize(
    ("number", "container", "host", "kind"),
    [
        (socket.EAI_NONAME, False, "db", "dns"),
        (socket.EAI_AGAIN, False, "db.example.com", "dns-temporary"),
        (socket.EAI_AGAIN, True, "db", "no-service"),
        (socket.EAI_NONAME, True, "db.example.com", "dns"),
    ],
)
def test_names(monkeypatch: pytest.MonkeyPatch, root: Path, number: int, container: bool, host: str, kind: str) -> None:
    def lookup(*_: object, **__: object) -> None:
        raise socket.gaierror(number, "x")

    if container:
        (root / ".dockerenv").touch()
    monkeypatch.setattr(socket, "getaddrinfo", lookup)
    assert kinds(run(Target(host), 1, root=root)) == [kind]


def test_missing_socket(root: Path, tmp_path: Path) -> None:
    (root / "tmp/.s.PGSQL.5433").touch()
    r = run(Target("/nowhere"), 1, root=root)
    assert kinds(r) == ["no-socket"]
    assert r.sockets == ["/tmp/.s.PGSQL.5433"]


def test_second_address_works(serve, monkeypatch: pytest.MonkeyPatch) -> None:
    s = serve(ASK_SCRAM)
    monkeypatch.setattr(
        check, "addresses", lambda h, p: ("", [(socket.AF_INET6, "::1"), (socket.AF_INET, "127.0.0.1")])
    )
    r = run(s.target(), 1)
    assert r.ok
    assert "::1 does not work" in " ".join(r.notes)

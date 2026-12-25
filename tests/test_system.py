from __future__ import annotations

from pathlib import Path

import pytest

from pg_conn_check import system


def test_listening(root: Path) -> None:
    rows = [
        "   0: 0100007F:1538 00000000:0000 0A x",
        "   1: 0100007F:1538 0100007F:9999 01 x",
        "   2: 00000000:0016 00000000:0000 0A x",
    ]
    (root / "proc/net/tcp").write_text("header\n" + "\n".join(rows) + "\n")
    (root / "proc/net/tcp6").write_text(f"header\n 0: {'0' * 24}01000000:1538 {'0' * 32}:0000 0A x\n")
    assert system.listening(5432, root) == ["127.0.0.1", "::1"]
    assert system.listening(5433, root) == []


def test_listening_is_unknown_without_proc(tmp_path: Path) -> None:
    assert system.listening(5432, tmp_path) is None


def test_sockets(root: Path) -> None:
    for name in (".s.PGSQL.5432", ".s.PGSQL.5432.lock"):
        (root / "tmp" / name).touch()
    assert system.local_sockets(root) == [("/tmp", 5432)]


@pytest.mark.parametrize(("a", "yes"), [("127.0.1.1", True), ("::1", True), ("10.0.0.1", False), ("db", False)])
def test_loopback(a: str, yes: bool) -> None:
    assert system.is_loopback(a) is yes


def test_container(root: Path) -> None:
    assert system.container(root) == ""
    (root / "run").mkdir(exist_ok=True)
    (root / "run/.containerenv").touch()
    assert system.container(root) == "podman"

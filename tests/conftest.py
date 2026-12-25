from __future__ import annotations

import base64
import hashlib
import socket
import struct
import threading
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

from pg_conn_check.protocol import SSL_REQUEST, message, scram_proof
from pg_conn_check.target import Target

READY = message(b"R", struct.pack(">I", 0)) + message(b"S", b"server_version\x0016.9\0") + message(b"Z", b"I")


def error(code: str, text: str) -> bytes:
    return message(b"E", f"SFATAL\0VFATAL\0C{code}\0M{text}\0\0".encode())


class FakeServer:
    """Speaks a little PostgreSQL on 127.0.0.1. `after` runs when the startup message has arrived."""

    def __init__(self, after: Callable[[socket.socket], None], tls: bytes = b"N") -> None:
        self.after, self.tls = after, tls
        self.seen: list[bytes] = []
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.port: int = self.sock.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self) -> None:
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            with conn:
                conn.settimeout(3)
                try:
                    data = conn.recv(4096)
                    if data == SSL_REQUEST:
                        conn.sendall(self.tls)
                        data = conn.recv(4096)
                    if data:
                        self.seen.append(data)
                        self.after(conn)
                except OSError:
                    continue

    def target(self, **kw: object) -> Target:
        return Target(host="127.0.0.1", port=self.port, database="app", **kw)  # type: ignore[arg-type]


@pytest.fixture
def serve() -> Iterator[Callable[..., FakeServer]]:
    servers: list[FakeServer] = []

    def make(after: Callable[[socket.socket], None] | bytes, tls: bytes = b"N") -> FakeServer:
        run = (lambda c: c.sendall(after)) if isinstance(after, bytes) else after
        servers.append(FakeServer(run, tls))
        return servers[-1]

    yield make
    for s in servers:
        s.sock.close()


def scram_server(password: str, honest: bool = True) -> Callable[[socket.socket], None]:
    def run(c: socket.socket) -> None:
        c.sendall(message(b"R", struct.pack(">I", 10) + b"SCRAM-SHA-256\0\0"))
        first = c.recv(4096).split(b"n,,", 1)[1]
        nonce = first.split(b"r=")[1] + b"server"
        challenge = b"r=" + nonce + b",s=" + base64.b64encode(b"salt") + b",i=4096"
        c.sendall(message(b"R", struct.pack(">I", 11) + challenge))
        answer = c.recv(4096)[5:]
        final, _, proof = answer.partition(b",p=")
        expected, signature = scram_proof(password, b"salt", 4096, b",".join((first, challenge, final)))
        if base64.b64decode(proof) != expected:
            c.sendall(error("28P01", 'password authentication failed for user "postgres"'))
            return
        signature = signature if honest else hashlib.sha256(b"x").digest()
        c.sendall(message(b"R", struct.pack(">I", 12) + b"v=" + base64.b64encode(signature)) + READY)

    return run


@pytest.fixture
def root(tmp_path: Path) -> Path:
    for d in ("proc/net", "tmp", "var/run/postgresql"):
        (tmp_path / d).mkdir(parents=True)
    (tmp_path / "proc/net/tcp").write_text("  sl  local_address rem_address   st\n")
    return tmp_path


@pytest.fixture
def closed_port() -> int:
    with socket.create_server(("127.0.0.1", 0)) as s:
        port: int = s.getsockname()[1]
    return port

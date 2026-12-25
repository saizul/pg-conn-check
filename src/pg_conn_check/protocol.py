"""The first messages of the PostgreSQL protocol 3.0, enough to see how far a connection gets."""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import socket
import ssl
import struct
from dataclasses import dataclass

SSL_REQUEST = struct.pack(">II", 8, 80877103)
PROTOCOL = 196608
AUTH = {0: "ok", 2: "kerberos", 3: "password", 5: "md5", 7: "gss", 9: "sspi", 10: "scram-sha-256"}
MAX_MESSAGE = 1 << 20


class NotPostgres(Exception):
    """Something answers, but not in the language of PostgreSQL."""


class Closed(Exception):
    """The other side closed the connection without an answer."""


class CannotLogin(Exception):
    """The server wants a method that this tool does not support."""


@dataclass
class ServerError:
    code: str  # SQLSTATE
    message: str
    severity: str = ""
    detail: str = ""
    hint: str = ""


@dataclass
class Reply:
    """What came back: an authentication request, a successful login or an error."""

    auth: str = ""
    logged_in: bool = False
    version: str = ""
    error: ServerError | None = None


def startup(user: str, database: str) -> bytes:
    fields = ("user", user, "database", database, "application_name", "pg-conn-check")
    body = b"".join(f.encode() + b"\0" for f in fields) + b"\0"
    return struct.pack(">II", len(body) + 8, PROTOCOL) + body


def message(kind: bytes, body: bytes) -> bytes:
    return kind + struct.pack(">I", len(body) + 4) + body


def read_exact(s: socket.socket, size: int) -> bytes:
    data = b""
    while len(data) < size:
        try:
            part = s.recv(size - len(data))
        except ConnectionError:
            raise Closed from None
        if not part:
            raise Closed
        data += part
    return data


def read_message(s: socket.socket) -> tuple[bytes, bytes]:
    kind = read_exact(s, 1)
    size = struct.unpack(">I", read_exact(s, 4))[0]
    if not kind.isalpha() or not 4 <= size <= MAX_MESSAGE:
        raise NotPostgres
    return kind, read_exact(s, size - 4)


def parse_error(body: bytes) -> ServerError:
    f = {}
    for part in body.split(b"\0"):
        if part:
            f[chr(part[0])] = part[1:].decode(errors="replace")
    return ServerError(f.get("C", ""), f.get("M", ""), f.get("V", f.get("S", "")), f.get("D", ""), f.get("H", ""))


def request_tls(s: socket.socket) -> bool:
    """Ask for TLS. True: the server is ready for it. False: it does not offer it."""
    s.sendall(SSL_REQUEST)
    answer = read_exact(s, 1)
    if answer not in (b"S", b"N") or _more_waiting(s):
        raise NotPostgres  # SSH-2.0-... also begins with S
    return answer == b"S"


def _more_waiting(s: socket.socket) -> bool:
    """PostgreSQL sends one byte and waits. Anything after it is not PostgreSQL."""
    timeout = s.gettimeout()
    s.settimeout(0)
    try:
        return bool(s.recv(1, socket.MSG_PEEK))
    except OSError:
        return False
    finally:
        s.settimeout(timeout)


def wrap_tls(s: socket.socket, host: str) -> ssl.SSLSocket:
    """Without a check of the certificate, like sslmode=require: this tool looks at the way, not at the identity."""
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context.wrap_socket(s, server_hostname=host)


def begin(s: socket.socket, user: str, database: str) -> tuple[Reply, bytes]:
    """Send the startup message. Returns the reply and the data of an authentication request."""
    s.sendall(startup(user, database))
    while True:
        kind, body = read_message(s)
        if kind == b"E":
            return Reply(error=parse_error(body)), b""
        if kind == b"R" and len(body) >= 4:
            number = struct.unpack(">I", body[:4])[0]
            return Reply(auth=AUTH.get(number, f"method {number}")), body[4:]
        if kind not in (b"N", b"v"):
            raise NotPostgres


def finish(s: socket.socket, reply: Reply) -> Reply:
    """After a successful login: wait until the server is ready, then say goodbye."""
    while True:
        kind, body = read_message(s)
        if kind == b"E":
            reply.error = parse_error(body)
            return reply
        if kind == b"S":
            name, value = body.split(b"\0")[:2]
            if name == b"server_version":
                reply.version = value.decode(errors="replace")
        if kind == b"Z":
            reply.logged_in = True
            s.sendall(message(b"X", b""))
            return reply


def login(s: socket.socket, reply: Reply, data: bytes, user: str, password: str, encrypted: bool) -> Reply:
    """Answer the authentication request. A plain-text password is sent only over TLS or a local socket."""
    if reply.auth == "ok":
        return finish(s, reply)
    if reply.auth == "password":
        if not encrypted:
            raise CannotLogin("the server asks for the password in plain text over an open connection; not sent")
        s.sendall(message(b"p", password.encode() + b"\0"))
    elif reply.auth == "md5":
        inner = hashlib.md5((password + user).encode(), usedforsecurity=False).hexdigest()
        outer = hashlib.md5(inner.encode() + data[:4], usedforsecurity=False).hexdigest()
        s.sendall(message(b"p", b"md5" + outer.encode() + b"\0"))
    elif reply.auth == "scram-sha-256" and b"SCRAM-SHA-256" in data.split(b"\0"):
        if error := _scram(s, password):
            reply.error = error
            return reply
    else:
        raise CannotLogin(f"the server wants the method {reply.auth}, which this tool does not support")
    kind, body = read_message(s)
    if kind == b"E":
        reply.error = parse_error(body)
        return reply
    if kind != b"R" or body[:4] != b"\0\0\0\0":
        raise NotPostgres
    return finish(s, reply)


def scram_proof(password: str, salt: bytes, rounds: int, auth_message: bytes) -> tuple[bytes, bytes]:
    """RFC 5802: the client proof, and the signature that the server must send back."""
    salted = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, rounds)
    client_key = hmac.digest(salted, b"Client Key", "sha256")
    signature = hmac.digest(hashlib.sha256(client_key).digest(), auth_message, "sha256")
    proof = bytes(a ^ b for a, b in zip(client_key, signature, strict=True))
    server_key = hmac.digest(salted, b"Server Key", "sha256")
    return proof, hmac.digest(server_key, auth_message, "sha256")


def _scram(s: socket.socket, password: str) -> ServerError | None:
    nonce = base64.b64encode(secrets.token_bytes(18))
    bare = b"n=,r=" + nonce
    first = b"n,," + bare
    s.sendall(message(b"p", b"SCRAM-SHA-256\0" + struct.pack(">I", len(first)) + first))
    kind, body = read_message(s)
    if kind == b"E":
        return parse_error(body)
    challenge = body[4:]
    try:
        part = dict(x.split(b"=", 1) for x in challenge.split(b","))
        salt, rounds = base64.b64decode(part[b"s"]), int(part[b"i"])
    except (ValueError, KeyError):
        raise NotPostgres from None
    if not part.get(b"r", b"").startswith(nonce) or not 0 < rounds <= 10_000_000:
        raise NotPostgres
    final = b"c=biws,r=" + part[b"r"]
    proof, expected = scram_proof(password, salt, rounds, b",".join((bare, challenge, final)))
    s.sendall(message(b"p", final + b",p=" + base64.b64encode(proof)))
    kind, body = read_message(s)
    if kind == b"E":
        return parse_error(body)
    if body[4:] != b"v=" + base64.b64encode(expected):
        raise CannotLogin("the server could not prove that it knows the password; this may be the wrong server")
    return None

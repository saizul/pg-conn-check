"""Go the way of a connection step by step, and stop where it breaks."""

from __future__ import annotations

import errno
import re
import socket
import ssl
import time
from pathlib import Path

from pg_conn_check import protocol, system
from pg_conn_check.causes import cause, kind_of
from pg_conn_check.model import Attempt, Report
from pg_conn_check.target import Target

NO_WAY = (errno.ENETUNREACH, errno.EHOSTUNREACH, errno.ENETDOWN, errno.EADDRNOTAVAIL, errno.EHOSTDOWN)


def failure(e: OSError) -> str:
    if isinstance(e, TimeoutError):
        return "timeout"
    if isinstance(e, ConnectionRefusedError):
        return "refused"
    if isinstance(e, FileNotFoundError):
        return "missing"
    if isinstance(e, PermissionError):
        return "no-permission"
    if e.errno in NO_WAY:
        return "unreachable"
    return "error-" + errno.errorcode.get(e.errno or 0, "unknown").lower()


def addresses(host: str, port: int) -> tuple[str, list[tuple[int, str]]]:
    try:
        found = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as e:
        return ("temporary" if e.errno == socket.EAI_AGAIN else "not-found"), []
    except UnicodeError:
        return "not-found", []
    return "", list(dict.fromkeys((int(f[0]), str(f[4][0])) for f in found))


def connect(t: Target, family: int, address: str, timeout: float) -> socket.socket:
    s = socket.socket(family, socket.SOCK_STREAM)
    try:
        s.settimeout(timeout)
        s.connect(address if t.socket_dir else (address, t.port))
    except BaseException:
        s.close()
        raise
    return s


def attempt(t: Target, family: int, address: str, timeout: float, login: bool, tls: bool) -> tuple[Attempt, str]:
    """Returns the attempt and the version of the server, if a login worked."""
    a = Attempt(address)
    start = time.monotonic()
    try:
        s = connect(t, family, address, timeout)
    except OSError as e:
        a.tcp = failure(e)
        a.ms = round((time.monotonic() - start) * 1000)
        return a, ""
    a.tcp, a.ms = "open", round((time.monotonic() - start) * 1000)
    try:
        if tls:
            if protocol.request_tls(s):
                try:
                    s = protocol.wrap_tls(s, t.host)
                except (ssl.SSLError, ConnectionError) as e:
                    a.tls, a.result = "failed", "tls-failed"
                    a.message = getattr(e, "reason", "") or type(e).__name__
                    return a, ""
                a.tls = s.version() or "yes"
            else:
                a.tls = "not offered"
                if t.sslmode in ("require", "verify-ca", "verify-full"):
                    a.result = "no-tls"
                    return a, ""
        reply, data = protocol.begin(s, t.user, t.database)
        a.auth = reply.auth
        if login and not reply.error:
            encrypted = isinstance(s, ssl.SSLSocket) or t.socket_dir
            reply = protocol.login(s, reply, data, t.user, t.password, encrypted)
        a.result = "logged-in" if reply.logged_in else "auth"
        if reply.error:
            a.result, a.code, a.message = "error", reply.error.code, reply.error.message
        return a, reply.version
    except protocol.CannotLogin as e:
        a.result, a.message = "auth", str(e)
    except protocol.NotPostgres:
        a.result = "not-postgres"
    except protocol.Closed:
        a.result = "closed"
    except TimeoutError:
        a.result = "silent"
    except OSError:
        a.result = "closed"
    finally:
        s.close()
    return a, ""


def run(t: Target, timeout: float = 5.0, login: bool = False, root: Path = Path("/")) -> Report:
    r = Report(t.where, t.user, t.database, login_tested=login)
    r.container = system.container(root)
    if t.socket_dir:
        todo = [(int(socket.AF_UNIX), t.socket_path)]
    else:
        r.dns, todo = addresses(t.host, t.port)
    if r.dns:
        kind = "dns" if r.dns == "not-found" else "dns-temporary"
        # Docker's DNS server gives either answer for a container that is not there
        r.causes.append(cause("no-service" if r.container and "." not in t.host else kind))
        r.verdict = r.causes[0].title + "."
        return r
    tls = t.sslmode not in ("disable", "allow") and not t.socket_dir
    for family, address in todo:
        a, version = attempt(t, family, address, timeout, login, tls)
        r.attempts.append(a)
        r.server_version = r.server_version or version
        if a.result in ("auth", "logged-in", "error"):
            break
    explain(r, t, timeout, login, tls, root)
    return r


def explain(r: Report, t: Target, timeout: float, login: bool, tls: bool, root: Path) -> None:
    last = r.attempts[-1]
    if last.result in ("auth", "logged-in"):
        r.ok = True
        if last.result == "logged-in":
            r.verdict = "The login works."
        elif last.auth == "ok":
            r.verdict = "The server lets this user in without a password (method trust or similar)."
        else:
            r.verdict = f"The server is ready and asks for the password ({last.auth})."
        if last.message:
            r.notes.append("The login was not tested: " + last.message + ".")
        elif not login:
            r.notes.append("No login was tried. Add --login to test the password and whether the database exists.")
        bad = [a for a in r.attempts[:-1] if a.tcp != "open"]
        if bad:
            r.notes.append(
                f"{bad[0].address} does not work ({bad[0].tcp}), {last.address} does. Programs that try only the first "
                "address fail."
            )
        return
    opened = next((a for a in r.attempts if a.tcp == "open"), None)
    if opened:
        _answered(r, t, opened, timeout, tls)
    else:
        _no_connection(r, t, root)
    r.verdict = r.causes[0].title + "."


def _answered(r: Report, t: Target, a: Attempt, timeout: float, tls: bool) -> None:
    if a.result != "error":
        r.causes.append(cause(a.result, a.message))
        return
    kind = kind_of(a.message, a.code)
    if kind == "no-hba" and not t.socket_dir:
        # libpq with sslmode=prefer tries the other form too
        family = socket.AF_INET6 if ":" in a.address else socket.AF_INET
        other, _ = attempt(t, int(family), a.address, timeout, False, not a.tls.startswith("TLS"))
        moved = other.tls.startswith("TLS") != a.tls.startswith("TLS")
        if moved and other.result == "auth":
            c = cause("hba-tls-only")
            works = "with TLS (sslmode=require)" if other.tls.startswith("TLS") else "without TLS (sslmode=disable)"
            c.why += f" Here it goes on {works}."
            r.causes.append(c)
            return
    r.causes.append(cause(kind, a.message))


def _no_connection(r: Report, t: Target, root: Path) -> None:
    results = [a.tcp for a in r.attempts]
    if t.socket_dir:
        kind = {"missing": "no-socket", "no-permission": "socket-permission"}.get(results[0], "refused-here")
        r.sockets = [f"{d}/.s.PGSQL.{p}" for d, p in system.local_sockets(root)]
        c = cause(kind)
        if r.sockets:
            c.why += f" Socket files found: {', '.join(r.sockets)}."
        r.causes.append(c)
        return
    if "refused" not in results:
        r.causes.append(cause("timeout" if "timeout" in results else "unreachable"))
        return
    if not all(system.is_loopback(a.address) for a in r.attempts):
        r.causes.append(cause("refused"))
        return
    r.listening = system.listening(t.port, root)
    others = [(d, p) for d, p in system.local_sockets(root) if p != t.port]
    r.sockets = [f"{d}/.s.PGSQL.{p}" for d, p in others]
    if others:
        c = cause("other-port")
        port = others[0][1]
        c.why = f"There is a socket file for port {port} in {others[0][0]}, but nothing answers on port {t.port}."
        c.check = [re.sub(r"\d+$", str(port), t.where) + "   # try this one"]
        r.causes.append(c)
    elif r.listening:
        c = cause("wrong-address")
        c.why = f"Something listens on {', '.join(r.listening)}, port {t.port}. You used {r.attempts[0].address}."
        r.causes.append(c)
    elif r.container:
        r.causes.append(cause("in-container"))
    else:
        r.causes.append(cause("refused-here"))

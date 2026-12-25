"""Facts about this machine. They help only if the server should run here."""

from __future__ import annotations

import ipaddress
import re
from pathlib import Path

SOCKET_DIRS = ("var/run/postgresql", "run/postgresql", "tmp")


def is_loopback(address: str) -> bool:
    try:
        return ipaddress.ip_address(address.split("%")[0]).is_loopback
    except ValueError:
        return False


def local_sockets(root: Path = Path("/")) -> list[tuple[str, int]]:
    """Socket files of PostgreSQL servers: (directory, port). The name contains the port."""
    found: dict[Path, tuple[str, int]] = {}
    for d in SOCKET_DIRS:
        try:
            names = sorted((root / d).glob(".s.PGSQL.*"))
        except OSError:
            continue
        for f in names:
            if m := re.fullmatch(r"\.s\.PGSQL\.(\d+)", f.name):
                found.setdefault(f.resolve(), ("/" + d, int(m[1])))
    return list(found.values())


def listening(port: int, root: Path = Path("/")) -> list[str] | None:
    """Local addresses on which something listens on this port, or None if that is unknown (not Linux)."""
    found: list[str] = []
    known = False
    for name in ("tcp", "tcp6"):
        try:
            lines = (root / "proc/net" / name).read_text().splitlines()[1:]
        except OSError:
            continue
        known = True
        for line in lines:
            f = line.split()
            if len(f) > 3 and f[3] == "0A" and int(f[1].rpartition(":")[2], 16) == port:
                found.append(_address(f[1].rpartition(":")[0]))
    return sorted(set(found)) if known else None


def _address(text: str) -> str:
    raw = bytes.fromhex(text)
    # each group of four bytes is stored in the byte order of the machine, little-endian on x86 and ARM
    data = b"".join(raw[i : i + 4][::-1] for i in range(0, len(raw), 4))
    return str(ipaddress.ip_address(data))


def container(root: Path = Path("/")) -> str:
    if (root / ".dockerenv").exists():
        return "docker"
    if (root / "run/.containerenv").exists():
        return "podman"
    return ""

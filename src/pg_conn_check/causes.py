"""Name the cause for a result, or for the text of an error message."""

from __future__ import annotations

import re

from pg_conn_check.model import Cause

HBA = [
    "sudo -u postgres psql -c 'SHOW hba_file'",
    "sudo -u postgres psql -c 'SELECT pg_reload_conf()'   # after you changed the file",
    "sudo -u postgres psql -c 'SELECT line_number, error FROM pg_hba_file_rules WHERE error IS NOT NULL'",
]
LOG = "sudo tail -50 /var/log/postgresql/postgresql-*-main.log   # Debian, Ubuntu; or: docker logs CONTAINER"
SETTINGS = "sudo -u postgres psql -c 'SHOW listen_addresses' -c 'SHOW port'"

# fragment of the English message -> kind. The order matters.
MESSAGES = [
    (r"no pg_hba\.conf entry", "no-hba"),
    (r"pg_hba\.conf rejects connection", "hba-reject"),
    (r"password authentication failed", "wrong-password"),
    (r"no password supplied|empty password", "no-password"),
    (r"(peer|ident) authentication failed", "peer"),
    (r"role \".*\" does not exist", "no-role"),
    (r"database \".*\" does not exist", "no-database"),
    (r"not permitted to log in", "no-login"),
    (r"too many clients|remaining connection slots|too many connections", "too-many"),
    (r"starting up", "starting"),
    (r"shutting down", "stopping"),
    (r"in recovery mode|recovery|not (yet )?accepting connections", "recovery"),
    (r"server does not support SSL", "no-tls"),
    (r"server closed the connection unexpectedly|connection reset", "closed"),
    (r"could not translate host name|name or service not known|nodename nor servname|ENOTFOUND", "dns"),
    (r"temporary failure in name resolution|EAI_AGAIN", "dns-temporary"),
    (r"connection refused|ECONNREFUSED", "refused"),
    (r"timed out|timeout expired|ETIMEDOUT", "timeout"),
    (r"no route to host|network is unreachable|EHOSTUNREACH", "unreachable"),
    (r"\.s\.PGSQL\.\d+.*(no such file)", "no-socket"),
    (r"\.s\.PGSQL\.\d+.*(permission denied)", "socket-permission"),
]


def kind_of(message: str, code: str = "") -> str:
    by_code = {"28P01": "wrong-password", "3D000": "no-database", "53300": "too-many"}
    if code in by_code:
        return by_code[code]
    for pattern, kind in MESSAGES:
        if re.search(pattern, message, re.IGNORECASE | re.DOTALL):
            return kind
    return "other"


def cause(kind: str, message: str = "") -> Cause:
    title, why, check = TEXTS.get(kind, TEXTS["other"])
    if kind == "other" and message:
        why += f" It says: {message}"
    if kind == "no-hba" and "no encryption" in message:
        why += " The message says 'no encryption', so also check whether the matching line is hostssl: try TLS."
    return Cause(kind, title, why, list(check))


TEXTS: dict[str, tuple[str, str, list[str]]] = {
    "refused": (
        "Nothing accepts connections on this address and port",
        "The machine answered at once that the port is closed. PostgreSQL has not seen the request, so pg_hba.conf, the "
        "user and the password play no role yet. The server is stopped, listens only on localhost, uses another port, "
        "or a firewall rejects the connection.",
        ["sudo systemctl status postgresql   # or: docker ps", "sudo ss -ltnp | grep postgres", SETTINGS, LOG],
    ),
    "refused-here": (
        "PostgreSQL does not listen on this port on this machine",
        "No program on this machine listens on the port. The server is stopped, did not start, or uses another port.",
        ["sudo systemctl status postgresql", "pg_lsclusters   # Debian, Ubuntu: port and state of each server", LOG],
    ),
    "other-port": (
        "A PostgreSQL server on this machine uses another port",
        "There is a socket file for another port.",
        [],
    ),
    "wrong-address": (
        "A program listens on this port, but on another address",
        "The server does not listen on the address that you used.",
        [SETTINGS, "# postgresql.conf, then restart the server:", "listen_addresses = 'localhost,10.0.0.5'"],
    ),
    "in-container": (
        "localhost inside a container is the container itself",
        "This tool runs in a container, and localhost means this container, not the host and not the database "
        "container. Use the name of the database service as the host, in one common network.",
        ["postgresql://USER@db:5432/NAME   # db = service name in compose.yaml, 5432 = port inside the network"],
    ),
    "timeout": (
        "No answer at all",
        "Nothing came back, not even a refusal. Usually a firewall or a cloud security group drops the packets, or the "
        "address is wrong or in a private network that you cannot reach.",
        ["nc -vz -w 5 HOST 5432", "sudo ufw status   # on the server", "# also check the firewall of the provider"],
    ),
    "unreachable": (
        "There is no way to this address",
        "The network reports that the address cannot be reached. Check the address, the VPN and the routes.",
        ["ip route get ADDRESS"],
    ),
    "dns": (
        "The host name does not exist",
        "The name could not be turned into an address, so there was no connection attempt. Check the spelling. The name "
        "of a compose service works only inside its network.",
        ["getent hosts HOST"],
    ),
    "no-service": (
        "No container with this name can be reached from here",
        "Names of containers and compose services are known only while the container runs, and only in a network that "
        "both sides share. The default bridge network of Docker has no such names.",
        ["docker compose ps", "docker network inspect NETWORK   # are both containers in the list?"],
    ),
    "dns-temporary": (
        "The name lookup itself fails",
        "The DNS server did not answer. This is a problem of this machine, not of PostgreSQL.",
        ["getent hosts example.com", "cat /etc/resolv.conf"],
    ),
    "no-socket": (
        "There is no socket file at this place",
        "The server is not running, uses another port, or puts its socket in another directory. A server in a container "
        "is reached over TCP: give the host localhost.",
        ["sudo -u postgres psql -c 'SHOW unix_socket_directories'", "psql -h localhost ..."],
    ),
    "socket-permission": (
        "This user may not use the socket file",
        "The socket exists, but its permissions exclude you.",
        ["ls -ld /var/run/postgresql", "ls -l /var/run/postgresql/.s.PGSQL.*"],
    ),
    "not-postgres": (
        "Something else answers on this port",
        "The port is open, but the answer is not from PostgreSQL. Another program uses the port, or the address belongs "
        "to a web server or a proxy.",
        ["sudo ss -ltnp   # on the server: which program is it?"],
    ),
    "closed": (
        "The connection was accepted and closed again without an answer",
        "This is typical of a forwarder with nothing behind it. Docker's published port accepts the connection even if "
        "PostgreSQL in the container is not ready yet or listens only on localhost there. A proxy, a tunnel or a crash "
        "of the server can look the same.",
        ["docker logs CONTAINER", "docker exec CONTAINER pg_isready -h 127.0.0.1", LOG],
    ),
    "silent": (
        "The port is open, but nobody answers",
        "The connection was made, then nothing came. The server may be overloaded or stopped in the middle, or the port "
        "belongs to a program that waits for something else.",
        [LOG],
    ),
    "tls-failed": (
        "The TLS handshake fails",
        "The server offers TLS, but both sides could not agree. An old server may offer only versions that this machine "
        "refuses.",
        [LOG],
    ),
    "no-tls": (
        "The server does not offer TLS",
        "You asked for an encrypted connection, but ssl is off on the server.",
        ["sudo -u postgres psql -c 'SHOW ssl'", "sslmode=prefer   # only in a network that you trust"],
    ),
    "no-hba": (
        "No line in pg_hba.conf allows this connection",
        "The server runs and can be reached. It has no rule for this combination of address, user, database and "
        "encryption. Add one narrow line and reload.",
        ["host  DATABASE  USER  203.0.113.7/32  scram-sha-256   # pg_hba.conf, one address", *HBA],
    ),
    "hba-tls-only": (
        "The rule in pg_hba.conf needs the other kind of connection",
        "The server refuses the connection in one form, but goes on in the other. hostssl lines match only with TLS and "
        "hostnossl lines only without it.",
        HBA[:1],
    ),
    "hba-reject": (
        "A reject line in pg_hba.conf forbids this connection",
        "The first line that matches decides, and here its method is reject. The order of the lines matters.",
        HBA,
    ),
    "wrong-password": (
        "The user name or the password is wrong",
        "The server gives the same answer for a wrong password, a user that does not exist, a user without a password "
        "and one whose password has expired. Its own log has the exact reason. In Docker, POSTGRES_PASSWORD works only "
        "when the data directory is created for the first time.",
        [LOG, "sudo -u postgres psql -c '\\du'", "sudo -u postgres psql -c '\\password USER'"],
    ),
    "no-password": (
        "No password was given",
        "The server asks for one. Use ~/.pgpass or the variable PGPASSWORD, not the command line.",
        [],
    ),
    "peer": (
        "The name of your system user does not match",
        "The method peer compares the user of the operating system with the database user. Run the command as that user, "
        "or connect over TCP with a password.",
        ["sudo -u postgres psql", "psql -h localhost -U USER DATABASE"],
    ),
    "no-role": (
        "This database user does not exist",
        "Without -U, psql uses the name of your system user.",
        ["sudo -u postgres psql -c '\\du'"],
    ),
    "no-login": (
        "This role has no right to log in",
        "It was created as a group, without LOGIN.",
        ["ALTER ROLE name LOGIN;"],
    ),
    "no-database": (
        "The login worked, but this database does not exist",
        "Without a database name, clients use the name of the user.",
        ["sudo -u postgres psql -l"],
    ),
    "too-many": (
        "All connection slots are in use",
        "The server runs and answers. Find out who holds the connections before you raise max_connections, which needs "
        "a restart and more memory. A pool in the application or PgBouncer is often the better way.",
        [
            "SHOW max_connections;",
            "SELECT usename, application_name, state, count(*) FROM pg_stat_activity GROUP BY 1, 2, 3 ORDER BY 4 DESC;",
        ],
    ),
    "starting": (
        "The server is still starting",
        "It accepts connections, but not sessions yet. After a crash it first replays its log, which can take minutes. "
        "Wait and try again, and do not kill it.",
        ["pg_isready -h HOST", LOG],
    ),
    "stopping": (
        "The server is shutting down",
        "Somebody stops or restarts it. If it hangs, a client is probably still connected.",
        [LOG],
    ),
    "recovery": (
        "The server is in recovery and takes no connections",
        "It replays its log after a crash, or it is a standby that does not allow queries (hot_standby = off).",
        ["pg_isready -h HOST", LOG],
    ),
    "other": (
        "The server answered with an error",
        "This tool has no special advice for it.",
        [LOG],
    ),
}

# pg-conn-check

[![CI](https://github.com/saizul/pg-conn-check/actions/workflows/ci.yml/badge.svg)](https://github.com/saizul/pg-conn-check/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)
![No dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)

Find out **why a connection to PostgreSQL fails**: `Connection refused`, `no pg_hba.conf entry`, a timeout, a wrong
password and their relatives.

It goes the way of a connection step by step (name, port, TLS, server, login) and names the step that breaks. It needs
no `psql` and no driver, changes nothing on the server, and never shows or stores a password.

| Step | Causes it can name |
| --- | --- |
| Name lookup | unknown host, DNS server silent, container not in this network |
| Port | refused, no answer, not reachable, another port or address on this machine, `localhost` inside a container |
| Answer | another program on the port, a Docker port with nothing behind it, TLS missing or broken |
| Server | still starting, shutting down, in recovery, all slots in use |
| `pg_hba.conf` | no matching line, a reject line, a line only for TLS or only without it |
| Login (`--login`) | wrong user or password, unknown database |

## Install

```bash
pipx install git+https://github.com/saizul/pg-conn-check
# or
pip install git+https://github.com/saizul/pg-conn-check
```

Python 3.10+, standard library only. In a container without `pip` access, copy the folder `src/pg_conn_check` into it
and run `python -m pg_conn_check`.

## Usage

```bash
pg-conn-check                                 # PGHOST, PGPORT, PGUSER ... or localhost:5432
pg-conn-check db.example.com -U app -d shop
pg-conn-check --url-env DATABASE_URL          # the URL of your application, without typing it
pg-conn-check --url-env DATABASE_URL --login  # also test the password and the database
psql -h db 2>&1 | pg-conn-check --explain -   # explain an error message, no connection
```

| Option | Meaning |
| --- | --- |
| `-p`, `-U`, `-d`, `--sslmode` | as in `psql` |
| `--url-env NAME` | take the URL from an environment variable |
| `--login` | log in with `PGPASSWORD`, the password in the URL, or a prompt |
| `--timeout SEC` | wait per step (default: 5) |
| `--explain TEXT` | explain an error message (`-` reads standard input) |
| `--json` | machine-readable output |

Exit codes: `0` the server is ready (with `--login`: the login works), `1` problem found, `2` bad arguments.

## Example

A published Docker port. PostgreSQL in the container listens only on its own localhost:

```text
pg-conn-check 0.1.0: 127.0.0.1:15432

  user, database  postgres, postgres
  127.0.0.1
    connection    open (0 ms)
    answer        closed without an answer

PROBLEM  The connection was accepted and closed again without an answer.

What is going on, and what to do:
  1. The connection was accepted and closed again without an answer
     This is typical of a forwarder with nothing behind it. Docker's published port accepts the
     connection even if PostgreSQL in the container is not ready yet or listens only on localhost
     there. A proxy, a tunnel or a crash of the server can look the same.
       docker logs CONTAINER
       docker exec CONTAINER pg_isready -h 127.0.0.1
```

## About passwords

- Without `--login` no password is used at all, even if one is in the URL.
- With `--login` it is sent as SCRAM-SHA-256 or MD5, never as plain text over an open connection.
- Error messages never repeat your input, because a URL can contain a password.
- A URL typed on the command line is visible in the shell history and the process list. Prefer `--url-env`.

## Limits

- Certificates are not checked, as with `sslmode=require`. Do not use `--login` to test an unknown server.
- Without `--login`, the server stops before it looks at the database name, so a missing database is not found.
- Passwords with special Unicode characters may need a normalisation (SASLprep) that the tool does not do.
- Kerberos, LDAP over plain text, certificates and OAuth as login methods are not supported.
- Some server messages are recognised by their English text. In another language the tool shows the message as it is.
- A failed `--login` is a real failed login and appears in the server log.

## Related

- [mysql-conn-check](https://github.com/saizul/mysql-conn-check): the same question for MySQL
- [port-in-use](https://github.com/saizul/port-in-use): find out who holds a port
- [resolv-check](https://github.com/saizul/resolv-check): find out why name resolution fails
- [exit-why](https://github.com/saizul/exit-why): find out why a container ended

## License

MIT, by [Saizul Amin](https://saizul.com/).

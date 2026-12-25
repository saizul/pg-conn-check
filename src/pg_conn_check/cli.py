"""Command line interface: pg-conn-check [HOST | URL] [options]."""

from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
import textwrap

from pg_conn_check import __version__
from pg_conn_check.causes import cause, kind_of
from pg_conn_check.check import run
from pg_conn_check.model import Cause, Report
from pg_conn_check.target import SSLMODES, TargetError, parse

RESULTS = {
    "auth": "PostgreSQL answers",
    "logged-in": "logged in",
    "error": "PostgreSQL refuses",
    "closed": "closed without an answer",
    "silent": "no answer",
    "not-postgres": "not PostgreSQL",
    "tls-failed": "TLS handshake failed",
    "no-tls": "no TLS",
}


def seconds(text: str) -> float:
    value = float(text)
    if not 0 < value <= 60:
        raise argparse.ArgumentTypeError("must be between 0 and 60")
    return value


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="pg-conn-check",
        description="Find out why a connection to PostgreSQL fails. It asks the server and changes nothing. "
        "Without --login it never uses a password.",
    )
    p.add_argument(
        "target", nargs="?", default="", help="host, host:port, socket directory or postgresql:// URL (default: PGHOST)"
    )
    p.add_argument("--url-env", metavar="NAME", help="take the URL from this environment variable, e.g. DATABASE_URL")
    p.add_argument("-p", "--port", help="default: PGPORT or 5432")
    p.add_argument("-U", "--user", help="default: PGUSER or postgres")
    p.add_argument("-d", "--database", help="default: PGDATABASE or the user name")
    p.add_argument("--sslmode", choices=SSLMODES, help="default: PGSSLMODE or prefer; certificates are not checked")
    p.add_argument("--login", action="store_true", help="log in with PGPASSWORD, the URL's password or a prompt")
    p.add_argument("--timeout", type=seconds, default=5.0, metavar="SEC", help="wait per step (default: 5)")
    p.add_argument("--explain", metavar="TEXT", help="explain this error message, without any connection ('-' = stdin)")
    p.add_argument("--json", action="store_true", help="JSON output")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def render_cause(c: Cause, number: int) -> list[str]:
    out = [f"  {number}. {c.title}"]
    out += textwrap.wrap(c.why, 100, initial_indent=" " * 5, subsequent_indent=" " * 5)
    return out + [f"       {cmd}" for cmd in c.check]


def render(r: Report) -> str:
    out = [f"pg-conn-check {__version__}: {r.target}", ""]
    out.append(f"  user, database  {r.user}, {r.database}")
    if r.container:
        out.append(f"  running in      {r.container}")
    if r.dns:
        out.append(f"  name lookup     {'no such name' if r.dns == 'not-found' else 'failed'}")
    for a in r.attempts:
        out.append(f"  {a.address}")
        out.append(f"    connection    {a.tcp} ({a.ms} ms)")
        if a.tls:
            out.append(f"    TLS           {a.tls}")
        if a.result:
            out.append(f"    answer        {RESULTS.get(a.result, a.result)}" + (f" [{a.code}]" if a.code else ""))
        if a.message and a.result == "error":
            out += textwrap.wrap(a.message, 100, initial_indent=" " * 18, subsequent_indent=" " * 18)
    if r.server_version:
        out.append(f"  server version  {r.server_version}")
    out += ["", ("OK  " if r.ok else "PROBLEM  ") + r.verdict]
    if r.causes:
        out += ["", "What is going on, and what to do:"]
        for i, c in enumerate(r.causes, 1):
            out += render_cause(c, i)
    for n in r.notes:
        out += ["", *textwrap.wrap("Note: " + n, 100)]
    return "\n".join(out)


def explain_text(text: str, as_json: bool) -> int:
    kind = kind_of(text)
    c = cause(kind)
    if as_json:
        print(json.dumps({"kind": c.kind, "title": c.title, "why": c.why, "check": c.check}, indent=2))
    elif kind == "other":
        print("pg-conn-check: this message is not known", file=sys.stderr)
    else:
        print("\n".join(render_cause(c, 1)))
    return 1 if kind == "other" else 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.explain is not None:
        return explain_text(sys.stdin.read() if args.explain == "-" else args.explain, args.json)
    text = args.target
    if args.url_env:
        if text:
            parser.error("give a target or --url-env, not both")
        text = os.environ.get(args.url_env, "")
        if not text:
            parser.error(f"the variable {args.url_env} is empty")
    try:
        t = parse(text, os.environ, args.port or "", args.user or "", args.database or "", args.sslmode or "")
    except TargetError as e:
        parser.error(str(e))
    if args.login and not t.password:
        if not sys.stdin.isatty():
            parser.error("--login needs PGPASSWORD, a password in the URL, or a terminal to type it")
        t.password = getpass.getpass(f"Password for {t.user}: ")
    report = run(t, args.timeout, args.login)
    print(json.dumps(report.to_dict(), indent=2) if args.json else render(report))
    return 0 if report.ok else 1

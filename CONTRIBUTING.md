# Contributing to pg-conn-check

Thanks for helping out.

## Development setup

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
ruff check . && ruff format --check . && mypy && pytest
```

All four must pass; CI runs them on Python 3.10 to 3.13.
`bash tests/containers.sh` breaks real PostgreSQL servers in containers and needs Docker.

## Good first issues

- Check the certificate for `sslmode=verify-ca` and `verify-full`
- Read the host from a `service` entry in `pg_service.conf`
- Translated server messages (use the SQLSTATE where possible)
- SCRAM with channel binding (`SCRAM-SHA-256-PLUS`)

## Pull requests

- One change per PR, with a test.
- Update `CHANGELOG.md` under *Unreleased*.
- A password must never appear in output, errors or JSON.
- Keep the tool dependency-free (standard library only).

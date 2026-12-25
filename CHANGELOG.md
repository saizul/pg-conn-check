# Changelog

## 0.1.0 - 2026-12-25

First public release.

- Checks name lookup, TCP, TLS and the first messages of the PostgreSQL protocol, one after the other
- Names the cause: stopped server, wrong port or address, firewall, pg_hba.conf, password, slots, start or recovery
- Tests a login with SCRAM-SHA-256 or MD5, only with `--login`
- Explains a pasted error message with `--explain`
- JSON output and exit codes for scripts

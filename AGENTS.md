<!-- Verified 2026-12-23 against uncommitted tree (no commits yet). -->

# unifi

Read-only UniFi OS config exporter for security audits. Single script, `unifi_audit_export.py`, Python 3.8+ stdlib only. The `unifi_audit_<date>.json` files are its outputs from earlier runs.

## Policy

- Keep the exporter read-only: GET requests only, never POST/PUT/DELETE against the console.
- Never write the API key to output or logs. It comes from `UNIFI_API_KEY` or a hidden prompt, never a CLI flag.
- Route all output through `redact()`. Add new secret-bearing field names to `SECRET_KEY_RE`; UniFi prefixes secrets with `x_`.
- Keep client data to counts only (`summarise_clients`); never export hostnames, MACs or IPs.
- Treat `unifi_audit_*.json` as sensitive network config, even redacted. Do not commit or paste it elsewhere; `.gitignore` excludes it.
- Add no third-party dependencies; the script must run with bare `python3`.

## Running and verifying

- Run: `python3 unifi_audit_export.py --host <console-ip>`. Output defaults to `unifi_audit_<today>.json` in the cwd.
- No tests or linter exist. Check changes with `python3 -m py_compile unifi_audit_export.py`, and run against a live console only with the user's approval.
- TLS verification is off by default (consoles use self-signed certs); `--verify-tls` enables it.

## Known pitfalls

- Some 404s from endpoints are normal; not every endpoint exists on every UniFi version. Don't "fix" them.

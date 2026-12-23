<!-- Verified 2026-12-23 against 3142494. -->

# unifi

Read-only UniFi OS config exporter for security audits. Single script, `unifi_audit_export.py`, Python 3.8+ stdlib only. The `unifi_audit_<date>.json` files are its outputs from earlier runs.

## Policy

- Keep the exporter read-only: GET requests only, never POST/PUT/DELETE against the console.
- Never write the API key to output or logs. It comes from `UNIFI_API_KEY` or a hidden prompt, never a CLI flag.
- Route all output through `redact()`. Add new secret-bearing field names to `SECRET_KEY_RE`; UniFi prefixes secrets with `x_`.
- Keep client data to counts only (`summarise_clients`) by default. Client hostnames, MACs and IPs are exported only with the `--clients` flag, limited to the fields in `CLIENT_KEEP`.
- Treat `unifi_audit_*.json` as sensitive network config, even redacted. Do not commit or paste it elsewhere; `.gitignore` excludes it.
- Add no third-party dependencies; the script must run with bare `python3`.

## Where things are

- Viewing an export: `serve_matrix.py` (stdlib server, 127.0.0.1 only) serves `firewall_matrix.html` and `matrix.js`, which hold all matrix logic. They only read exports; the read-only and no-dependency rules above apply to them too.

## Running and verifying

- Tests: `node --test test_matrix.js` and `python3 -m unittest test_serve_matrix`. Run the viewer with `python3 serve_matrix.py` in the folder holding the exports.
- Run: `python3 unifi_audit_export.py --host <console-ip>`. Output defaults to `unifi_audit_<today>.json` in the cwd.
- No linter exists. Check exporter changes with `python3 -m py_compile unifi_audit_export.py`, and run it against a live console only with the user's approval.
- TLS verification is off by default (consoles use self-signed certs); `--verify-tls` enables it.

## Known pitfalls

- Some 404s from endpoints are normal; not every endpoint exists on every UniFi version. Don't "fix" them.

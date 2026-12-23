# UniFi config audit

Exports the configuration of a UniFi OS console to a JSON file and shows it in a local web viewer, so you can audit the firewall and networks.

- **Exporter** (`unifi_audit_export.py`): read-only. It only sends GET requests to the console, and redacts secrets such as Wi-Fi passphrases and VPN keys.
- **Viewer** (`serve_matrix.py`):
  - A firewall policy matrix showing what can connect to what.
  - Flags for risky access between trust levels, and for your own rules that are unreachable or redundant.
  - A Networks page where you set trust levels and check DHCP guarding.

Both need only Python 3.8 or later. There is nothing to install.

## Export the configuration

### 1. Create an API key

In the UniFi **Network** app, open **Integrations** and create an API key.

### 2. Run the exporter

```bash
python3 unifi_audit_export.py --host 192.168.1.1
```

Replace `192.168.1.1` with the address of your console, and paste the API key at the hidden prompt. You can also set it in the `UNIFI_API_KEY` environment variable.

The export is written to `unifi_audit_<date>.json` in the current folder.

| Option | Effect |
|---|---|
| `--clients` | Also export the connected clients (names, MAC and IP addresses). Without it, clients are only counted. Needed to see client names in the viewer. |
| `--out <file>` | Choose the output file name. The viewer only picks up files named `unifi_audit_<date>.json` on its own. |
| `--verify-tls` | Verify the console's TLS certificate. Off by default, as consoles use self-signed certificates. |

Some requests may fail with 404. This is normal, as not every UniFi version has every endpoint.

## Start the viewer

Run this in the folder that holds the exports:

```bash
python3 serve_matrix.py --open
```

It opens <http://127.0.0.1:8765/> and loads the export with the latest date in its name. Press Ctrl+C to stop it.

| Option | Effect |
|---|---|
| `--dir <folder>` | Look for exports in another folder. |
| `--port <number>` | Use another port. |

Trust levels and findings marked as intended are saved in your browser, per address and port.

## Keep exports private

An export describes your network in detail, even with secrets redacted, and with `--clients` it identifies your devices. Don't commit or share it. `.gitignore` excludes `unifi_audit_*.json`.

## Tests

```bash
node --test test_matrix.js
python3 -m unittest test_serve_matrix
```

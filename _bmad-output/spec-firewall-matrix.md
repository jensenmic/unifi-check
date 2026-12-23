---
title: Firewall policy matrix viewer
source: user prompt (2026-12-23)
references:
  - unifi_audit_export.py
  - unifi_audit_2026-12-20.json
  - AGENTS.md
---

## Intent & Invariants

A local, dependency-free page that loads the newest UniFi audit export in the current directory and draws a Source x Destination matrix. Each cell shows the net effect of the firewall policies between one source and one destination, on three levels: Zone, VLAN, Client.

- **INV-1** The app shall read files only. It shall make no network request except to its own local server.
- **INV-2** The app shall use no third-party dependency. The server uses the Python 3.8+ stdlib; the page uses plain HTML, CSS and JS.
- **INV-3** The app shall treat the export as sensitive: the server shall bind to `127.0.0.1` only.
- **INV-4** Policy evaluation shall follow UniFi order: lower `index` first, first match wins, per source zone and destination zone pair.

Out of scope: schedules, IPv6-specific logic, logging flags, extending the exporter with a client list, editing policies.
Must not change: `unifi_audit_export.py` behavior, the export file format, the `.gitignore` rule for `unifi_audit_*.json`.

## Requirements

**Loading**
- **REQ-01** WHEN the server starts, it shall scan its working directory for files named `unifi_audit_YYYY-MM-DD.json` or `unifi-audit-YYYY-MM-DD.json` whose date is a valid calendar date.
- **REQ-02** The server shall select the file with the latest date in its name, not its modified time.
- **REQ-03** IF no matching file exists, THEN the page shall show a message naming the accepted patterns and offer a file chooser.
- **REQ-04** WHERE the user chooses a file manually, the page shall load it in place of the automatic selection.
- **REQ-05** IF the JSON is invalid or lacks `sites[0].v2.firewall_policies`, THEN the page shall show the file name and the reason, and shall draw no matrix.
- **REQ-06** The page shall show the loaded file name and the export's `generated` timestamp.

**Header model**
- **REQ-07** The page shall use identical entities for rows (Source) and columns (Destination), ordered Zone, then its VLANs, then their clients.
- **REQ-08** A zone shall list the networks whose `firewall_zone_id` matches it. A zone without networks shall appear as a single entry.
- **REQ-09** Each VLAN shall have an unnamed "other devices" entry that stands for devices in that VLAN not named by any policy.
- **REQ-10** A client shall appear only if a policy names it, by MAC in a `CLIENT` target or by a single host IP in an `IP` target.
- **REQ-11** A client shall sit under the VLAN of its policy's zone when that zone has exactly one network; otherwise it shall sit under the zone as "VLAN unknown".
- **REQ-12** A client shall show its MAC, and shall show a vendor name only if the export supplies one.
- **REQ-13** WHEN the user collapses a zone or VLAN, the page shall hide its children and show the aggregate cell effect for the collapsed header.

**Policy mapping**
- **REQ-14** A policy target `ANY` shall apply to every entity in the zone of that side.
- **REQ-15** A `NETWORK` target shall apply to each listed network and its clients; `match_opposite_networks` shall invert the set within the zone.
- **REQ-16** An `IP` target whose CIDR equals or lies inside a network subnet shall apply to that VLAN; a single host IP shall apply to a client; a broader CIDR shall apply to the zone; `match_opposite_ips` shall invert within the zone.
- **REQ-17** A `WEB` target shall apply to its zone.
- **REQ-18** The page shall ignore disabled policies and policies with `connection_state_type` of `RESPOND_ONLY`.

**Cell effect**
- **REQ-19** The page shall compute each cell from the enabled policies applying to its source and destination, in `index` order, with the zone-pair default as the last rule.
- **REQ-20** WHEN the first applicable rule matches all protocols and ports and no narrower rule applies to the cell, the cell shall read "Allow all" or "Block all" after that rule's action.
- **REQ-21** WHEN any applicable rule is narrowed by port, protocol, client, or a mixed result, the cell shall read "Policies", show a count and take the colour of the default action.
- **REQ-22** WHEN the user clicks a cell, the page shall list the applicable policies in evaluation order, with name, action, protocol, ports and index.
- **REQ-23** The "other devices" entry shall use only rules that do not name a specific client.
- **REQ-24** Within a single zone, the diagonal cells shall use the zone's intra-zone default.

## Edge cases

| Input | Expected |
|---|---|
| File `unifi_audit_2026-13-40.json` | Ignored: not a valid date |
| `unifi-audit-2026-12-21.json` and `unifi_audit_2026-12-20.json` | The 12-21 file loads |
| Policy references a deleted zone or network ID | Skipped, with a warning shown in the page footer |
| Redacted value in the export (`<redacted>`) | Treated as unknown, never as a name |
| Two files with the same date | The server picks the alphabetically last and notes it |

## Verification

- **Automated:** a stdlib `unittest` file runs the matrix logic (extracted to a plain `.js` module run with `node` if present, otherwise the logic lives in Python and is mirrored by the page). Prefer a small test fixture of ~6 policies with independent expected cells. Cover REQ-01/02 (date validation and latest-by-name), REQ-14 to REQ-18 (mapping) and REQ-19 to REQ-21 (cell effect).
- **Live:** start the server in this directory, open the page and check, against `unifi_audit_2026-12-20.json`:
  - the loaded file name and timestamp;
  - the IoT to Storage & Servers cell reads "Policies" (the Sonos allow rule), and Storage & Servers to Management reads "Block all";
  - the 7 policy MACs appear as client entries and no others;
  - the page makes no external requests (browser network tab).
- **Edge:** run with no matching file, with an invalid JSON file, and with a hyphen-named newer file.

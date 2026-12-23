---
title: "Firewall policy matrix viewer"
ticket: ""
source: "_bmad-output/spec-firewall-matrix.md"
status: built
interactive: true
review: "low (inline, self-review)"
baseline_revision: "3142494426812c0e5110375b124663097fdeba3f"
---

## Verification & AC Proof

| ID | Implementation | Executed Test / Command | Observed Result |
|---|---|---|---|
| INV-1, INV-2 | `serve_matrix.py`, `firewall_matrix.html`, `matrix.js` | Code inspection; no imports beyond stdlib; page script loads only `matrix.js` and same-origin `/api/*` | Pass. NOT VERIFIED in a browser network tab |
| INV-3 | `serve_matrix.py` `make_handler`, `main` | `test_foreign_host_header_is_refused`; curl with `Host: evil.test` | 403 |
| INV-4 | `matrix.js` `effect` | `test_matrix.js` cases, real-export check | Pass |
| REQ-01, REQ-02 | `serve_matrix.py` `parse_audit_name`, `scan`, `latest` | `test_serve_matrix.py` NameTests, ScanTests; `curl /api/latest` | Pass; 2026-12-20 file selected |
| REQ-03 to REQ-06 | `firewall_matrix.html` `autoLoad`, `load` | Stubbed-DOM smoke run on real export. Empty-dir, invalid-JSON and file-chooser paths | Load path pass. Error, empty and chooser paths NOT VERIFIED in a browser |
| REQ-07 to REQ-13 | `matrix.js` `buildTree`; `firewall_matrix.html` `axis`, `render` | `tree:` test; stubbed-DOM smoke: 10, 13 and 20 entries at zone, VLAN and client level | Pass. Visual layout NOT VERIFIED |
| REQ-14 to REQ-18 | `matrix.js` `matchSide`, `buildModel` | Fixture tests incl. disabled and return-only rules, subnet IP rule | Pass |
| REQ-19 to REQ-21 | `matrix.js` `effect`, `aggregate` | Fixture tests; real export IoT to Storage and Servers = Policies, Storage and Servers to Management = Block all | Pass |
| REQ-22 | `firewall_matrix.html` `showDetail` | Not executed | NOT VERIFIED |
| REQ-23 | `matrix.js` `matchSide` CLIENT case | `port-limited client rule` and `unnamed device` tests | Pass |
| REQ-24 | see Ruling 2 | n/a | Amended |

Commands: `node --test test_matrix.js` (11 pass), `python3 -m unittest test_serve_matrix` (8 pass), `python3 -m py_compile` on both Python files.

## Rulings

1. Ruling: the real export names 6 distinct client MACs, not 7 (7 references, one MAC in two rules) - the spec's live check said 7 - none; the test asserts 6.
2. Ruling: cells between two entities in the same VLAN show "same VLAN, not routed" instead of the zone default - L2 traffic skips the firewall, and the earlier assumption said so - a user wanting the zone default there needs a one-line change in `effect`.
3. Ruling: a narrow rule whose action equals the catch-all's action is listed as "redundant" and does not turn the cell into Policies - it changes nothing - a user wanting every narrow rule counted needs `deciding` widened.
4. Ruling: an IP host or MAC placed in a zone with several networks and no subnet match sits under "(VLAN unknown)".

## Review

Level: low, inline self-review (no independent reviewer was run). Verdict: no open findings. Fixed during review: a MAC client wrongly matched a single-host IP rule of another client. Coverage gaps: no browser rendering check (headless Firefox failed to start with a custom profile); no review of CSS.

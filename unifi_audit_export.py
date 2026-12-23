#!/usr/bin/env python3
"""
UniFi read-only audit export.

Collects configuration from a UniFi OS console (UDM/UDR/UCG/UX/Cloud Key Gen2+/
UniFi OS Server) using an API key, redacts secrets, and writes one JSON file
you can review and share for a security audit.

* Read-only: every request is an HTTP GET. Nothing on the controller is changed.
* Python 3.8+ standard library only - nothing to install.
* The API key is read from the UNIFI_API_KEY environment variable or prompted
  for (hidden input). It is never written to the output file.

Usage:
    python3 unifi_audit_export.py --host 192.168.1.1
    python3 unifi_audit_export.py --host unifi.local --verify-tls   # if you have a valid cert
    python3 unifi_audit_export.py --host 192.168.1.1 --clients      # also list connected clients
"""

import argparse
import datetime as dt
import getpass
import json
import os
import re
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter

# ---------------------------------------------------------------- redaction --

SECRET_KEY_RE = re.compile(
    r"(passphrase|password|passwd|secret|private|psk|token|shared_key|"
    r"api_key|apikey|preshared|x_authkey|auth_key|radius_key|community)",
    re.IGNORECASE,
)


def _redact_value(v):
    if isinstance(v, str):
        return f"<redacted len={len(v)}>" if v else "<empty>"
    if v in (None, "", [], {}):
        return v
    return "<redacted>"


def redact(obj):
    """Recursively redact secret-looking fields. UniFi prefixes secrets with x_."""
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if isinstance(k, str) and (k.startswith("x_") or SECRET_KEY_RE.search(k)):
                # Keep booleans/flags such as 'password_enabled' readable.
                if isinstance(v, bool):
                    out[k] = v
                else:
                    out[k] = _redact_value(v)
            else:
                out[k] = redact(v)
        return out
    if isinstance(obj, list):
        return [redact(i) for i in obj]
    return obj


# ------------------------------------------------------------------- client --

class Client:
    def __init__(self, host, api_key, verify_tls, timeout=20):
        host = host.strip().rstrip("/")
        if not host.startswith("http"):
            host = "https://" + host
        self.base = host
        self.key = api_key
        self.timeout = timeout
        self.ctx = ssl.create_default_context()
        if not verify_tls:
            self.ctx.check_hostname = False
            self.ctx.verify_mode = ssl.CERT_NONE
        self.log = []

    def get(self, path, params=None):
        url = self.base + path
        if params:
            url += "?" + urllib.parse.urlencode(params)
        req = urllib.request.Request(
            url,
            method="GET",
            headers={"X-API-KEY": self.key, "Accept": "application/json"},
        )
        try:
            with urllib.request.urlopen(req, context=self.ctx, timeout=self.timeout) as r:
                body = r.read().decode("utf-8", "replace")
                self.log.append({"path": path, "status": r.status})
                try:
                    return r.status, json.loads(body)
                except json.JSONDecodeError:
                    return r.status, None
        except urllib.error.HTTPError as e:
            self.log.append({"path": path, "status": e.code})
            return e.code, None
        except Exception as e:  # network/TLS errors
            self.log.append({"path": path, "status": None, "error": type(e).__name__ + ": " + str(e)[:200]})
            return None, None


def unwrap(data):
    """Legacy API wraps results in {meta, data}; integration API in {data, ...}."""
    if isinstance(data, dict) and "data" in data and ("meta" in data or "totalCount" in data or "offset" in data):
        return data["data"]
    return data


def get_paged(c, path):
    """Integration API pagination (offset/limit)."""
    items, offset, limit = [], 0, 200
    while True:
        status, data = c.get(path, {"offset": offset, "limit": limit})
        if status != 200 or not isinstance(data, dict):
            return (items if items else None), status
        page = data.get("data", [])
        items.extend(page)
        total = data.get("totalCount", len(items))
        offset += len(page)
        if not page or offset >= total:
            return items, status


# ---------------------------------------------------------------- trimming --

DEVICE_KEEP = {
    "name", "model", "model_in_lts", "model_in_eol", "type", "version", "upgradable",
    "upgrade_to_firmware", "ip", "mac", "adopted", "state", "uptime", "config_network",
    "mgmt_network_id", "port_overrides", "led_override", "lcm_brightness_override",
    "snmp_contact", "snmp_location", "dot1x_portctrl_enabled", "stp_version",
    "stp_priority", "jumboframe_enabled", "flowctrl_enabled", "radio_table",
    "wlan_overrides", "outdoor_mode_override", "ethernet_overrides", "uplink",
    "kernel_version", "architecture", "hw_caps", "ssh_session_table",
}
PORT_KEEP = {
    "port_idx", "name", "up", "enable", "speed", "full_duplex", "poe_mode", "poe_enable",
    "portconf_id", "native_networkconf_id", "tagged_vlan_mgmt", "excluded_networkconf_ids",
    "forward", "port_security_enabled", "port_security_mac_address", "isolation",
    "is_uplink", "media", "op_mode", "stp_state", "dot1x_ctrl", "egress_rate_limit_kbps_enabled",
    "storm_ctrl_bcast_enabled", "lldpmed_enabled", "autoneg",
}
CLIENT_KEEP = {
    "name", "hostname", "mac", "ip", "last_ip", "oui", "network", "network_id", "vlan",
    "essid", "is_wired", "is_guest", "ap_mac", "sw_mac", "sw_port", "use_fixedip",
    "fixed_ip", "first_seen", "last_seen", "uptime",
}


def trim_device(d):
    out = {k: v for k, v in d.items() if k in DEVICE_KEEP}
    if isinstance(d.get("port_table"), list):
        out["port_table"] = [{k: v for k, v in p.items() if k in PORT_KEEP} for p in d["port_table"]]
    return out


def summarise_clients(clients):
    """Privacy-preserving summary: counts only, no hostnames/MACs/IPs."""
    by_net, by_oui, wired = Counter(), Counter(), Counter()
    for c in clients or []:
        net = c.get("network") or c.get("essid") or c.get("network_id") or "?"
        by_net[net] += 1
        by_oui[c.get("oui") or "unknown"] += 1
        wired["wired" if c.get("is_wired") else "wireless"] += 1
    return {
        "total": sum(by_net.values()),
        "by_network": dict(by_net),
        "by_vendor_oui": dict(by_oui.most_common(40)),
        "wired_vs_wireless": dict(wired),
    }


def list_clients(clients):
    """One record per client, identifying fields included. Only used with --clients."""
    return [{k: v for k, v in c.items() if k in CLIENT_KEEP} for c in clients or []]


# -------------------------------------------------------------- collection --

LEGACY_SITE_ENDPOINTS = {
    "sysinfo": "stat/sysinfo",
    "health": "stat/health",
    "settings": "get/setting",
    "networks": "rest/networkconf",
    "wlans": "rest/wlanconf",
    "wlan_groups": "rest/wlangroup",
    "firewall_rules_legacy": "rest/firewallrule",
    "firewall_groups": "rest/firewallgroup",
    "port_forwards": "rest/portforward",
    "port_profiles": "rest/portconf",
    "static_routes": "rest/routing",
    "dynamic_dns": "rest/dynamicdns",
    "radius_profiles": "rest/radiusprofile",
    "user_groups": "rest/usergroup",
    "alarms_recent": "list/alarm",
}

V2_SITE_ENDPOINTS = {
    "firewall_policies": "firewall-policies",
    "firewall_zones": "firewall/zone",
    "firewall_zone_matrix": "firewall/zone-matrix",
    "traffic_rules": "trafficrules",
    "traffic_routes": "trafficroutes",
    "content_filtering": "content-filtering",
    "dns_policies_v2": "static-dns",
    "nat_rules": "nat",
    "vpn_connections": "vpn/connections",
    "wireguard_users": "wireguard/users",
}

INTEGRATION_SITE_ENDPOINTS = [
    "devices", "networks", "wifi/broadcasts", "firewall/zones", "firewall/policies",
    "acl-rules", "dns/policies", "traffic-matching-lists", "vpn/servers",
    "vpn/site-to-site-tunnels", "radius/profiles", "device-tags", "wans",
]


def detect_prefix(c):
    """UniFi OS consoles use /proxy/network; some setups expose the app at root."""
    for prefix in ("/proxy/network", ""):
        status, data = c.get(prefix + "/integration/v1/info")
        if status == 200:
            return prefix, data
        if status == 401:
            sys.exit("401 Unauthorized - the API key was rejected. Check it was copied fully.")
    return None, None


def main():
    ap = argparse.ArgumentParser(description="Read-only UniFi config export for auditing.")
    ap.add_argument("--host", required=True, help="Console IP/hostname, e.g. 192.168.1.1")
    ap.add_argument("--verify-tls", action="store_true",
                    help="Verify the TLS certificate (off by default: consoles use self-signed certs)")
    ap.add_argument("--out", default=None, help="Output file name")
    ap.add_argument("--clients", action="store_true",
                    help="Also export the connected client list (names, MACs, IPs); "
                         "default is counts only")
    args = ap.parse_args()

    key = os.environ.get("UNIFI_API_KEY") or getpass.getpass("UniFi API key (hidden): ").strip()
    if not key:
        sys.exit("No API key given.")

    c = Client(args.host, key, args.verify_tls)
    print(f"Connecting to {c.base} ...")
    prefix, info = detect_prefix(c)
    if prefix is None:
        last = c.log[-1] if c.log else {}
        sys.exit(f"Could not reach the UniFi Network integration API. Last result: {last}")

    out = {
        "export_meta": {
            "generated": dt.datetime.now().astimezone().isoformat(timespec="seconds"),
            "host": c.base,
            "path_prefix": prefix,
            "network_app": info,
            "tool": "unifi_audit_export.py (read-only)",
        },
        "sites": [],
    }

    # Integration API site list (gives UUID + internal short name like 'default')
    sites, _ = get_paged(c, prefix + "/integration/v1/sites")
    if not sites:
        sites = [{"id": None, "internalReference": "default", "name": "default"}]

    for s in sites:
        sid, short = s.get("id"), s.get("internalReference") or "default"
        print(f"Site: {s.get('name', short)} ({short})")
        site = {"site": s, "integration": {}, "legacy": {}, "v2": {}}

        if sid:
            for ep in INTEGRATION_SITE_ENDPOINTS:
                items, status = get_paged(c, f"{prefix}/integration/v1/sites/{sid}/{ep}")
                site["integration"][ep] = items if items is not None else {"_status": status}

        for name, ep in LEGACY_SITE_ENDPOINTS.items():
            status, data = c.get(f"{prefix}/api/s/{short}/{ep}")
            site["legacy"][name] = unwrap(data) if status == 200 else {"_status": status}

        status, data = c.get(f"{prefix}/api/s/{short}/stat/device")
        site["legacy"]["devices"] = ([trim_device(d) for d in unwrap(data) or []]
                                     if status == 200 else {"_status": status})

        status, data = c.get(f"{prefix}/api/s/{short}/stat/sta")
        site["legacy"]["clients_summary"] = (summarise_clients(unwrap(data))
                                             if status == 200 else {"_status": status})
        if args.clients:
            site["legacy"]["clients"] = (list_clients(unwrap(data))
                                         if status == 200 else {"_status": status})

        for name, ep in V2_SITE_ENDPOINTS.items():
            status, data = c.get(f"{prefix}/v2/api/site/{short}/{ep}")
            site["v2"][name] = data if status == 200 else {"_status": status}

        out["sites"].append(site)

    out["export_meta"]["request_log"] = c.log
    out = redact(out)

    fname = args.out or f"unifi_audit_{dt.date.today().isoformat()}.json"
    with open(fname, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2, ensure_ascii=False, default=str)

    ok = sum(1 for r in c.log if r.get("status") == 200)
    print(f"\nDone: {ok}/{len(c.log)} requests succeeded (some 404s are normal - not every"
          f" endpoint exists on every version).")
    print(f"Wrote {fname}. Secrets (WiFi passphrases, RADIUS/VPN keys etc.) are redacted.")
    if args.clients:
        print("It lists client names, MACs and IPs, so check who you share it with.")
    else:
        print("Skim it if you like, then upload it to the chat.")


if __name__ == "__main__":
    main()

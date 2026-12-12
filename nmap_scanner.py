#!/usr/bin/env python3
"""
Python Network Scanner & Nmap Automation Tool  (InternNova Week 6 - Project 1)

Runs Nmap against AUTHORIZED targets only, parses the XML result and writes a clean
report in TXT, JSON and CSV. Requires: Python 3.8+, Nmap installed (free: https://nmap.org).

Safety design:
  * Targets must be loopback, private (RFC 1918) addresses, scanme.nmap.org (which the
    Nmap project provides for testing), or listed in allowed_targets.txt.
  * You must confirm you are authorized before every scan.
  * Gentle timing (-T3), no exploit or brute-force scripts, no aggressive (-A) mode.
"""
import argparse, csv, ipaddress, json, os, shutil, socket, subprocess, sys, xml.etree.ElementTree as ET
from datetime import datetime

PORT_NOTES = {  # beginner-friendly hints about commonly risky services
    21: "FTP sends data in clear text; prefer SFTP", 22: "SSH: use keys or strong passwords, disable root login",
    23: "Telnet is unencrypted; replace with SSH", 25: "SMTP: restrict relaying", 53: "DNS: avoid open resolvers",
    80: "HTTP is unencrypted; redirect to HTTPS", 110: "POP3 is unencrypted; use POP3S", 139: "NetBIOS: block from untrusted networks",
    443: "HTTPS: keep TLS and certificates up to date", 445: "SMB: patch and do not expose to the internet",
    3306: "MySQL: do not expose to the internet", 3389: "RDP: protect with VPN/MFA", 5432: "PostgreSQL: restrict access", 8080: "Alternate HTTP: check what is running",
}

SAFE_HOSTNAMES = {"scanme.nmap.org", "localhost"}
ALLOWLIST_FILE = "allowed_targets.txt"

SCAN_TYPES = {  # name: (description, nmap arguments)
    "1": ("Host discovery (ping scan, no port scan)", ["-sn"]),
    "2": ("Quick scan (top 100 TCP ports)", ["-F"]),
    "3": ("Service/version scan (top 100 TCP ports)", ["-F", "-sV"]),
    "4": ("Custom ports with service/version detection", None),
}

def load_allowlist():
    if not os.path.exists(ALLOWLIST_FILE):
        return set()
    with open(ALLOWLIST_FILE) as f:
        return {l.strip().lower() for l in f if l.strip() and not l.startswith("#")}

def is_authorized_target(target):
    """Return (ok, reason). Single IP/hostname or a CIDR range of private addresses."""
    t = target.strip().lower()
    if t in SAFE_HOSTNAMES or t in load_allowlist():
        return True, "on the safe/allow list"
    try:
        net = ipaddress.ip_network(t, strict=False)
        if net.num_addresses > 256:
            return False, "range too large (max 256 addresses)"
        if net.is_loopback or net.is_private:
            return True, "loopback/private address range"
        return False, "public address not on the allow list"
    except ValueError:
        pass
    try:  # hostname: resolve and require private/loopback unless allow-listed
        ip = ipaddress.ip_address(socket.gethostbyname(t))
        if ip.is_loopback or ip.is_private:
            return True, "hostname resolves to a private address"
    except OSError:
        return False, "hostname could not be resolved"
    return False, "public host not on the allow list (add to %s only if you have written permission)" % ALLOWLIST_FILE

def validate_ports(ports):
    for part in ports.split(","):
        a, _, b = part.partition("-")
        if not a.isdigit() or (b and not b.isdigit()) or not (0 < int(a) < 65536) or (b and not (0 < int(b) < 65536)):
            raise ValueError("invalid port specification: %r" % ports)
    return ports

def run_nmap(target, extra_args, timeout=600):
    exe = shutil.which("nmap")
    if not exe:
        sys.exit("Nmap was not found. Install it from https://nmap.org and try again.")
    cmd = [exe, "-T3", "-oX", "-"] + extra_args + [target]   # list form: no shell, no injection
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if res.returncode != 0:
        sys.exit("Nmap error: " + res.stderr.strip())
    return res.stdout

def parse_nmap_xml(xml_text):
    """Return a list of host dicts: {address, hostname, state, ports:[{port,protocol,state,service,version}]}"""
    root = ET.fromstring(xml_text)
    hosts = []
    for h in root.findall("host"):
        addr = h.find("address[@addrtype='ipv4']")
        addr = addr if addr is not None else h.find("address")
        hn = h.find("hostnames/hostname")
        status = h.find("status")
        ports = []
        for p in h.findall("ports/port"):
            st = p.find("state"); sv = p.find("service")
            version = ""
            if sv is not None:
                version = " ".join(x for x in (sv.get("product"), sv.get("version"), sv.get("extrainfo")) if x)
            ports.append({"port": int(p.get("portid")), "protocol": p.get("protocol"),
                          "state": st.get("state") if st is not None else "unknown",
                          "service": sv.get("name") if sv is not None else "unknown", "version": version})
        hosts.append({"address": addr.get("addr") if addr is not None else "unknown",
                      "hostname": hn.get("name") if hn is not None else "",
                      "state": status.get("state") if status is not None else "unknown", "ports": ports})
    return hosts

def write_reports(hosts, meta, outdir="reports"):
    os.makedirs(outdir, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S"); base = os.path.join(outdir, "scan_" + stamp)
    with open(base + ".json", "w") as f: json.dump({"meta": meta, "hosts": hosts}, f, indent=2)
    with open(base + ".csv", "w", newline="") as f:
        w = csv.writer(f); w.writerow(["host", "hostname", "host_state", "port", "protocol", "port_state", "service", "version"])
        for h in hosts:
            if not h["ports"]: w.writerow([h["address"], h["hostname"], h["state"], "", "", "", "", ""])
            for p in h["ports"]: w.writerow([h["address"], h["hostname"], h["state"], p["port"], p["protocol"], p["state"], p["service"], p["version"]])
    lines = ["NETWORK DISCOVERY REPORT", "=" * 60, "Target : %s" % meta["target"], "Scan   : %s" % meta["scan"],
             "Time   : %s" % meta["time"], "Tool   : nmap_scanner.py (authorized use only)", ""]
    for h in hosts:
        lines.append("Host %s %s [%s]" % (h["address"], "(%s)" % h["hostname"] if h["hostname"] else "", h["state"]))
        open_ports = [p for p in h["ports"] if p["state"] == "open"]
        if open_ports:
            lines.append("  %-8s %-8s %-16s %s" % ("PORT", "STATE", "SERVICE", "VERSION"))
            for p in open_ports:
                lines.append("  %-8s %-8s %-16s %s" % ("%d/%s" % (p["port"], p["protocol"]), p["state"], p["service"], p["version"]))
                if p["port"] in PORT_NOTES: lines.append("           note: " + PORT_NOTES[p["port"]])
        else: lines.append("  No open ports found in the scanned range.")
        lines.append("")
    html = ["<html><head><meta charset='utf-8'><title>Scan report</title><style>body{font-family:Arial;background:#071426;color:#dce5ef;padding:20px}table{border-collapse:collapse;width:100%%}th{background:#00aeef;color:#071426}td,th{border:1px solid #25496e;padding:6px;text-align:left}h1,h2{color:#00e5ff}.n{color:#f5b942}</style></head><body>",
            "<h1>Network Discovery Report</h1><p>Target: %s | Scan: %s | Time: %s</p>" % (meta["target"], meta["scan"], meta["time"])]
    for h in hosts:
        html.append("<h2>%s %s [%s]</h2><table><tr><th>Port</th><th>State</th><th>Service</th><th>Version</th><th>Defensive note</th></tr>" % (h["address"], h["hostname"], h["state"]))
        for p in h["ports"]:
            if p["state"] == "open": html.append("<tr><td>%d/%s</td><td>%s</td><td>%s</td><td>%s</td><td class='n'>%s</td></tr>" % (p["port"], p["protocol"], p["state"], p["service"], p["version"], PORT_NOTES.get(p["port"], "")))
        html.append("</table>")
    with open(base + ".html", "w") as f: f.write("".join(html) + "</body></html>")
    lines.append("Summary: %d host(s), %d open port(s)." % (len(hosts), sum(1 for h in hosts for p in h["ports"] if p["state"] == "open")))
    with open(base + ".txt", "w") as f: f.write("\n".join(lines) + "\n")
    return base, "\n".join(lines)

def do_scan(target, scan_key, ports=None):
    ok, why = is_authorized_target(target)
    if not ok: sys.exit("Refused: %s (%s)." % (target, why))
    desc, args = SCAN_TYPES[scan_key]
    if args is None: args = ["-p", validate_ports(ports), "-sV"]
    print("Target accepted: %s" % why)
    xml_text = run_nmap(target, args)
    hosts = parse_nmap_xml(xml_text)
    meta = {"target": target, "scan": desc, "time": datetime.now().isoformat(timespec="seconds")}
    base, text = write_reports(hosts, meta)
    print("\n" + text + "\nSaved: %s.txt / .json / .csv / .html" % base)

def confirm_authorization():
    return input("Do you own this target or have explicit permission to scan it? (yes/no): ").strip().lower() == "yes"

def menu():
    print("\n=== Python Nmap Automation Tool (authorized scans only) ===")
    while True:
        print("\n  1) Host discovery   2) Quick scan   3) Service/version scan   4) Custom ports   5) Responsible-scanning tips   0) Exit")
        c = input("Choose: ").strip()
        if c == "0": return
        if c == "5": print(TIPS); continue
        if c not in SCAN_TYPES: print("Invalid choice."); continue
        target = input("Target (IP, private range like 192.168.1.0/24, or scanme.nmap.org): ").strip()
        ports = input("Ports (e.g. 22,80,443 or 1-1024): ").strip() if c == "4" else None
        if not confirm_authorization(): print("Scan cancelled."); continue
        try: do_scan(target, c, ports)
        except (ValueError, subprocess.TimeoutExpired) as e: print("Error:", e)

TIPS = """Responsible scanning:
 - Scan only systems you own or have written permission to test.
 - Prefer your own lab, private network, or scanme.nmap.org (low-volume use).
 - Use gentle timing and small port lists; never scan random public IPs.
 - Keep reports private; they list services that an attacker would like to know."""

def main():
    ap = argparse.ArgumentParser(description="Authorized network discovery with Nmap")
    ap.add_argument("--target"); ap.add_argument("--scan", choices=list(SCAN_TYPES), default="2")
    ap.add_argument("--ports"); ap.add_argument("--i-am-authorized", action="store_true", help="confirm you have permission")
    a = ap.parse_args()
    if not a.target: return menu()
    if not a.i_am_authorized: sys.exit("Add --i-am-authorized to confirm you have permission to scan this target.")
    do_scan(a.target, a.scan, a.ports)

if __name__ == "__main__":
    main()

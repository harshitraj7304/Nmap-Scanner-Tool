import nmap_scanner as n
hosts = n.parse_nmap_xml(open("sample_nmap_fixture.xml").read())
assert hosts[0]["address"] == "192.0.2.10" and len([p for p in hosts[0]["ports"] if p["state"] == "open"]) == 2
assert n.is_authorized_target("127.0.0.1")[0] and n.is_authorized_target("192.168.1.0/24")[0]
assert not n.is_authorized_target("8.8.8.8")[0] and not n.is_authorized_target("10.0.0.0/8")[0]
assert n.is_authorized_target("scanme.nmap.org")[0]
try: n.validate_ports("22; rm -rf /"); raise SystemExit("FAIL")
except ValueError: pass
base, text = n.write_reports(hosts, {"target": "fixture", "scan": "parser test", "time": "now"}, outdir="/tmp/rep")
import os; assert os.path.exists(base + ".html") and "note:" in text
print(text); print("ALL TESTS PASSED")

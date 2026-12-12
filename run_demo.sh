#!/bin/sh
# Safe demo: scans ONLY your own device (127.0.0.1). Run in Termux or Linux after installing nmap.
python3 test_parser.py && python3 nmap_scanner.py --target 127.0.0.1 --scan 3 --i-am-authorized
echo "Done. Reports are in the reports/ folder. Take screenshots of this output."

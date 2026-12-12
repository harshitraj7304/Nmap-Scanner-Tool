# Python Network Scanner & Nmap Automation Tool
InternNova Cyber Security Internship – Week 6 · Project 1 (Offensive Security, Level 1)
**Author:** Harshit Raj · Batch 08

A beginner-friendly Python tool that runs **authorized** network discovery with Nmap and saves clean reports in **TXT, JSON, CSV and HTML**, with short defensive notes for risky services.

## Features
- Interactive menu and command-line mode
- Scan types: host discovery, quick scan, service/version scan, custom ports
- Safety: only loopback, private (RFC 1918), `scanme.nmap.org` or allow-listed targets; authorization confirmation before every scan
- Input validation, no shell injection, gentle timing (`-T3`)
- Defensive note per risky port (Telnet, FTP, SMB, RDP, ...)

## Requirements (all free)
Python 3.8+ and Nmap. On Android (Termux):
    pkg update && pkg install python nmap git

## Quick start
    python3 test_parser.py            # tests (no scan)
    sh run_demo.sh                    # scans only 127.0.0.1 (your own device)
    python3 nmap_scanner.py           # interactive menu
    python3 nmap_scanner.py --target 192.168.1.0/24 --scan 1 --i-am-authorized

## Project files
| File | Purpose |
|---|---|
| `nmap_scanner.py` | Main tool |
| `test_parser.py` + `sample_nmap_fixture.xml` | Parser and safety tests (hand-written fixture, not a real scan) |
| `sample_output/` | Example report format generated from the fixture (not a real scan) |
| `run_demo.sh` | Safe demo on localhost |
| `allowed_targets.txt` | Optional allow-list (only with written permission) |
| `Evidence/` | Put your own screenshots here |

## Responsible use
Scan only systems you own or have written permission to test.

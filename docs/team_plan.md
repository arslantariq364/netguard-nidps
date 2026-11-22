# Team plan

The full plan (owners, Week 1 contracts, local vs GitHub, four-week schedule, testing plan, demo
script) is the shared doc: https://claude.ai/artifact/XQ9moYLJ1nSYQpeHfswrz7

## Changes made while building the code (update the report)

| Area | Proposal said | Now | Why |
| --- | --- | --- | --- |
| R2-ISP WAN | 203.0.113.0/30 | 203.0.113.0/29, web server public address .3 | a /30 leaves no address for static NAT |
| SSH brute force | > 10 connections in 30 s | > 8 in 60 s, HIGH | real hydra opened 5 connections in 25 s |
| Port scan | HIGH only | > 100 ports = CRITICAL (instant block) | real nmap finished 1,000 ports in 0.19 s |
| ARP spoofing | new MAC for a known IP | + one MAC claiming a second IP; blocked by MAC | spoofer may be seen before the real owner |
| Web attack test | `curl "http://.../?id=1' OR 1=1--"` | `curl -G --data-urlencode ...` | curl rejects spaces in URLs |
| Ping sweep test | `nmap -sn` | `nmap -sn -PE` from the attacker subnet | same-subnet `-sn` sends ARP, not ICMP |
| Database | SQLite | PostgreSQL 16 (SQLite fallback) | team decision; INET subnet search |
| SYN flood test rate | `--flood` | 1,000/s for measured runs, one `--flood` stress run | Python capture keeps up at 1,000/s |

## Status (2026-11-22)

- 83 automated tests pass (SQLite and PostgreSQL), lint clean.
- All 9 attacks detected from real nmap/hping3/hydra/arpspoof/curl/dig traffic (`tests/pcaps/real/`).
- Decoder matches Wireshark on 100% of 2,502 real packets (O2).
- Still to do by the team: build `netguard.pkt` (Hashir), first live run with `sudo` on the demo
  laptop, `run_test_matrix.py` full results (Umair), report and slides.

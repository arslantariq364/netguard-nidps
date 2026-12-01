# NetGuard architecture and design decisions

## Technology choices

| Part | Choice | Why | Rejected |
| --- | --- | --- | --- |
| Language | Python 3.11+ | Readable; Scapy is the standard packet library for teaching | C (too slow to write in 4 weeks) |
| Capture/decode | Scapy `AsyncSniffer` + queue | Opens every header in a few lines; queue keeps capture fast during floods | raw sockets by hand |
| Backend | FastAPI + uvicorn | Same process as the detector (shared in-memory scores, no message broker); native WebSocket; automatic `/docs` | Flask (weak WebSocket), Django (too heavy) |
| Live updates | WebSocket, one `tick` per second + one message per alert/block | Meets "< 1 s to dashboard" without flooding the browser during a SYN flood | polling |
| Database | PostgreSQL 16 in Docker, SQLAlchemy | Concurrent writers, native `INET` (subnet search `<<`), `JSONB`, the industry standard | MySQL (no INET), MongoDB (data is tabular) |
| Fallback DB | SQLite (WAL) | Zero setup for development, tests and CI; same code via SQLAlchemy | – |
| Frontend | One HTML page, Tailwind, Chart.js, plain JS | Five widgets need no framework or build step; files are vendored so the demo works offline | React/Vue (Node toolchain for one page) |
| Firewall | iptables, own `NETGUARD` chain jumped from `DOCKER-USER` | Docker evaluates `DOCKER-USER` first; one `iptables -F NETGUARD` removes every block | editing Docker's own chains |
| Lab | Docker bridges in `routed` mode, host as router | Real packets, real attacker IPs (no NAT), one command to rebuild | VMs (heavy) |

## Data flow

```text
packet ─► decode() ─► PacketSummary ─► ingress check ─► DetectionEngine (9 rules, cooldown)
                                                            │ Alert
                                                            ▼
                         Responder: blocked already? ─► risk += points ─► score ≥ 70 ─► Firewall.block()
                                                            │                               + ACL line
                                                            ▼
                         recent_alerts (memory) · DbWriter queue · Hub.publish() ─► WebSocket clients
```

The contracts in `netguard/models.py` (`PacketSummary`, `Alert`, WebSocket `event`) are the only
thing modules share. Each member can build and test their module against them alone.

## What lives where

| Data | Kept in | Why |
| --- | --- | --- |
| Sliding-window counters, risk scores | memory | updated on every packet |
| Alerts, blocks, per-second traffic, rule settings | PostgreSQL | history, search, report graphs |
| Active blocks | iptables `NETGUARD` chain + `blocks` table | on start NetGuard flushes the chain and marks old blocks closed, so they always agree |
| Thresholds, whitelist, interfaces | `config.yaml` | tuned in Week 3 without code changes |

## Design decisions (and the problem each one solves)

1. **Ingress-only analysis.** The host routes between bridges, so an attack packet is captured on
   `ng-inet` *and* again on `ng-dmz`. A packet whose source is in a sniffed bridge's subnet is analysed only
   on that bridge. A packet from any other source (internet hosts, spoofed or random sources) is analysed on
   the first bridge it is seen on; an identical copy (same IP id, addresses, ports, flags, length) seen on
   another bridge within 1 s is skipped.
2. **Cooldown per (rule, attacker, severity) = 1 s.** An ongoing attack re-alerts once a second.
   Two HIGH alerts (40 + 40) block the attacker about 1 s after the first alert, while the dashboard gets one alert per second, not thousands.
3. **Escalation.** Real nmap scanned 1,000 ports in 0.19 s, faster than any cooldown. Over 100 ports
   is CRITICAL (70 points), so even that scan is blocked.
4. **SYN flood counted per service (src, dst, port).** A fast port scan is not mislabelled as a flood.
   A per-server "distributed" alert covers spoofed sources without blocking anyone.
5. **FTP failures counted by the reply's destination.** The `530` packet goes from server to attacker.
6. **SSH counted over 60 s.** Real hydra (`-t 4`) opened only 5 connections in 25 s, because OpenSSH
   allows 6 guesses per connection.
7. **ARP: block by MAC, two signals.** The spoofer claims someone else's IP. NetGuard (a) pre-loads the
   gateway MAC of every sniffed bridge as a static binding and (b) flags a MAC that claims a second IP.
8. **Web rule decodes twice before matching.** curl and browsers URL-encode payloads
   (`' OR 1=1--` arrives as `%27+OR+1%3D1--`), and attackers double-encode.
9. **Whitelist.** Gateways and our own servers are never blocked, so a spoofed flood cannot make NetGuard deny service to itself.
10. **Edge ACL only for outside hosts.** R2's inbound ACL never sees internal traffic. Internal attackers are blocked by iptables and listed as a comment.
11. **The ACL is regenerated whole.** `no ip access-list extended` then all denies then `permit ip any any`.
    Appending would place new denies after the permit, where the router never reaches them.
12. **The dashboard never uses innerHTML for alert data.** Evidence contains attacker text such as `<script>`.

## Known limitations (for the report)

- Spoofed-source floods (`hping3 --rand-source`) cannot be blocked per IP. They raise a "distributed" alert only.
- Encrypted traffic (HTTPS, SSH contents) is not inspected, only its connection pattern (proposal scope).
- Python capture loses packets at high rates: Scapy dissects each frame in the capture thread (a few thousand
  packets/s measured on a laptop, more on faster CPUs). Measured runs use 1,000/s, and the dashboard shows capture drops.
- A web attack split across two TCP segments is not reassembled. This is fine for lab requests, which fit in one segment.
- An office PC that changes its IP within 60 s would look like ARP spoofing (the multi-IP signal).

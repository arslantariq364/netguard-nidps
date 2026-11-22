"""TCP SYN flood (L4, MUST).

Networking idea: every SYN makes the server reserve memory for a half-open connection and
reply with SYN-ACK, then wait for the final ACK. A flood sends SYNs fast and never sends
that ACK, so the server's backlog fills and real users are refused (RFC 4987).

Rule 1 (per attacker): more than `syn_per_window` SYNs from one source to one service
(server + port) within `window_s`, while fewer than `max_ack_ratio` of them were followed by an ACK from that
source (handshakes completed). A busy but honest client completes its handshakes. Counting per port keeps a fast port scan
(many ports, one SYN each) from being mislabelled as a flood; the port-scan rule reports it.

Rule 2 (distributed): more than `distributed_syn_per_window` SYNs to one server from any
sources. Spoofed / random sources (hping3 --rand-source) can't be blocked per IP, so this
alert has no block_key: the dashboard shows it, nobody gets blocked by mistake.
"""

from __future__ import annotations

from ...models import Alert, PacketSummary, Severity, ip_key
from ..window import SlidingCounter
from .base import Rule


class SynFloodRule(Rule):
    rule_id = "synflood"
    attack = "SYN Flood"
    layer = "Transport (L4)"

    def __init__(self, cfg) -> None:
        super().__init__(cfg)
        self.window = float(cfg.get("window_s", 1))
        self.limit = int(cfg.get("syn_per_window", 100))
        self.max_ratio = float(cfg.get("max_ack_ratio", 0.2))
        self.dist_limit = int(cfg.get("distributed_syn_per_window", 1000))
        self.syns = SlidingCounter(self.window)
        self.acks = SlidingCounter(self.window)
        self.victim_syns = SlidingCounter(self.window)

    def process(self, p: PacketSummary) -> list[Alert]:
        if p.proto != "TCP":
            return []
        key = (p.src_ip, p.dst_ip, p.dport)
        if p.tcp_flags == "A":  # bare ACK: the client finished a handshake (or is mid-connection)
            self.acks.add(key, p.ts)
            return []
        if p.tcp_flags != "S":
            return []
        alerts: list[Alert] = []
        n = self.syns.add(key, p.ts)
        if n > self.limit:
            acks = self.acks.count(key, p.ts)
            ratio = acks / n
            if ratio < self.max_ratio:
                alerts.append(
                    self.make_alert(
                        p,
                        src_ip=p.src_ip,
                        dst_ip=p.dst_ip,
                        evidence=f"{n} SYN to {p.dst_ip}:{p.dport} in {self.window:g} s, "
                        f"only {acks} handshakes completed ({ratio:.0%})",
                        block_key=ip_key(p.src_ip),
                        src_mac=p.src_mac,
                    )
                )
        total = self.victim_syns.add(p.dst_ip, p.ts)
        if total > self.dist_limit and not alerts:
            alerts.append(
                self.make_alert(
                    p,
                    src_ip=None,
                    dst_ip=p.dst_ip,
                    attack="SYN Flood (distributed)",
                    severity=Severity.HIGH,
                    evidence=f"{total} SYN to {p.dst_ip} in {self.window:g} s from many sources; "
                    "not blocked (sources may be spoofed)",
                    block_key=None,
                )
            )
        return alerts

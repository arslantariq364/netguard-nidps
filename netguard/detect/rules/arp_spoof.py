"""ARP spoofing (L2, MUST).

Networking idea: inside one LAN, hosts find each other's MAC address with ARP
("who has 172.16.0.1? tell 172.16.0.10" / "172.16.0.1 is at aa:bb:..", RFC 826). ARP has no
authentication, so an attacker can keep sending "172.16.0.1 is at <my MAC>" and the victim
then sends its gateway traffic to the attacker (man in the middle).

Rule 1: remember which MAC owns each IP. If an ARP packet claims a known IP for a different
MAC, raise an alert.
Rule 2: one MAC that recently owned one IP suddenly claims a second IP (typically the
gateway). On one LAN a normal PC has one address, so this is impersonation, even when NetGuard
never saw the real owner of the claimed IP. Static bindings (configured, plus the gateway address of every bridge
NetGuard sniffs) never change. Learned bindings may move to a new MAC only after
`relearn_after_s` seconds of silence, so a restarted container does not cause endless alerts.

Prevention: the spoofer is lying about its IP, so blocking by IP would block the innocent
owner. NetGuard blocks the attacker's MAC instead, and there is no Cisco ACL for it (ACLs work
at L3). The switch-level defence is port-security / Dynamic ARP Inspection (see packet-tracer/).
"""

from __future__ import annotations

from dataclasses import dataclass

from ...models import Alert, PacketSummary, mac_key
from .base import Rule

IGNORED_IPS = {"0.0.0.0"}  # ARP probes (RFC 5227) use sender IP 0.0.0.0


@dataclass
class Binding:
    mac: str
    last_seen: float
    static: bool = False


class ArpSpoofRule(Rule):
    rule_id = "arp_spoof"
    attack = "ARP Spoofing"
    layer = "Data Link (L2)"

    def __init__(self, cfg, extra_static: dict[str, str] | None = None) -> None:
        super().__init__(cfg)
        self.relearn_after = float(cfg.get("relearn_after_s", 300))
        self.multi_ip_window = float(cfg.get("multi_ip_window_s", 60))
        self.table: dict[str, Binding] = {}
        static = dict(cfg.get("static_bindings") or {})
        static.update(extra_static or {})
        for ip, mac in static.items():
            self.table[str(ip)] = Binding(str(mac).lower(), 0.0, static=True)

    def process(self, p: PacketSummary) -> list[Alert]:
        if p.proto != "ARP" or not p.arp_psrc or not p.arp_hwsrc or p.arp_psrc in IGNORED_IPS:
            return []
        ip, mac = p.arp_psrc, p.arp_hwsrc
        known = self.table.get(ip)
        if known is None:
            owner = next((i for i, b in self.table.items()
                          if b.mac == mac and not b.static and p.ts - b.last_seen <= self.multi_ip_window), None)
            if owner is None:
                self.table[ip] = Binding(mac, p.ts)
                return []
            return [self.make_alert(
                p, src_ip=owner, dst_ip=p.arp_pdst, src_mac=mac, block_key=mac_key(mac),
                evidence=f"{mac} (owner of {owner}) now also claims to be {ip}",
            )]
        if known.mac == mac:
            known.last_seen = p.ts
            return []
        if not known.static and p.ts - known.last_seen > self.relearn_after:
            self.table[ip] = Binding(mac, p.ts)  # old owner silent for long: legitimate change
            return []
        kind = "reply" if p.arp_op == 2 else "request"
        # The attacker's own IP, if it ever announced itself honestly; otherwise only its MAC is known.
        real_ip = next((i for i, b in self.table.items() if b.mac == mac and i != ip), None)
        return [
            self.make_alert(
                p,
                src_ip=real_ip,
                dst_ip=p.arp_pdst,
                src_mac=mac,
                evidence=f"ARP {kind} claims {ip} is at {mac}, but it belongs to {known.mac}"
                + (" (static)" if known.static else ""),
                block_key=mac_key(mac),
            )
        ]

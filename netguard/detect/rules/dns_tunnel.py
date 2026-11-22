"""DNS tunnelling (L7, COULD).

Networking idea: DNS queries are almost never blocked, so malware can hide data inside the
name it asks for, e.g. "aGVsbG8gd29ybGQgc2VjcmV0.data.evil.com". Real names are short and
made of words; tunnelled names are long and look random.

Rule: a query name longer than `max_name_length`, or a label at least `entropy_min_label`
characters long whose Shannon entropy (bits per character, a measure of randomness) is
above `entropy_threshold`.
"""

from __future__ import annotations

import math
from collections import Counter

from ...models import Alert, PacketSummary, ip_key
from .base import Rule


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    n = len(text)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


class DnsTunnelRule(Rule):
    rule_id = "dns_tunnel"
    attack = "DNS Tunnelling"
    layer = "Application (L7)"
    priority = "COULD"

    def __init__(self, cfg) -> None:
        super().__init__(cfg)
        self.max_len = int(cfg.get("max_name_length", 60))
        self.min_label = int(cfg.get("entropy_min_label", 20))
        self.threshold = float(cfg.get("entropy_threshold", 3.8))

    def process(self, p: PacketSummary) -> list[Alert]:
        name = p.dns_qname
        if not name:
            return []
        reason = None
        if len(name) > self.max_len:
            reason = f"query name is {len(name)} characters (limit {self.max_len})"
        else:
            for label in name.split("."):
                if len(label) >= self.min_label:
                    h = shannon_entropy(label.lower())
                    if h > self.threshold:
                        reason = f"random-looking label ({h:.2f} bits/char)"
                        break
        if not reason:
            return []
        shown = name if len(name) <= 70 else name[:67] + "..."
        return [
            self.make_alert(
                p,
                src_ip=p.src_ip,
                dst_ip=p.dst_ip,
                evidence=f"{reason}: {shown}",
                block_key=ip_key(p.src_ip),
                src_mac=p.src_mac,
            )
        ]

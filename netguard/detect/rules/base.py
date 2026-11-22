"""Base class for every detection rule. A rule looks at one PacketSummary at a time and
returns zero or more Alerts. Cooldowns (not re-alerting the same attacker every packet)
are handled by the engine, so each rule only has to say *what* it saw."""

from __future__ import annotations

from ...config import RuleConfig
from ...models import Alert, PacketSummary, Severity


class Rule:
    rule_id: str = "base"
    attack: str = "Unknown"
    layer: str = ""
    priority: str = "MUST"  # MoSCoW priority from the proposal

    def __init__(self, cfg: RuleConfig) -> None:
        self.cfg = cfg
        self.severity: Severity = cfg.severity

    def process(self, p: PacketSummary) -> list[Alert]:
        raise NotImplementedError

    def make_alert(
        self,
        p: PacketSummary,
        *,
        src_ip: str | None,
        dst_ip: str | None,
        evidence: str,
        block_key: str | None,
        src_mac: str | None = None,
        attack: str | None = None,
        severity: Severity | None = None,
    ) -> Alert:
        return Alert(
            ts=p.ts,
            rule_id=self.rule_id,
            attack=attack or self.attack,
            layer=self.layer,
            severity=severity or self.severity,
            src_ip=src_ip,
            dst_ip=dst_ip,
            evidence=evidence,
            block_key=block_key,
            src_mac=src_mac,
        )

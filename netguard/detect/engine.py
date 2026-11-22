"""Detect: run every enabled rule on every packet, and rate-limit the alerts.

Cooldown: while an attack continues, the same rule re-alerts the same attacker at most once
per `cooldown_s` (default 1 s). Each repeat adds risk points, so an ongoing HIGH attack goes
40 -> 80 in about one second and gets blocked, meeting the proposal's "< 2 s" target
(Gaps table #1), while the dashboard is not flooded with thousands of copies.
"""

from __future__ import annotations

import logging

from ..config import Config
from ..models import Alert, PacketSummary
from .rules import ALL_RULES, Rule
from .rules.arp_spoof import ArpSpoofRule

log = logging.getLogger("netguard.detect")


class DetectionEngine:
    def __init__(self, cfg: Config, arp_static: dict[str, str] | None = None) -> None:
        self.cfg = cfg
        self.rules: list[Rule] = []
        for cls in ALL_RULES:
            rcfg = cfg.rule(cls.rule_id)
            if not rcfg.enabled:
                continue
            rule = cls(rcfg, extra_static=arp_static) if cls is ArpSpoofRule else cls(rcfg)
            self.rules.append(rule)
        self._last_alert: dict[tuple, float] = {}
        self.packets = 0
        self.alerts_raised = 0
        self.alerts_suppressed = 0
        log.info("rules enabled: %s", ", ".join(r.rule_id for r in self.rules))

    def process(self, p: PacketSummary) -> list[Alert]:
        self.packets += 1
        out: list[Alert] = []
        for rule in self.rules:
            for alert in rule.process(p):
                who = alert.block_key or alert.src_ip or alert.dst_ip or "-"
                key = (rule.rule_id, alert.attack, who, alert.severity)  # escalation is a new alert
                last = self._last_alert.get(key)
                if last is not None and alert.ts - last < rule.cfg.cooldown_s:
                    self.alerts_suppressed += 1
                    continue
                self._last_alert[key] = alert.ts
                self.alerts_raised += 1
                out.append(alert)
        if len(self._last_alert) > 100_000:
            self._last_alert.clear()
        return out

    def forget(self, block_key: str) -> None:
        """Clear cooldowns for an attacker (used by the test-matrix reset)."""
        for key in [k for k in self._last_alert if k[2] == block_key]:
            del self._last_alert[key]

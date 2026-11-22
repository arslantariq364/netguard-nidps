"""Danger (risk) score per attacker, 0-100 (proposal section 4.4).

Each alert adds points by severity (LOW 10, MEDIUM 25, HIGH 40, CRITICAL 70). The score falls
by itself, `decay_per_minute` points per minute, so one accidental event never gets a normal
user blocked, while a real attacker crosses the block line within seconds.
  0-34 normal (log only)   35-69 suspicious (alert)   70-100 dangerous (auto-block)
"""

from __future__ import annotations

import threading
from dataclasses import dataclass


@dataclass
class Score:
    value: float
    updated: float
    last_attack: str = ""
    alerts: int = 0


class RiskTracker:
    def __init__(self, decay_per_minute: float = 5.0) -> None:
        self.decay = decay_per_minute / 60.0
        self._scores: dict[str, Score] = {}
        self._lock = threading.Lock()

    def _decayed(self, s: Score, now: float) -> float:
        return max(0.0, s.value - self.decay * max(0.0, now - s.updated))

    def add(self, key: str, points: int, now: float, attack: str = "") -> int:
        with self._lock:
            s = self._scores.get(key)
            if s is None:
                s = self._scores[key] = Score(0.0, now)
            s.value = min(100.0, self._decayed(s, now) + points)
            s.updated = now
            s.last_attack = attack or s.last_attack
            s.alerts += 1
            return round(s.value)

    def get(self, key: str, now: float) -> int:
        with self._lock:
            s = self._scores.get(key)
            return round(self._decayed(s, now)) if s else 0

    def top(self, now: float, n: int = 10) -> list[dict]:
        with self._lock:
            rows = [
                {"key": k, "score": round(self._decayed(s, now)), "last_attack": s.last_attack,
                 "alerts": s.alerts}
                for k, s in self._scores.items()
            ]
            for k in [k for k, s in self._scores.items() if self._decayed(s, now) <= 0]:
                del self._scores[k]
        rows = [r for r in rows if r["score"] > 0]
        rows.sort(key=lambda r: r["score"], reverse=True)
        return rows[:n]

    def reset(self, key: str | None = None) -> None:
        with self._lock:
            if key is None:
                self._scores.clear()
            else:
                self._scores.pop(key, None)

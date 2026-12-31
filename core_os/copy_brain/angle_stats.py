"""Per-angle outcome counters, kept apart by cultural pool and segment.

Positive_Reply_Rate = (POSITIVE + QUESTION) / sends. Opt-out rate = OPT_OUT / sends.
Pools (US_UK, IN) and segments (industry_tag, department_track, signal_category) never mix:
the same angle_id in two pools or segments is two separate rows.
Revenue: a won deal's value is credited to the angle that produced it.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import NamedTuple

POOLS = ("US_UK", "IN")
POSITIVE, QUESTION, NEGATIVE, OPT_OUT, NEUTRAL = "POSITIVE", "QUESTION", "NEGATIVE", "OPT_OUT", "NEUTRAL"
OUTCOMES = (POSITIVE, QUESTION, NEGATIVE, OPT_OUT, NEUTRAL)


class Segment(NamedTuple):
    industry_tag: str
    department_track: str
    signal_category: str


class AngleKey(NamedTuple):
    pool: str
    segment: Segment
    angle_id: str


@dataclass
class AngleStats:
    key: AngleKey
    sends: int = 0
    positive: int = 0
    question: int = 0
    negative: int = 0
    opt_out: int = 0
    revenue_usd: float = 0.0

    @property
    def positive_rate(self) -> float:
        return 0.0 if self.sends == 0 else 100.0 * (self.positive + self.question) / self.sends

    @property
    def opt_out_rate(self) -> float:
        return 0.0 if self.sends == 0 else 100.0 * self.opt_out / self.sends


def _check_key(pool: str, segment: Segment, angle_id: str) -> AngleKey:
    if pool not in POOLS:
        raise ValueError("pool must be US_UK or IN")
    if not isinstance(segment, Segment) or not all(isinstance(p, str) and p for p in segment):
        raise ValueError("segment needs industry_tag, department_track and signal_category")
    if not isinstance(angle_id, str) or not angle_id:
        raise ValueError("angle_id required")
    return AngleKey(pool, segment, angle_id)


class AngleBook:
    def __init__(self) -> None:
        self.rows: dict[AngleKey, AngleStats] = {}
        self._sent: dict[str, AngleKey] = {}  # message id -> the angle that sent it

    def row(self, pool: str, segment: Segment, angle_id: str) -> AngleStats:
        key = _check_key(pool, segment, angle_id)
        return self.rows.setdefault(key, AngleStats(key))

    def record_send(self, pool: str, segment: Segment, angle_id: str, message_id: str) -> None:
        if message_id in self._sent:
            raise ValueError("message already recorded")
        stats = self.row(pool, segment, angle_id)
        stats.sends += 1
        self._sent[message_id] = stats.key

    def record_outcome(self, message_id: str, outcome: str) -> None:
        if outcome not in OUTCOMES:
            raise ValueError("unknown outcome")
        stats = self.rows[self._sent[message_id]]
        field = {POSITIVE: "positive", QUESTION: "question", NEGATIVE: "negative", OPT_OUT: "opt_out"}.get(outcome)
        if field:
            setattr(stats, field, getattr(stats, field) + 1)

    def record_deal(self, message_id: str, deal_value_usd: float) -> None:
        if isinstance(deal_value_usd, bool) or not isinstance(deal_value_usd, (int, float)) or deal_value_usd < 0:
            raise ValueError("deal_value_usd must be a non-negative number")
        self.rows[self._sent[message_id]].revenue_usd += float(deal_value_usd)

    def group(self, pool: str, segment: Segment) -> list[AngleStats]:
        return [s for k, s in self.rows.items() if k.pool == pool and k.segment == segment]

    def revenue_by_angle(self, pool: str) -> dict[str, float]:
        out: dict[str, float] = {}
        for k, s in self.rows.items():
            if k.pool == pool:
                out[k.angle_id] = out.get(k.angle_id, 0.0) + s.revenue_usd
        return dict(sorted(out.items(), key=lambda kv: (-kv[1], kv[0])))

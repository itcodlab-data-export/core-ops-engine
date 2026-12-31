"""Multi-armed bandit allocation for copy angles inside one pool + segment.

- Ranking is strictly by Positive_Reply_Rate (POSITIVE + QUESTION), ties by angle_id.
- An angle is judged only after MIN_SENDS (30). Judged angles: rate > 5% = Winner,
  2-5% = Variation; rate < 1% or opt-out > 3% = Retired (never sent again); the rest Explore.
  Every not-yet-judged angle is Explore.
- Budget split 70% Winner / 20% Variation / 10% Explore. An empty tier's share moves to the
  remaining tiers in proportion, and counts are whole numbers that add up exactly to n.
"""
from __future__ import annotations

from dataclasses import dataclass

from .angle_stats import AngleBook, AngleStats, Segment

MIN_SENDS = 30
WINNER_MIN, VARIATION_MIN = 5.0, 2.0
RETIRE_POSITIVE_BELOW, RETIRE_OPT_OUT_ABOVE = 1.0, 3.0
SHARES = {"WINNER": 70, "VARIATION": 20, "EXPLORE": 10}


@dataclass(frozen=True)
class Allocation:
    counts: dict[str, int]
    tiers: dict[str, str]


def tier_of(s: AngleStats) -> str:
    if s.sends < MIN_SENDS:
        return "EXPLORE"
    if s.positive_rate < RETIRE_POSITIVE_BELOW or s.opt_out_rate > RETIRE_OPT_OUT_ABOVE:
        return "RETIRED"
    if s.positive_rate > WINNER_MIN:
        return "WINNER"
    if s.positive_rate >= VARIATION_MIN:
        return "VARIATION"
    return "EXPLORE"


def rank(book: AngleBook, pool: str, segment: Segment) -> list[AngleStats]:
    return sorted(book.group(pool, segment), key=lambda s: (-s.positive_rate, s.key.angle_id))


def _split(total: int, weights: dict[str, float]) -> dict[str, int]:
    """Largest-remainder split of `total` by weight; deterministic tie order = dict order."""
    wsum = sum(weights.values())
    if total <= 0 or wsum <= 0:
        return {k: 0 for k in weights}
    raw = {k: total * w / wsum for k, w in weights.items()}
    out = {k: int(v) for k, v in raw.items()}
    left = total - sum(out.values())
    for k in sorted(raw, key=lambda k: -(raw[k] - out[k]))[:left]:
        out[k] += 1
    return out


def allocate(book: AngleBook, pool: str, segment: Segment, n_sends: int) -> Allocation:
    if n_sends < 0:
        raise ValueError("n_sends must be >= 0")
    ranked = rank(book, pool, segment)
    tiers = {s.key.angle_id: tier_of(s) for s in ranked}
    members = {t: [a for a, tt in tiers.items() if tt == t] for t in SHARES}
    live = {t: SHARES[t] for t in SHARES if members[t]}
    per_tier = _split(n_sends, live)
    counts = {a: 0 for a in tiers}
    for t, amount in per_tier.items():
        counts.update(_split(amount, {a: 1.0 for a in members[t]}))  # ranked order breaks ties
    return Allocation(counts, tiers)

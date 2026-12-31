"""Copy brain: positive-rate ranking, 70/20/10 allocation, retirement, pools, revenue."""
from __future__ import annotations

import pytest

from core_os.copy_brain.angle_stats import (NEGATIVE, NEUTRAL, OPT_OUT, POSITIVE, QUESTION, AngleBook, Segment)
from core_os.copy_brain.bandit_allocator import MIN_SENDS, allocate, rank, tier_of

SEG = Segment("bakery", "owner", "slow_page_speed")
OTHER = Segment("dentist", "owner", "slow_page_speed")


def seed(book, angle, sends, positive=0, question=0, opt_out=0, negative=0, pool="US_UK", seg=SEG):
    ids = [f"{pool}-{seg.industry_tag}-{angle}-{i}" for i in range(sends)]
    for mid in ids:
        book.record_send(pool, seg, angle, mid)
    it = iter(ids)
    for outcome, n in ((POSITIVE, positive), (QUESTION, question), (OPT_OUT, opt_out), (NEGATIVE, negative)):
        for _ in range(n):
            book.record_outcome(next(it), outcome)
    return ids


def test_positive_rate_counts_positive_and_question_only():
    book = AngleBook()
    seed(book, "a", 100, positive=3, question=2, negative=10)
    row = book.row("US_UK", SEG, "a")
    assert row.positive_rate == 5.0 and row.opt_out_rate == 0.0


def test_rank_is_by_positive_rate_then_id():
    book = AngleBook()
    seed(book, "b", 50, positive=1)
    seed(book, "a", 50, positive=1)
    seed(book, "c", 50, positive=5)
    assert [s.key.angle_id for s in rank(book, "US_UK", SEG)] == ["c", "a", "b"]


@pytest.mark.parametrize("sends,pos,opt,tier", [
    (29, 0, 0, "EXPLORE"), (30, 2, 0, "WINNER"), (100, 6, 0, "WINNER"), (100, 5, 0, "VARIATION"),
    (100, 2, 0, "VARIATION"), (100, 1, 0, "EXPLORE"), (100, 0, 0, "RETIRED"), (100, 10, 4, "RETIRED"),
    (100, 10, 3, "WINNER"),
])
def test_tiers_after_min_sends(sends, pos, opt, tier):
    book = AngleBook()
    seed(book, "a", sends, positive=pos, opt_out=opt)
    assert tier_of(book.row("US_UK", SEG, "a")) == tier


def test_min_sends_is_30():
    assert MIN_SENDS == 30


def test_70_20_10_split():
    book = AngleBook()
    seed(book, "win", 100, positive=8)
    seed(book, "var", 100, positive=3)
    seed(book, "new", 5)
    alloc = allocate(book, "US_UK", SEG, 100)
    assert alloc.counts == {"win": 70, "var": 20, "new": 10}
    assert alloc.tiers == {"win": "WINNER", "var": "VARIATION", "new": "EXPLORE"}


def test_retired_angles_get_nothing_and_empty_tiers_are_redistributed():
    book = AngleBook()
    seed(book, "win", 100, positive=8)
    seed(book, "dead", 100, positive=0)
    seed(book, "spammy", 100, positive=9, opt_out=5)
    alloc = allocate(book, "US_UK", SEG, 50)
    assert alloc.counts == {"win": 50, "dead": 0, "spammy": 0}


def test_cold_start_is_all_explore_and_counts_add_up():
    book = AngleBook()
    for a in ("a", "b", "c"):
        seed(book, a, 3)
    alloc = allocate(book, "US_UK", SEG, 10)
    assert sum(alloc.counts.values()) == 10 and sorted(alloc.counts.values()) == [3, 3, 4]


@pytest.mark.parametrize("n", [0, 1, 7, 99, 1000])
def test_allocation_always_sums_to_n(n):
    book = AngleBook()
    seed(book, "w1", 100, positive=9)
    seed(book, "w2", 100, positive=7)
    seed(book, "v", 100, positive=4)
    seed(book, "e1", 10)
    seed(book, "e2", 10)
    assert sum(allocate(book, "US_UK", SEG, n).counts.values()) == n


def test_pools_and_segments_never_mix():
    book = AngleBook()
    seed(book, "a", 100, positive=9, pool="US_UK")
    seed(book, "a", 100, positive=0, pool="IN")
    seed(book, "a", 100, positive=3, seg=OTHER)
    assert allocate(book, "US_UK", SEG, 10).tiers == {"a": "WINNER"}
    assert allocate(book, "IN", SEG, 10).tiers == {"a": "RETIRED"}
    assert allocate(book, "US_UK", OTHER, 10).tiers == {"a": "VARIATION"}
    assert allocate(book, "IN", OTHER, 10).counts == {}


def test_revenue_attributed_to_the_sending_angle():
    book = AngleBook()
    a = seed(book, "a", 40, positive=4)
    b = seed(book, "b", 40, positive=1)
    book.record_deal(a[0], 1200)
    book.record_deal(a[1], 300.5)
    book.record_deal(b[0], 2000)
    seed(book, "a", 30, pool="IN")
    assert book.revenue_by_angle("US_UK") == {"b": 2000.0, "a": 1500.5}
    assert book.revenue_by_angle("IN") == {"a": 0.0}


@pytest.mark.parametrize("value", [-1, "100", None, True])
def test_bad_deal_values_refused(value):
    book = AngleBook()
    [mid] = seed(book, "a", 1)
    with pytest.raises(ValueError):
        book.record_deal(mid, value)


def test_input_validation():
    book = AngleBook()
    with pytest.raises(ValueError):
        book.record_send("EU", SEG, "a", "m")
    with pytest.raises(ValueError):
        book.record_send("US_UK", ("bakery", "", "x"), "a", "m")
    with pytest.raises(ValueError):
        book.record_send("US_UK", SEG, "", "m")
    book.record_send("US_UK", SEG, "a", "m")
    with pytest.raises(ValueError):
        book.record_send("US_UK", SEG, "a", "m")
    with pytest.raises(ValueError):
        book.record_outcome("m", "LOVED_IT")
    with pytest.raises(KeyError):
        book.record_outcome("unknown-message", POSITIVE)
    with pytest.raises(ValueError):
        allocate(book, "US_UK", SEG, -1)
    book.record_outcome("m", NEUTRAL)
    assert book.row("US_UK", SEG, "a").positive == 0

from __future__ import annotations

import random

import pytest

from core_os.shift_rehearsal_v2 import inventory, planner
from core_os.shift_rehearsal_v2.model import ShiftError
from core_os.shift_rehearsal_v2.samples import SAMPLES

from .support import BRANCHES, UPDATES, records


def steps(recs=None, merged=()):
    return planner.plan(inventory.load(records() if recs is None else recs, merged), merged)


def order(*args, **kwargs):
    return [s.pr for s in steps(*args, **kwargs)]


def test_required_set_is_exactly_4_to_24():
    assert inventory.REQUIRED == set(range(4, 25))


@pytest.mark.parametrize("number", range(4, 25))
def test_leaving_out_any_required_pr_is_refused(number):
    with pytest.raises(ShiftError, match=f"not in the inventory: #{number}$"):
        inventory.load(records([n for n in BRANCHES if n != number]))


@pytest.mark.parametrize("number", range(4, 32))
def test_every_open_pr_is_planned_once_with_its_exact_commit(number):
    found = [s for s in steps() if s.pr == number]
    assert len(found) == 1 and (found[0].branch, found[0].head_sha) == (BRANCHES[number], f"{number:040x}")


def test_order_is_exact_and_does_not_depend_on_input_order():
    expected = list(range(4, 32))
    assert order() == expected
    for seed in range(30):
        recs = records()
        random.Random(seed).shuffle(recs)
        assert order(recs) == expected


@pytest.mark.parametrize("before,after", planner.REQUIRED_ORDER)
def test_required_order_wins_over_numbers(before, after):
    """Even if the earlier PR is held back by the highest one, the later PR still waits for it."""
    result = order(records([*BRANCHES, 40], **{f"n{before}": {"depends_on": [40]}}))
    assert result.index(40) < result.index(before) < result.index(after)


def test_a_newer_unknown_pr_is_planned_last():
    assert order(records([*BRANCHES, 40]))[-1] == 40


@pytest.mark.parametrize("change,message", [
    ({"base": "feat/other"}, "does not target main"), ({"sha": "abc1234"}, "no full commit SHA"),
    ({"sha": "G" * 40}, "no full commit SHA"), ({"draft": True}, "draft"), ({"draft": "no"}, "draft"),
    ({"paths": []}, "file list"), ({"paths": ["../x"]}, "file list"), ({"paths": ["/x"]}, "file list"),
    ({"paths": [""]}, "file list"), ({"paths": [1]}, "file list"), ({"paths": None}, "incomplete"),
    ({"number": True}, "positive"), ({"number": 0}, "positive"), ({"number": "20"}, "positive"),
    ({"number": 21}, "twice"), ({"head": BRANCHES[21]}, "same branch")])
def test_bad_records_are_refused(change, message):
    with pytest.raises(ShiftError, match=message):
        inventory.load(records(n20=change))


@pytest.mark.parametrize("key", ["number", "head", "sha", "base", "paths"])
def test_incomplete_record_is_refused(key):
    recs = records()
    del recs[3][key]
    with pytest.raises(ShiftError, match="incomplete"):
        inventory.load(recs)


def test_merged_prs_count_but_cannot_also_be_open():
    rest = [n for n in BRANCHES if n not in (4, 8)]
    assert order(records(rest), merged={4, 8}) == rest
    with pytest.raises(ShiftError, match="both open and merged"):
        inventory.load(records(), merged={8})


@pytest.mark.parametrize("path", ["core_os/x.py", "CORE_OS/X.py"])
def test_overlap_stops_the_plan(path):
    recs = records(n20={"paths": ["core_os/x.py"]}, n24={"paths": [path]})
    assert inventory.undeclared_overlaps(inventory.load(recs)) == {"core_os/x.py": (20, 24)}
    with pytest.raises(ShiftError, match="#20 and #24"):
        steps(recs)


def test_declared_updates_are_ordered_and_named():
    by_pr = {s.pr: s for s in steps()}
    assert by_pr[30].updates == (7,) and by_pr[31].updates == (11, 13, 23) and by_pr[24].updates == ()
    assert "(newer files of #11, #13, #23: take this version) + fix guard-pins" in planner.render([by_pr[31]])


@pytest.mark.parametrize("newer,older", [(n, o) for n, olds in UPDATES.items() for o in olds])
def test_leaving_out_one_declared_update_stops_the_plan(newer, older):
    left = [n for n in UPDATES[newer] if n != older]
    shared = {"paths": ["shared.py"]}
    recs = records(**{f"n{newer}": {"updates": left, **shared}, f"n{older}": shared})
    with pytest.raises(ShiftError, match=f"#{older} and #{newer}"):
        steps(recs)


def test_an_update_waits_for_the_pr_it_updates():
    result = order(records(n13={"depends_on": [30]}))
    assert result.index(30) < result.index(13) < result.index(31)


def test_two_updates_of_the_same_file_need_an_order():
    recs = records(n20={"paths": ["a.py"]}, n24={"paths": ["a.py"], "updates": [20]}, n28={"paths": ["a.py"], "updates": [20]})
    with pytest.raises(ShiftError, match="#20 and #24 and #28"):
        steps(recs)


def test_cycles_and_unknown_dependencies_are_refused():
    with pytest.raises(ShiftError, match="circular"):
        steps(records(n8={"depends_on": [24]}))
    with pytest.raises(ShiftError, match="#20 needs PR #99"):
        steps(records(n20={"depends_on": [99]}))


FIX_AT = {8: ("anchor-gitignore",), 11: ("root-requirements",), 14: ("sample-values",), 15: ("sample-values",),
          16: ("network-client", "sample-values"), 17: ("network-client",), 18: ("sample-values",),
          23: ("guard-pins",), 25: ("guard-pins",), 26: ("sample-values",), 31: ("guard-pins",)}


@pytest.mark.parametrize("number", range(4, 32))
def test_each_fix_sits_in_the_step_that_needs_it(number):
    assert next(s for s in steps() if s.pr == number).fixes == FIX_AT.get(number, ())


def test_every_fix_exists_and_is_used():
    assert {f for fixes in planner.WITH_MERGE.values() for f in fixes} == set(planner.FIXES)
    assert {s.pr for s in SAMPLES} == {pr for pr, fixes in planner.WITH_MERGE.items() if "sample-values" in fixes}


def test_the_storage_client_is_wired_right_after_pr_15():
    result = steps()
    numbers = [s.pr for s in result]
    assert numbers.index(16) == numbers.index(15) + 1 and "network-client" in result[numbers.index(16)].fixes


def test_flagged_samples_name_file_and_line():
    flagged = planner.flagged_samples(inventory.load(records()))
    assert "#14 core_os/wiring/config_loader.py:91" in flagged and "#18 tests/soak_chaos/test_migrations_verifier.py:86" in flagged
    assert len(flagged) == 11 and {f.split()[0] for f in flagged} == {"#14", "#15", "#16", "#18", "#26"}


def test_render():
    text = planner.render(steps()).splitlines()
    assert text[4] == "5. merge #8 feat/c1-independent-backups @ 000000000000 + fix anchor-gitignore" and len(text) == 28

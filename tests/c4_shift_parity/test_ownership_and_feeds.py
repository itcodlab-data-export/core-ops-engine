"""One owner per surface, and the seven feed names in every package that repeats them."""
from __future__ import annotations

import json

import pytest

from core_os.shift_parity_guard import feed_parity as fp
from core_os.shift_parity_guard import ownership_map as om

DECIDED, FULL = om.decided(), om.decided(True)


# ---------------- ownership ----------------
def test_the_decision_itself_has_no_problem():
    assert om.check(DECIDED) == [] and om.check(FULL, dashboard_merged=True) == []
    assert (len(om.SLOTS), len(fp.FEEDS), len(DECIDED), len(FULL)) == (9, 7, 18, 25)


@pytest.mark.parametrize("name", sorted(om.SURFACES))
def test_every_surface_is_needed_exactly_once(name):
    without = [m for m in FULL if m[0] != name]
    assert om.check(without, True) == [f"MISSING {name}"]
    assert om.check([*FULL, (name, om.SURFACES[name].owner)], True) == [f"DUPLICATE {name}: 2 providers"]


@pytest.mark.parametrize("slot", om.SLOTS)
def test_the_second_provider_of_a_slot_is_refused(slot):
    name, second = f"slot:{slot}", "core_os.control_bridge.c2_ports"
    swapped = [(n, second if n == name else m) for n, m in DECIDED]
    assert om.check(swapped) == [f"NOT_TO_BE_MOUNTED {name}: {second}"]
    assert om.check([*DECIDED, (name, second)]) == [f"DUPLICATE {name}: 2 providers", f"NOT_TO_BE_MOUNTED {name}: {second}"]


@pytest.mark.parametrize("feed", fp.FEEDS)
def test_the_second_provider_of_a_feed_is_refused(feed):
    second = "core_os.extended_telemetry.feeds"
    swapped = [(n, second if n == f"feed:{feed}" else m) for n, m in DECIDED]
    assert om.check(swapped) == [f"NOT_TO_BE_MOUNTED feed:{feed}: {second}"]


@pytest.mark.parametrize("feed", fp.FEEDS)
def test_dashboard_routes_wait_for_their_pull_request(feed):
    early = [*DECIDED, (f"dashboard:{feed}", om.DASHBOARD)]
    assert om.check(early) == [f"TOO_EARLY dashboard:{feed}: PR #13 is not merged"]
    assert f"MISSING dashboard:{feed}" in om.check(DECIDED, True)


@pytest.mark.parametrize("module,ok", [("core_os.ops_cli", True), ("core_os.ops_cli.cli", True), ("core_os.ops_cli_two", False),
                                       ("core_os", False), ("", False), ("core_os.db_repositories", False)])
def test_owner_names_match_whole_packages(module, ok):
    swapped = [(n, module if n == "cli" else m) for n, m in DECIDED]
    assert om.check(swapped) == ([] if ok else [f"WRONG_OWNER cli: {module}"])


def test_unknown_surfaces_and_an_empty_wiring():
    assert om.check([*DECIDED, ("feed:extra", "x")]) == ["UNKNOWN_SURFACE feed:extra"]
    assert len(om.check([])) == 18
    assert om.check(DECIDED, dashboard_merged=None) == []  # unknown is treated as not merged


# ---------------- feed names ----------------
def router(routes):
    return "\n".join(f'@router.{m.lower()}("{p}", response_model=X)\ndef f{i}(): ...' for i, (m, p) in enumerate(routes))


GOOD = {
    "core_os/ops_cli/expected_contract.json": json.dumps({"extended": {n: {} for n in (*fp.FEEDS, *fp.EXTRAS)}}),
    "core_os/control_bridge/extended_router.py": router([*fp.FEEDS.values(), *fp.EXTRA_ROUTES]),
    "core_os/dashboard_contracts/bridge_contract.json": json.dumps({n: {} for n in fp.FEEDS}),
    "core_os/dashboard_contracts/extended_schemas_live.py": "FEEDS: dict = {" + ", ".join(f'"{n}": X' for n in fp.FEEDS) + "}\n"}


def tree(root, **changes):
    for path, text in {**GOOD, **changes.get("files", {})}.items():
        file = root / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(text, encoding="utf-8")
    return fp.review(root)


def test_all_sources_agree(tmp_path):
    assert set(GOOD) == set(fp.SOURCES)
    assert {(r["status"], len(r["problems"])) for r in tree(tmp_path).values()} == {("OK", 0)}


def test_nothing_merged_yet(tmp_path):
    assert {r["status"] for r in fp.review(tmp_path).values()} == {"NOT_HERE"}


@pytest.mark.parametrize("path", sorted(GOOD))
@pytest.mark.parametrize("feed", fp.FEEDS)
def test_one_renamed_feed_is_found_in_every_source(tmp_path, path, feed):
    is_router = path.endswith("router.py")
    old = fp.FEEDS[feed][1] if is_router else f'"{feed}"'
    new = "/renamed" if is_router else '"renamed"'
    report = tree(tmp_path, files={path: GOOD[path].replace(old, new)})
    shown = f"{fp.FEEDS[feed][0]} /renamed" if is_router else "renamed"
    gone = " ".join(fp.FEEDS[feed]) if is_router else feed
    assert report[path] == {"pr": report[path]["pr"], "status": "DRIFT", "problems": [f"extra: {shown}", f"missing: {gone}"]}
    assert [r["status"] for p, r in report.items() if p != path] == ["OK"] * 3


def test_a_changed_method_is_drift(tmp_path):
    path = "core_os/control_bridge/extended_router.py"
    changed = GOOD[path].replace('@router.get("/strikes"', '@router.post("/strikes"')
    assert tree(tmp_path, files={path: changed})[path]["problems"] == ["extra: POST /strikes", "missing: GET /strikes"]


@pytest.mark.parametrize("path,text", [
    ("core_os/ops_cli/expected_contract.json", "{"), ("core_os/ops_cli/expected_contract.json", "{}"), ("core_os/ops_cli/expected_contract.json", "[]"),
    ("core_os/control_bridge/extended_router.py", "def ("), ("core_os/dashboard_contracts/bridge_contract.json", "7"),
    ("core_os/dashboard_contracts/extended_schemas_live.py", "FEEDS = make()"), ("core_os/dashboard_contracts/extended_schemas_live.py", "")])
def test_unreadable_is_never_ok(tmp_path, path, text):
    assert tree(tmp_path, files={path: text})[path]["status"] == "UNREADABLE"

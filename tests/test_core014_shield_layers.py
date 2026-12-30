"""CORE-014: 54 shield tests, one per layer SH-01..SH-54.

- 20 protective layers: a real violation in Postgres, driven through UPE. Only that layer
  blocks, and nothing is sent.
- 34 declined layers: always BLOCK a social job and cannot be switched on.
"""
import pytest

from core_os import mbc, safety_guard, shield, upe
from core_os.inbound import suppress

from .helpers import (BRANCH_POLICY, GOOD_MESSAGE, TODAY, RecordingProvider, make_job, seed_account, seed_sends,
                      set_shield)

DECLINED = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 14, 16, 17, 18, 27, 28, 29, 30, 31, 33, 34, 35, 38, 39, 40, 41, 42,
            43, 44, 45, 51, 53, 54]


@pytest.fixture()
def world(db, eac):
    return World(db, eac)


class World:
    """One healthy mail account with one ready job. Tests break exactly one thing."""

    def __init__(self, db, eac):
        self.db, self.eac = db, eac
        self.provider = RecordingProvider()
        seed_account(db)

    def sql(self, text, *args):
        with self.db.session() as conn:
            conn.execute(text, args)

    def blocked(self, between=None, **job_kw):
        """Try to send. Returns the layers that blocked; asserts that nothing went out."""
        make_job(self.db, 1, **job_kw)
        [job] = mbc.claim_batch(self.db, "worker-1", 1, used_cu_hours=0)
        gate = upe.UPE(self.db, self.eac, branch_policy=BRANCH_POLICY, today=lambda: TODAY)
        d = gate.authorize(job)
        if d.permit:
            if between:
                between(job)
            assert gate.dispatch(job, d.permit, self.provider).status == "HOLD"
        assert self.provider.sent == []
        with self.db.session() as conn:
            row = conn.execute("SELECT blocked_json FROM shield_evaluations "
                               "ORDER BY evaluation_id DESC LIMIT 1").fetchone()
        return row["blocked_json"]


@pytest.mark.parametrize("n", DECLINED, ids=lambda n: f"SH-{n:02d}")
def test_declined_layer_blocks_social(n):
    layer = safety_guard.LAYERS[f"SH-{n:02d}"]
    job = mbc.Job("j", "social-b1", "a", "p", "h", "US", "instagram", "api", "send", "CLAIMED", 1, None, "w", {})
    ctx = shield.Context(job=job, lane=shield.lane_of(job), now=None)
    result = shield.run_gates(ctx, shield.DISPATCH)
    assert result.blocked[layer.layer_id] == "DECLINED_LAYER" and result.verdict == "DENY"
    with pytest.raises(ValueError):
        shield.check(layer.layer_id)(lambda c: shield.PASS)


def test_sh12_plaintext_credential_in_payload(world):
    message = {**GOOD_MESSAGE, "headers": [{"Cookie": "x"}]}
    assert world.blocked(message=message) == {"SH-12": "CREDENTIAL_IN_PAYLOAD"}


def test_sh13_expired_session_is_not_logged_in_again(world):
    set_shield(world.db, session_status="EXPIRED")
    assert world.blocked() == {"SH-13": "SESSION_EXPIRED"}


def test_sh15_new_account_stays_at_two_sends(world):
    world.sql("UPDATE account_shield_state SET warmup_started_at = now() - interval '3 days'")
    seed_sends(world.db, 2, age="5 hours")
    assert world.blocked() == {"SH-15": "WARMUP_CAP"}


def test_sh19_eleventh_api_slot(world):
    world.sql("INSERT INTO mbc_jobs (job_id, branch, account_id, prospect_key, contact_hmac, state, lease_expires_at) "
              "SELECT 'busy-' || g, 'mail-b2', 'other', 'q' || g, 'c' || g, 'DISPATCHING', now() + interval '1 hour' "
              "FROM generate_series(1, 10) g")
    assert world.blocked() == {"SH-19": "SLOTS_FULL"}


def test_sh20_one_strike_stops_the_account(world):
    seed_sends(world.db, 1, age="1 hour", kinds=("ACCEPTED",))
    world.sql("INSERT INTO account_events (account_id, branch, platform, job_id, kind) "
              "VALUES ('acct-1', 'mail-b1', 'mail', 'hit', 'CHALLENGE')")
    # the ladder (SH-48) rests the same account, so both report it
    assert world.blocked() == {"SH-20": "ACCOUNT_CHALLENGED", "SH-48": "STRIKE_1_REST"}


def test_sh21_two_challenged_canaries_freeze_the_branch(world):
    for acct in ("c1", "c2"):
        seed_account(world.db, acct)
        set_shield(world.db, acct, is_canary=True)
        seed_sends(world.db, 1, account_id=acct, age="2 hours", kinds=("CHALLENGE",))
    assert world.blocked() == {"SH-21": "CANARY_FREEZE"}


def test_sh22_sixth_account_waits_for_the_next_wave(world):
    world.sql("UPDATE branch_waves SET wave = 5")
    for n in range(5):
        seed_sends(world.db, 1, account_id=f"other-{n}", age="2 hours")
    assert world.blocked() == {"SH-22": "WAVE_FULL"}


def test_sh23_changed_provider_contract(world):
    world.sql("INSERT INTO branch_freezes (branch, platform, kind) VALUES ('mail-b1', 'mail', 'CONTRACT')")
    assert world.blocked() == {"SH-23": "CONTRACT_FREEZE"}


def test_sh24_paused_parent_and_own_accounts(world):
    seed_account(world.db, "parent", status="COOLDOWN")
    set_shield(world.db, parent_account_id="parent")
    assert world.blocked() == {"SH-24": "PARENT_PAUSED"}
    set_shield(world.db, parent_account_id=None)
    ring = shield.Context(job=mbc.get_job(world.db, "job-1"), lane="mail", now=None, own_contact=True)
    assert shield.run_layer(safety_guard.LAYERS["SH-24"], ring) == "OWN_ACCOUNT_RECIPIENT"


def test_sh25_prospect_lock_lost_before_the_send(world):
    lose = lambda job: world.sql("UPDATE prospect_locks SET fencing_token = fencing_token + 1")  # noqa: E731
    assert world.blocked(between=lose) == {"SH-25": "PROSPECT_NOT_LOCKED"}
    with world.db.session() as conn:
        suppress(conn, "x", "OPT_OUT", "operator")
        job = mbc.get_job(world.db, "job-1")
        job.contact_hmac = "x"
        assert shield.load_context(conn, job, shield.AUTHORIZE).suppressed is True


def test_sh26_changed_safety_file(world, monkeypatch, tmp_path):
    fake = tmp_path / "lock.json"
    fake.write_text('{"sha256": {"core_os/safety_guard.py": "0"}}')
    real = safety_guard.lock_error
    monkeypatch.setattr(safety_guard, "lock_error", lambda: real(lock_file=fake))
    assert world.blocked() == {"SH-26": "SAFETY_LOCK_MISMATCH"}


def test_sh32_delivery_drop(world):
    seed_sends(world.db, 9, age="2 days")
    seed_sends(world.db, 11, age="2 days", kinds=("ACCEPTED",))
    assert world.blocked() == {"SH-32": "DELIVERY_DROP"}


def test_sh36_stale_session(world):
    world.sql("UPDATE account_shield_state SET session_checked_at = now() - interval '31 days'")
    assert world.blocked() == {"SH-36": "SESSION_STALE"}


def test_sh37_slow_provider_halves_the_cap(world):
    seed_sends(world.db, 7, age="6 hours", latency_ms=100)
    seed_sends(world.db, 3, age="5 hours", latency_ms=250)   # 10 sends today, cap 20 halves to 10
    assert world.blocked() == {"SH-37": "BACKOFF_CAP"}


def test_sh46_high_reject_rate(world):
    seed_sends(world.db, 18, age="3 days")
    seed_sends(world.db, 2, age="3 days", kinds=("ACCEPTED", "REJECTED"))
    assert world.blocked() == {"SH-46": "REJECT_RATE_HIGH"}


def test_sh47_low_trust_account(world):
    world.sql("UPDATE account_pools SET trust_score = 19")
    assert world.blocked() == {"SH-47": "TRUST_CAP"}


def test_sh48_second_strike_rests_14_days(world):
    seed_sends(world.db, 1, age="20 days", kinds=("CHALLENGE",))
    seed_sends(world.db, 1, age="10 days", kinds=("CHALLENGE",))
    assert world.blocked() == {"SH-48": "STRIKE_2_REST"}


def test_sh49_account_in_use_by_another_worker(world):
    world.sql("UPDATE account_pools SET lease_owner = 'worker-2', lease_expires_at = now() + interval '9 minutes'")
    assert world.blocked() == {"SH-49": "ACCOUNT_IN_USE"}
    with world.db.session() as conn:   # the other worker keeps its lease
        assert conn.execute("SELECT lease_owner FROM account_pools").fetchone()["lease_owner"] == "worker-2"


def test_sh50_hourly_cap(world):
    seed_sends(world.db, 10, age="20 minutes")
    assert world.blocked() == {"SH-50": "HOURLY_CAP"}


def test_sh52_security_hold(world):
    set_shield(world.db, security_hold=True)
    assert world.blocked() == {"SH-52": "NEEDS_HUMAN_VERIFY"}

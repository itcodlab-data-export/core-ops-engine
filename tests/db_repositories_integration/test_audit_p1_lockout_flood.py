"""AUDIT-1 track 4: 1,000 bad logins for operator A never lock out operator B or the admin (same or other address)."""
from __future__ import annotations

from .test_auth_lockout import OPERATOR, app, call, env  # noqa: F401 - app is the shared fixture

ADMIN = "test-admin-" + "x" * 32  # same synthetic admin token as env()


def test_1000_bad_logins_never_lock_out_operator_b_or_admin(app, db):
    statuses = [call(app, f"attacker-a-guess-{i:04d}" + "z" * 24) for i in range(1000)]
    assert statuses[:10] == [401] * 10 and set(statuses[10:]) == {429}
    for peer in ("198.51.100.7", "198.51.100.99"):
        assert call(app, OPERATOR, peer=peer) == 200
        assert call(app, ADMIN, peer=peer) == 200
    with db.session() as conn:  # the flood did not grow the table without bound: only 10 guesses reached it
        assert conn.execute("SELECT count(*) AS n FROM auth_lockout_buckets").fetchone()["n"] <= 11

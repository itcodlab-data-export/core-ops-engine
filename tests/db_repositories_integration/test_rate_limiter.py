"""Sliding window and the ASGI guard."""
import asyncio

import pytest

from core_os.tenant_guard.api_rate_limiter import (Limit, RateLimitMiddleware, RatePolicy, SlidingWindowLimiter,
                                                   write_group)

BASE = "/api/v1/control"


class Clock:
    now = 1000.0

    def __call__(self):
        return self.now


class App:
    """Counts what gets through; answers 401 unless the token is good."""

    def __init__(self):
        self.calls = 0

    async def __call__(self, scope, receive, send):
        self.calls += 1
        good = dict(scope.get("headers", [])).get(b"authorization") == b"Bearer good"
        await send({"type": "http.response.start", "status": 200 if good else 401, "headers": []})
        await send({"type": "http.response.body", "body": b""})


@pytest.fixture()
def rig():
    clock, app = Clock(), App()
    policy = RatePolicy(auth_failures=Limit(3, 100), default_write=Limit(2, 10),
                        writes={"kill-switch": Limit(2, 10), "pause": Limit(2, 10), "resolve": Limit(2, 10),
                                "approvals": Limit(2, 10), "onboarding": Limit(2, 10)})
    guard = RateLimitMiddleware(app, policy=policy, limiter=SlidingWindowLimiter(clock))

    def call(path="/kill-switch", method="POST", token="good", client="10.0.0.1", kind="http", base=BASE):
        sent = []

        async def send(message):
            sent.append(message)
        scope = {"type": kind, "path": base + path, "method": method, "client": (client, 1),
                 "headers": [(b"authorization", f"Bearer {token}".encode())]}
        asyncio.run(guard(scope, None, send))
        return sent[0]["status"], {k: v for k, v in sent[0]["headers"]}
    return clock, app, guard, call


@pytest.mark.parametrize("path", ["/kill-switch", "/channels/mail/pause", "/reconciliation/j/resolve",
                                  "/approvals/t/action", "/onboarding/start", "/something-new"])
def test_burst_429_retry_after_and_recovery(rig, path):
    clock, app, _, call = rig
    assert [call(path)[0] for _ in range(4)] == [200, 200, 429, 429] and app.calls == 2
    assert call(path)[1][b"retry-after"] == b"10"
    clock.now += 9.5
    assert call(path)[1][b"retry-after"] == b"1"
    clock.now += 0.5  # a refused call was not counted, so waiting exactly Retry-After is enough
    assert call(path)[0] == 200


def test_window_slides(rig):
    clock, _, _, call = rig
    call()
    clock.now += 6
    call()
    clock.now += 4  # the first hit leaves, the second still counts
    assert [call()[0], call()[0]] == [200, 429]


def test_budgets_are_separate(rig):
    _, _, _, call = rig
    [call("/onboarding/start") for _ in range(5)]
    assert call("/onboarding/start")[0] == 429
    assert call("/kill-switch")[0] == 200  # a flood elsewhere never blocks the emergency stop
    assert call("/onboarding/start", client="10.0.0.2")[0] == 200


def test_brute_force_lockout_blocks_everything_then_ends(rig):
    clock, app, _, call = rig
    assert [call("/overview", "GET", f"bad{i}")[0] for i in range(5)] == [401, 401, 401, 429, 429]
    status, headers = call("/overview", "GET")
    assert status == 429 and headers[b"retry-after"] == b"100" and app.calls == 3
    assert call("/overview", "GET", client="10.0.0.2")[0] == 200
    clock.now += 100
    assert call("/overview", "GET")[0] == 200


def test_guessing_through_writes_is_locked_too(rig):
    _, app, _, call = rig
    assert [call(token=f"bad{i}")[0] for i in range(5)] == [401, 401, 401, 429, 429] and app.calls == 3


def test_reads_with_a_good_token_and_other_paths_are_free(rig):
    _, _, _, call = rig
    assert {call("/overview", "GET")[0] for _ in range(50)} == {200}
    assert {call("", "GET", "bad", base="/healthz")[0] for _ in range(10)} == {401}  # passed straight through
    assert call(kind="lifespan")[0] == 200


def test_limiter_fault_refuses(rig, monkeypatch):
    _, app, guard, call = rig
    monkeypatch.setattr(guard.limiter, "check", lambda *_: 1 / 0)
    assert call("/overview", "GET")[0] == 429 and app.calls == 0


def test_full_table_refuses_new_keys_and_never_forgets(rig):
    clock = Clock()
    lim, limit = SlidingWindowLimiter(clock, max_keys=2), Limit(1, 10)
    assert [lim.hit(k, limit) for k in ("a", "b", "c")] == [0, 0, 10]
    assert lim.hit("a", limit) == 10
    clock.now += 10
    assert lim.hit("c", limit) == 0


def test_tokens_are_not_kept_and_limits_are_checked(rig):
    _, _, guard, call = rig
    call()
    assert "good" not in str(guard.limiter._hits)
    for bad in ((0, 1), (1, 0), (1, float("nan"))):
        with pytest.raises(ValueError):
            Limit(*bad)
    assert write_group(f"{BASE}/channels/mail/pause") == "pause"

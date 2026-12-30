"""ntfy alerts to the owner. Internal operations only: this never contacts a prospect.

The topic URL works like a password, so it comes from NTFY_TOPIC_URL and is never shown.
"""
from __future__ import annotations

import re
import time
from typing import Callable, Mapping, MutableMapping

from ..dr_storage.errors import StorageConfigError
from ..dr_storage.wire import HttpCall, Request, call, require
from ..secret_broker import _register
from .scrubber import assert_clean

COOLDOWN_S = 3600.0
KEY_SHAPE = re.compile(r"[a-z0-9][a-z0-9_.-]{0,63}")


class NtfyRouter:
    """publish() returns True if sent, False if held back by the cooldown.

    `state` maps alert key to (last sent, priority). It lasts as long as the process unless the caller
    passes a stored mapping, so separate cron runs do not share a cooldown by default.
    """

    def __init__(self, topic_url: str, http: HttpCall, clock: Callable[[], float] = time.time,
                 cooldown_s: float = COOLDOWN_S,
                 state: MutableMapping[str, tuple[float, int]] | None = None) -> None:
        if not re.fullmatch(r"https://[A-Za-z0-9.-]+(?::\d+)?/[A-Za-z0-9_-]{1,64}", topic_url):
            raise StorageConfigError("NTFY_TOPIC_URL must be https://<host>/<topic>")
        _register(topic_url)
        self._url, self._http, self._clock, self._cooldown = topic_url, http, clock, cooldown_s
        self._sent = {} if state is None else state

    def __repr__(self) -> str:
        return "NtfyRouter([REDACTED])"

    @classmethod
    def from_env(cls, env: Mapping[str, str], http: HttpCall, **extra) -> "NtfyRouter":
        return cls(*require(env, "NTFY_TOPIC_URL"), http, **extra)

    def publish(self, alert_key: str, title: str, text: str, priority: int = 3) -> bool:
        if isinstance(priority, bool) or not isinstance(priority, int) or not 1 <= priority <= 5:
            raise ValueError("priority must be 1..5")
        if not KEY_SHAPE.fullmatch(alert_key):
            raise ValueError("bad alert key")
        if not title.isascii() or not title.isprintable():
            raise ValueError("title must be one line of ASCII")
        for part in (alert_key, title, text, f"{title}\n{text}"):
            assert_clean(part)
        now = self._clock()
        last = self._sent.get(alert_key)
        if last and now - last[0] < self._cooldown and priority <= last[1]:
            return False  # a repeat; a more urgent alert on the same key still goes out
        call(self._http, "ntfy", Request("POST", self._url, {
            "title": title, "priority": str(priority), "content-type": "text/plain; charset=utf-8"}, text.encode()))
        self._sent[alert_key] = (now, priority)  # only after success, so a failed alert can be retried
        return True

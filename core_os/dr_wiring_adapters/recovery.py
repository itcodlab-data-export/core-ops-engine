"""Open backups. The root key is required unless a recorded, unexpired break-glass grant says otherwise."""
from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Mapping

from .hooks import Hooks, NotConnectedError


def open_cipher(from_env: Callable[..., Any], env: Mapping[str, str], *, hooks: Hooks | None = None,
                allow_missing_root: bool = False, reason: str | None = None, trail: Path | None = None,
                now: datetime | None = None) -> Any:
    """`from_env` is backups.StreamCipher.from_env.

    Normal use passes allow_missing_root=False on. For break-glass the audit module records the event first; without
    that module, a reason, a trail file and a time, the request is refused.
    """
    if allow_missing_root is False:
        return from_env(env, allow_missing_root=False)
    if allow_missing_root is not True:
        raise ValueError("allow_missing_root must be True or False")
    if hooks is None or reason is None or trail is None or now is None:
        raise NotConnectedError("break-glass needs the audit module, a reason, a trail file and the current time")
    audit = hooks.need("break_glass_audit")
    grant = audit.authorize(env, audit.Reason(reason), trail, now)
    if grant.allows(now) is not True:
        raise NotConnectedError("the break-glass grant is not valid now")
    return from_env(env, allow_missing_root=grant.allows(now))

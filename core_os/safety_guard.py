"""SH-26: immutable ceilings, the SH-01..SH-54 registry and the SHA-256 lock.

This module is data plus the lock check. Its hash, and those of shield.py and upe.py, are held
outside the code in contracts/safety_lock.json. Any drift makes every gate BLOCK. After a
reviewed change, refresh the lock with `python tools/safety_lock.py --write`.
tools/check_pr_rules.py pins the ceilings and the layer split a second time, so loosening one
takes a visible edit in two places.

Two kinds of layer
- PROTECTIVE: limits volume, stops on trouble, protects recipients and credentials.
- DECLINED: would hide automation or linked accounts from a platform. Not implemented, by
  decision (owner, 2026-12-30). A declined layer always BLOCKs a social job and can never be
  given a check, so automated social sending stays off.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Mapping

ROOT = Path(__file__).resolve().parent.parent
LOCK_FILE = ROOT / "contracts" / "safety_lock.json"
LOCKED_FILES = ("core_os/safety_guard.py", "core_os/shield.py", "core_os/upe.py")

PROTECTIVE, DECLINED = "PROTECTIVE", "DECLINED"
MAIL, SOCIAL = "mail", "social"

CEILINGS: Mapping[str, int] = MappingProxyType({
    "mail_hourly": 10, "mail_daily": 40, "mail_weekly": 200,
    "social_hourly": 3, "social_daily": 15, "social_weekly": 100,
    "pending": 300, "pending_days": 21,
    "api_slots": 10, "browser_slots": 2,
    "account_lease_s": 600,
    "strike_1_hours": 72, "strike_2_hours": 336, "strike_window_days": 14, "strikes_to_retire": 3,
    "canary_strikes_to_freeze": 2, "canary_window_hours": 48,
    "session_max_age_days": 30, "min_trust_score": 20,
    "min_sample": 20, "min_delivery_pct": 50, "max_mail_reject_pct": 5, "min_social_accept_pct": 20,
    "backoff_latency_ratio": 2, "backoff_cut_pct": 50,
})
# (account age in days below which the cap applies, max sends per 24 h)
WARMUP_RAMP = ((2, 0), (7, 2), (14, 5))
WAVES = (2, 5, 15, 50)


@dataclass(frozen=True)
class Layer:
    layer_id: str
    gate: int
    status: str
    name: str

    def applies_to(self, lane: str) -> bool:
        # An unknown lane gets every layer, declined ones included.
        return self.status == PROTECTIVE or lane != MAIL


_P, _D = PROTECTIVE, DECLINED
_TABLE = (
    (1, 1, _D, "no direct fallback from the mobile proxy"),
    (2, 1, _D, "carrier ASN lock"),
    (3, 1, _D, "mobile IP rotation control"),
    (4, 1, _D, "IP rotation proof"),
    (5, 1, _D, "24 h platform-IP history lock"),
    (6, 2, _D, "stop before IP rotate"),
    (7, 1, _D, "proxy-side DNS lock"),
    (8, 1, _D, "proxy phone watchdog"),
    (9, 1, _D, "multi-account creation spacing"),
    (10, 1, _D, "geo-jump lock"),
    (11, 1, _D, "device and TLS signature lock"),
    (12, 1, _P, "no plaintext credentials, wiped workspace"),
    (13, 1, _P, "no automatic re-login"),
    (14, 1, _D, "stealth browser base"),
    (15, 2, _P, "14-day warm-up volume ramp"),
    (16, 2, _D, "simulated browsing and jitter"),
    (17, 2, _D, "spintax copy variation"),
    (18, 2, _D, "media hash-shift"),
    (19, 2, _P, "10 API / 2 browser slot limit"),
    (20, 3, _P, "1-strike zero-retry breaker"),
    (21, 3, _P, "2-canary branch freeze"),
    (22, 3, _P, "2-5-15-50 wave gate"),
    (23, 3, _P, "provider contract-change freeze"),
    (24, 3, _P, "parent account lock and no-ring rule"),
    (25, 3, _P, "prospect lock and global suppression"),
    (26, 4, _P, "SHA-256 safety lock"),
    (27, 1, _D, "/24 subnet cooldown"),
    (28, 1, _D, "two-carrier SIM split"),
    (29, 1, _D, "simulated normal-user activity ratio"),
    (30, 1, _D, "timezone, language and device match"),
    (31, 1, _D, "random rest day"),
    (32, 1, _P, "delivery-drop detector"),
    (33, 1, _D, "TCP stack alignment"),
    (34, 1, _D, "dirty-IP re-rotation"),
    (35, 2, _D, "per-account cookie jars against linking"),
    (36, 3, _P, "session age monitor"),
    (37, 2, _P, "adaptive 50 % backoff"),
    (38, 3, _D, "proxy phone signal and heat pause"),
    (39, 2, _D, "fingerprint seed"),
    (40, 2, _D, "IPv6 leak block for the proxy path"),
    (41, 2, _D, "HTTP/2 and JA4 parity"),
    (42, 2, _D, "graph de-correlation"),
    (43, 2, _D, "simulated typing and scrolling"),
    (44, 2, _D, "account asset uniqueness against linking"),
    (45, 2, _D, "simulated referrer chain"),
    (46, 2, _P, "recipient friction guard"),
    (47, 2, _P, "trust-score cap"),
    (48, 3, _P, "escalating cooldown ladder"),
    (49, 1, _P, "atomic account lease"),
    (50, 1, _P, "hourly, weekly and pending caps"),
    (51, 1, _D, "creation-to-execution device parity"),
    (52, 1, _P, "account security hold"),
    (53, 1, _D, "proxy phone reboot watchdog"),
    (54, 1, _D, "browser timezone lock and weekend dip"),
)
LAYERS: Mapping[str, Layer] = MappingProxyType(
    {f"SH-{n:02d}": Layer(f"SH-{n:02d}", gate, status, name) for n, gate, status, name in _TABLE})


def registry_error() -> str | None:
    """The registry must hold exactly SH-01..SH-54, each in gate 1-4 with a known status."""
    if len(_TABLE) != 54 or list(LAYERS) != [f"SH-{n:02d}" for n in range(1, 55)]:
        return "REGISTRY_INCOMPLETE"
    if any(x.gate not in (1, 2, 3, 4) or x.status not in (_P, _D) for x in LAYERS.values()):
        return "REGISTRY_INVALID"
    return None


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def current_hashes(root: Path = ROOT) -> dict[str, str]:
    return {name: digest(root / name) for name in LOCKED_FILES}


def lock_error(root: Path = ROOT, lock_file: Path | None = None) -> str | None:
    """None when every locked file matches the external lock, else a reason to BLOCK."""
    try:
        want = json.loads((lock_file or root / "contracts" / "safety_lock.json").read_text(encoding="utf-8"))["sha256"]
        have = current_hashes(root)
    except (OSError, ValueError, KeyError, TypeError):
        return "SAFETY_LOCK_UNREADABLE"
    return None if want == have else "SAFETY_LOCK_MISMATCH"

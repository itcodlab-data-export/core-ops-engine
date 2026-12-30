"""The routes the contract doctor checks: method, path, contract name and the bodies the dashboard sends."""
from __future__ import annotations

from typing import Any

_KEY, _WHY = "ik_" + "0" * 64, "doctor check"

# (method, path, name in contract.ts, bodies the dashboard sends)
CORE: tuple[tuple[str, str, str, tuple[dict[str, Any], ...]], ...] = (
    ("GET", "/overview", "overview", ()),
    ("POST", "/kill-switch", "killSwitchResult", ({"engaged": True, "reason": _WHY},)),
    ("GET", "/gates", "gates", ()),
    ("POST", "/channels/{channel}/pause", "pauseResult",
     tuple({"action": a, "reason": _WHY} for a in ("PAUSE", "RESUME"))),
    ("GET", "/reconciliation", "reconciliation", ()),
    ("POST", "/reconciliation/{job_id}/resolve", "resolveResult",
     tuple({"action": a, "idempotency_key": _KEY, "reason": _WHY} for a in ("CONFIRM", "SAFE_ABORT"))),
    ("GET", "/approvals", "approvals", ()),
    ("POST", "/approvals/{ticket_id}/action", "approvalResult",
     ({"action": "REQUEST_TOKEN"}, {"action": "APPROVE", "review_token": "x" * 32},
      {"action": "ABORT_RELEASE_LOCKS", "reason": _WHY})),
    ("GET", "/channels", "channels", ()),
    ("POST", "/onboarding/start", "onboardingResult",
     ({"channel": "mail", "account_ref": "doctor", "owner_authorized": True},)),
    ("GET", "/ops", "ops", ()),
)
EXTENDED: tuple[tuple[str, str, str, tuple[dict[str, Any], ...]], ...] = (
    ("GET", "/extended/status", "status", ()),
    ("GET", "/extended/channel-validation", "channelValidation", ()),
    ("GET", "/extended/strikes", "strikes", ()),
    ("GET", "/extended/gate-matrix", "gateMatrix", ()),
    ("GET", "/extended/rate-limits", "rateLimits", ()),
    ("GET", "/extended/watchdog", "watchdog", ()),
    ("GET", "/extended/suppression", "suppression", ()),
    ("POST", "/extended/approvals/{ticket_id}/review-link", "reviewLink", ()),
    ("POST", "/extended/reconciliation/{job_id}/resolve", "resolveResult",
     ({"action": "CONFIRM", "idempotency_key": _KEY, "reason": _WHY},)),
)

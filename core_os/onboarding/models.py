"""CORE-022 data types. Secret fields are repr=False and never reach logs or history."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum

from ..errors import CoreOSError

SAFE_ID = re.compile(r"^[a-z0-9][a-z0-9_-]{1,63}$")
WORKSPACE_PROVIDERS = frozenset({"google_workspace", "zoho_admin"})


class State(str, Enum):
    INIT = "INIT"
    DNS_DELIVERABILITY_CHECK = "DNS_DELIVERABILITY_CHECK"
    HITL_OAUTH_APPROVAL = "HITL_OAUTH_APPROVAL"
    SECRET_BROKER_VAULT = "SECRET_BROKER_VAULT"
    WARMUP_14D_ENROLLED = "WARMUP_14D_ENROLLED"
    REJECTED_FAIL_CLOSED = "REJECTED_FAIL_CLOSED"


class OnboardingRejected(CoreOSError):
    """The pipeline moved to REJECTED_FAIL_CLOSED. Terminal: start a new onboarding after a fix."""


@dataclass(frozen=True)
class OnboardingRequest:
    """An owned or authorized workspace account. owner_authorized must be set by the owner's own flow."""
    workspace_id: str
    account_id: str
    branch: str
    channel: str
    provider: str
    sending_domain: str
    primary_domain: str
    verification_token: str = field(repr=False)
    owner_authorized: bool = False
    spf_include: str | None = None


@dataclass(frozen=True)
class HumanApproval:
    approver_id: str
    approved: bool
    ticket_ref: str


@dataclass(frozen=True)
class OAuthGrant:
    """What the official OAuth / Admin API consent flow returned. Sealed at once, then dropped."""
    provider: str
    scopes: tuple[str, ...]
    access_token: str = field(repr=False)
    refresh_token: str | None = field(default=None, repr=False)
    totp_seed: str | None = field(default=None, repr=False)

    def secrets(self) -> dict[str, str]:
        out = {"access_token": self.access_token, "refresh_token": self.refresh_token,
               "totp_seed": self.totp_seed}
        return {k: v for k, v in out.items() if v}

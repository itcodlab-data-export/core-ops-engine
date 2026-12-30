"""CORE-022: authorized account onboarding state machine (fail closed).

INIT -> DNS_DELIVERABILITY_CHECK -> HITL_OAUTH_APPROVAL -> SECRET_BROKER_VAULT -> WARMUP_14D_ENROLLED
Any failed check, out-of-order step or unexpected error -> REJECTED_FAIL_CLOSED (terminal).
Social channels use the channel's shorter pipeline (no DNS step, no warm-up).
Only owned / authorized accounts via official OAuth or Admin APIs; a person approves every grant.
OAuth tokens and TOTP seeds go straight into the secret broker; only envelopes are kept.
"""
from __future__ import annotations

import logging
from datetime import date

from ..cluster.channel_loader import ChannelContract
from ..secret_broker import SecretBroker
from . import dns_check, warmup
from .models import (SAFE_ID, WORKSPACE_PROVIDERS, HumanApproval, OAuthGrant, OnboardingRejected,
                     OnboardingRequest, State)

log = logging.getLogger("core_os.onboarding")


class OnboardingPipeline:
    def __init__(self, request: OnboardingRequest, contract: ChannelContract, broker: SecretBroker,
                 domains: dns_check.DomainRegistry) -> None:
        self.request = request
        self._contract = contract
        self._broker = broker
        self._domains = domains
        self._steps = tuple(State(s) for s in contract.onboarding["pipeline"])
        self.state = State.INIT
        self.history: list[tuple[str, str]] = [(State.INIT.value, "created")]
        self.vault_refs: dict[str, str] = {}
        self.warmup_plan: tuple[warmup.WarmupDay, ...] = ()
        self.reason = ""

    def __repr__(self) -> str:
        return f"OnboardingPipeline(account={self.request.account_id}, state={self.state.value})"

    @property
    def completed(self) -> bool:
        return self.state is self._steps[-1] and self.state is not State.INIT

    def _move(self, expected: State, note: str) -> None:
        nxt = self._steps[self._steps.index(expected) + 1]
        self.state = nxt
        self.history.append((nxt.value, note))
        log.info("onboarding %s -> %s", self.request.account_id, nxt.value)

    def _reject(self, reason: str) -> OnboardingRejected:
        if self.state is not State.REJECTED_FAIL_CLOSED:
            self.state, self.reason = State.REJECTED_FAIL_CLOSED, reason
            self.history.append((self.state.value, reason))
            self._domains.release(self.request.sending_domain, self.request.workspace_id)
            log.warning("onboarding %s rejected: %s", self.request.account_id, reason)
        return OnboardingRejected(reason)

    def _step(self, expected: State, fn, note: str) -> None:
        if self.state is not expected or expected not in self._steps[:-1]:
            raise self._reject(f"out-of-order step: {expected.value} while in {self.state.value}")
        try:
            problems = fn()
        except OnboardingRejected:
            raise
        except Exception as exc:  # noqa: BLE001 - any doubt = reject, never continue
            raise self._reject(f"{expected.value} error: {type(exc).__name__}") from None
        if problems:
            raise self._reject(f"{expected.value}: " + "; ".join(problems))
        self._move(expected, note)

    # INIT -> next
    def begin(self) -> None:
        def check() -> list[str]:
            r, problems = self.request, []
            if not r.owner_authorized:
                problems.append("account is not owner-authorized")
            if r.channel != self._contract.name or not self._contract.enabled:
                problems.append("channel contract does not match or is disabled")
            if r.provider not in self._contract.connector["providers"]:
                problems.append("provider not allowed by connector.yaml")
            if self._contract.lane == "mail" and r.provider not in WORKSPACE_PROVIDERS:
                problems.append("mail lane needs a Google Workspace or Zoho Admin account")
            if not all(SAFE_ID.match(x or "") for x in (r.workspace_id, r.account_id, r.branch)):
                problems.append("workspace, account or branch id is not valid")
            return problems
        self._step(State.INIT, check, "request validated")

    # DNS_DELIVERABILITY_CHECK -> HITL_OAUTH_APPROVAL
    def check_dns(self, probe: dns_check.DnsProbe) -> None:
        r = self.request

        def check() -> list[str]:
            problems = dns_check.check_isolation(r.sending_domain, r.primary_domain)
            if problems:
                return problems
            problems = dns_check.check_records(probe.lookup(r.sending_domain), r.verification_token, r.spf_include)
            if not problems and not self._domains.claim(r.sending_domain, r.workspace_id):
                problems.append("sending domain already belongs to another workspace")
            return problems
        self._step(State.DNS_DELIVERABILITY_CHECK, check, "dns deliverability and isolation passed")

    # HITL_OAUTH_APPROVAL -> SECRET_BROKER_VAULT (seal happens inside the approved step)
    def approve(self, approval: HumanApproval, grant: OAuthGrant) -> None:
        r = self.request

        def check() -> list[str]:
            problems = []
            if not (approval.approved and approval.approver_id and approval.ticket_ref):
                problems.append("no human approval")
            if grant.provider != r.provider:
                problems.append("grant provider differs from the request")
            if not grant.scopes or not set(grant.scopes) <= set(self._contract.connector["scopes"]):
                problems.append("grant scopes are outside connector.yaml")
            if not grant.access_token:
                problems.append("grant has no access token")
            if not problems:
                self.vault_refs = {k: self._broker.seal(r.branch, r.account_id, v)
                                   for k, v in grant.secrets().items()}
            return problems
        self._step(State.HITL_OAUTH_APPROVAL, check, f"approved by {approval.approver_id[:40]}; secrets vaulted")

    # SECRET_BROKER_VAULT -> WARMUP_14D_ENROLLED
    def enroll_warmup(self, start: date) -> None:
        def check() -> list[str]:
            if not self.vault_refs:
                return ["no vaulted credentials"]
            self.warmup_plan = warmup.schedule(start)
            return []
        self._step(State.SECRET_BROKER_VAULT, check, f"warm-up 14d from {start.isoformat()}")

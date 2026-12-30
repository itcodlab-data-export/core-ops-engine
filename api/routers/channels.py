"""GET /channels and POST /onboarding/start."""
from __future__ import annotations

from fastapi import APIRouter

from ..deps import Operator, Reader, Services, intent
from ..errors import ServiceUnavailable, guarded, need
from ..schemas import ChannelsResponse, OnboardingRequest, OnboardingResponse

router = APIRouter()


@router.get("/channels", response_model=ChannelsResponse)
def channels(services: Services, _: Reader) -> ChannelsResponse:
    policy = need(services.gate_policy)
    state = guarded(need(services.channels).read)
    return ChannelsResponse(channels=state.channels, adapters=state.adapters,
                            warmup_tiers=guarded(policy.warmup_tiers), cooldown_tiers=guarded(policy.cooldown_tiers))


@router.post("/onboarding/start", response_model=OnboardingResponse, status_code=202)
def start_onboarding(body: OnboardingRequest, services: Services, who: Operator) -> OnboardingResponse:
    """Starts the official connect flow for an account its owner authorized. Creates no accounts."""
    asked = intent(who, "ONBOARDING_START", body.account_ref, body.reason)
    result = guarded(need(services.channels).start_onboarding, body.channel, body.account_ref, asked)
    if (result.channel, result.account_ref) != (body.channel, body.account_ref):
        raise ServiceUnavailable("RECORD_MISMATCH")
    if result.audit.action != asked.action or result.audit.target != asked.target:
        raise ServiceUnavailable("AUDIT_MISMATCH")  # a replay keeps the first caller's actor and reason
    return result

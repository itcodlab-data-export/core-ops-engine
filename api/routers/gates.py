"""GET /gates and POST /channels/{channel}/pause."""
from __future__ import annotations

from fastapi import APIRouter

from ..deps import Operator, Reader, Services, checked, intent
from ..errors import guarded, need
from ..models.base import ChannelName
from ..schemas import CD_IDS, ChannelPauseRequest, ChannelPauseResponse, DeliverabilityCheck, GatesResponse

router = APIRouter()


@router.get("/gates", response_model=GatesResponse)
def gates(services: Services, _: Reader) -> GatesResponse:
    policy = guarded(need(services.gate_policy).policy)
    state = guarded(need(services.gate_state).read)
    found = {c.check_id: c for c in state.deliverability}
    checks = tuple(found.get(i) or DeliverabilityCheck(check_id=i, status="UNKNOWN") for i in CD_IDS)
    return GatesResponse(gates=policy.gates, rate_limits=policy.rate_limits, safety_guard=policy.safety_guard,
                         deliverability=checks, rollout=state.rollout, channels=state.channels)


@router.post("/channels/{channel}/pause", response_model=ChannelPauseResponse)
def pause(channel: ChannelName, body: ChannelPauseRequest, services: Services, who: Operator) -> ChannelPauseResponse:
    paused = body.action == "PAUSE"
    asked = intent(who, f"CHANNEL_{body.action}", channel, body.reason)
    audit = checked(guarded(need(services.gate_state).set_paused, channel, paused, asked), asked)
    return ChannelPauseResponse(channel=channel, paused=paused, audit=audit)

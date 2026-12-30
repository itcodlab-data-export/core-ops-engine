"""GET /overview and POST /kill-switch."""
from __future__ import annotations

from fastapi import APIRouter

from core_os import cu_guard
from core_os.eac import DEFAULT_MAX_LAG_MS

from ..deps import Admin, Reader, Services, checked, intent
from ..errors import ControlError, guarded, need
from ..schemas import (EacStatus, KillSwitchRequest, KillSwitchResponse, KillSwitchStatus, KvStatus, NeonStatus,
                       OverviewResponse)

router = APIRouter()


@router.get("/overview", response_model=OverviewResponse)
def overview(services: Services, _: Reader) -> OverviewResponse:
    r = guarded(need(services.overview).read)
    cu = cu_guard.evaluate(r.neon_used_cu_hours, 0, r.neon_budget_cu_hours)  # unknown usage = HARD_STOP
    known = r.neon_used_cu_hours is not None and r.neon_used_cu_hours >= 0 and r.neon_budget_cu_hours > 0
    engaged = r.kill_switch_engaged
    lag = r.eac_watermark_lag_ms
    return OverviewResponse(
        kill_switch=KillSwitchStatus(state="UNKNOWN" if engaged is None else "ON" if engaged else "OFF",
                                     engaged=engaged is not False, changed_at=r.kill_switch_changed_at),
        neon=NeonStatus(used_cu_hours=r.neon_used_cu_hours, budget_cu_hours=r.neon_budget_cu_hours,
                        cu_percent=round(cu.ratio * 100, 2) if known else None, tier=cu.level),
        eac=EacStatus(watermark_lag_ms=lag, max_lag_ms=DEFAULT_MAX_LAG_MS,
                      stale=lag is None or lag > DEFAULT_MAX_LAG_MS, daily_quota_percent=r.eac_daily_quota_percent),
        gateway=r.gateway, channels=r.channels, kv_cache=KvStatus(status=r.kv_cache), generated_at=services.clock())


@router.post("/kill-switch", response_model=KillSwitchResponse)
def kill_switch(body: KillSwitchRequest, services: Services, who: Admin) -> KillSwitchResponse:
    asked = intent(who, "KILL_SWITCH_ON" if body.engaged else "KILL_SWITCH_OFF", "global", body.reason)
    audit = checked(guarded(need(services.kill_switch).set, body.engaged, asked), asked)
    # The state is stored by now. A failed push is reported, not hidden: ON still reaches EAC on the
    # next outbox run, and until then a stale watermark HOLDs. After OFF, EAC simply stays closed.
    try:
        pushed = guarded(need(services.sync_push).push) is True
    except ControlError:
        pushed = False
    return KillSwitchResponse(engaged=body.engaged, sync="PUSHED" if pushed else "PENDING_RETRY", audit=audit)

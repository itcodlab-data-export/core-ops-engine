"""GET /ops."""
from __future__ import annotations

from fastapi import APIRouter

from ..deps import Reader, Services
from ..errors import guarded, need
from ..schemas import OpsResponse

router = APIRouter()


@router.get("/ops", response_model=OpsResponse)
def ops(services: Services, _: Reader) -> OpsResponse:
    return guarded(need(services.ops).read)

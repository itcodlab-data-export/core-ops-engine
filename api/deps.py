"""Shared router helpers: services lookup and audit checks."""
from __future__ import annotations

import logging
from typing import Annotated

from fastapi import Depends, Request

from .auth import ADMIN_ONLY, OPERATE, READ, Principal
from .errors import ServiceUnavailable
from .ports import ControlServices
from .schemas import AuditIntent, AuditRecord

log = logging.getLogger("core_os.api")


def _services(request: Request) -> ControlServices:
    return request.app.state.services


Services = Annotated[ControlServices, Depends(_services)]
Reader = Annotated[Principal, Depends(READ)]
Operator = Annotated[Principal, Depends(OPERATE)]
Admin = Annotated[Principal, Depends(ADMIN_ONLY)]


def intent(who: Principal, action: str, target: str, reason: str) -> AuditIntent:
    return AuditIntent(action=action, target=target, actor=who.actor, role=who.role, reason=reason)


def checked(record: AuditRecord, asked: AuditIntent) -> AuditRecord:
    """The stored audit row must say what was asked. A mismatch is never reported as success."""
    if not isinstance(record, AuditRecord) or any(
            getattr(record, name) != getattr(asked, name) for name in AuditIntent.model_fields):
        log.error("audit record mismatch for %s", asked.action)
        raise ServiceUnavailable("AUDIT_MISMATCH")
    return record

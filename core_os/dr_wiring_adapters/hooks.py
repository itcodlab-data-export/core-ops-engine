"""Find the policy modules, or say plainly that they are not there."""
from __future__ import annotations

from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Callable, Mapping

from ..errors import CoreOSError

CONNECTED, NOT_CONNECTED, BROKEN = "connected", "not_connected", "broken"
NAMES = ("mode_selector", "break_glass_audit", "digest_builder", "manifest_builder")


class NotConnectedError(CoreOSError):
    """A step needs a module, a client or R2, and it is not there. Nothing was done."""


def _mode_selector() -> Any:
    from ..dr_policy_engine import mode_selector
    return mode_selector


def _break_glass_audit() -> Any:
    from ..dr_policy_engine import break_glass_audit
    return break_glass_audit


def _digest_builder() -> Any:
    from ..health_reconciler import digest_builder
    return digest_builder


def _manifest_builder() -> Any:
    from ..artifact_manifest import manifest_builder
    return manifest_builder


LOADERS: Mapping[str, Callable[[], Any]] = MappingProxyType(dict(zip(
    NAMES, (_mode_selector, _break_glass_audit, _digest_builder, _manifest_builder))))


@dataclass(frozen=True)
class Hooks:
    modules: Mapping[str, Any] = field(default_factory=dict, repr=False)
    status: Mapping[str, str] = field(default_factory=dict)

    def need(self, name: str) -> Any:
        if self.status.get(name) != CONNECTED or self.modules.get(name) is None:
            raise NotConnectedError(f"{name}: {self.status.get(name, NOT_CONNECTED)}")
        return self.modules[name]


def connect(overrides: Mapping[str, Any] | None = None,
            loaders: Mapping[str, Callable[[], Any]] = LOADERS) -> Hooks:
    """Load every hook. `overrides` injects one; None there switches it off."""
    overrides = overrides or {}
    unknown = set(overrides) - set(NAMES)
    if unknown:
        raise ValueError(f"unknown hook: {min(unknown)}")
    modules, status = {}, {}
    for name in NAMES:
        try:
            module = overrides[name] if name in overrides else loaders[name]()
            modules[name], status[name] = module, NOT_CONNECTED if module is None else CONNECTED
        except ImportError:
            modules[name], status[name] = None, NOT_CONNECTED
        except Exception:  # present but failing is a different problem from absent; both refuse work
            modules[name], status[name] = None, BROKEN
    return Hooks(MappingProxyType(modules), MappingProxyType(status))

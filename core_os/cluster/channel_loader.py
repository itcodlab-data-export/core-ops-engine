"""CORE-020 Part A: declarative 3-YAML channel plug-in loader (fail closed).

Every directory under channels/ is one channel and must hold policy.yaml, connector.yaml and
onboarding.yaml. A channel whose files are missing, unreadable, outside the YAML subset or
against the schema is FROZEN: it is kept in the registry with a sanitized reason and every
use raises ChannelContractFrozenError. One bad channel never blocks the valid ones.
"""
from __future__ import annotations

import hashlib
import json
import logging
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Mapping

from . import channel_schema as schema
from .errors import ChannelContractFrozenError, ChannelDisabledError, YamlLiteError, sanitize
from .yaml_lite import loads

CHANNELS_DIR = Path(__file__).resolve().parent.parent.parent / "channels"
TEMPLATE = "_plugin_template"
log = logging.getLogger("core_os.cluster.channels")


def _freeze(value):
    if isinstance(value, dict):
        return MappingProxyType({k: _freeze(v) for k, v in value.items()})
    if isinstance(value, list):
        return tuple(_freeze(v) for v in value)
    return value


@dataclass(frozen=True)
class ChannelContract:
    name: str
    policy: Mapping
    connector: Mapping
    onboarding: Mapping
    digest: str

    @property
    def enabled(self) -> bool:
        return bool(self.policy["enabled"]) and self.name != TEMPLATE

    @property
    def lane(self) -> str:
        return self.policy["lane"]


@dataclass
class ChannelRegistry:
    contracts: dict[str, ChannelContract] = field(default_factory=dict)
    frozen: dict[str, str] = field(default_factory=dict)

    def require(self, name: str) -> ChannelContract:
        """The only way to use a channel. Frozen, unknown or disabled = refuse."""
        if name in self.frozen:
            raise ChannelContractFrozenError(name, self.frozen[name])
        contract = self.contracts.get(name)
        if contract is None:
            raise ChannelContractFrozenError(name, "not registered")
        if not contract.enabled:
            raise ChannelDisabledError(name, "enabled is false")
        return contract

    def freeze(self, name: str, reason: str) -> None:
        """Freeze at run time (e.g. contract mismatch found later). Only a reload by a person clears it."""
        self.frozen[name] = sanitize(reason)
        self.contracts.pop(name, None)
        log.warning("channel frozen: %s (%s)", sanitize(name, 64), self.frozen[name])

    @property
    def active(self) -> list[str]:
        return sorted(n for n, c in self.contracts.items() if c.enabled)


def _read(path: Path) -> dict:
    try:
        return loads(path.read_text(encoding="utf-8"))
    except UnicodeDecodeError:
        raise YamlLiteError(0, "not UTF-8 text") from None


def load_channel(directory: Path) -> ChannelContract:
    """Load and validate one channel directory or raise ChannelContractFrozenError."""
    name = directory.name
    docs, problems = {}, []
    for file in schema.FILES:
        path = directory / file
        if not path.is_file():
            problems.append(f"{file}: missing file")
            continue
        try:
            docs[file] = _read(path)
        except YamlLiteError as exc:
            problems.append(f"{file}: {exc}")
            continue
        problems += schema.validate(file, docs[file], name)
    if not problems:
        problems += schema.cross_check(*(docs[f] for f in schema.FILES))
    if problems:
        raise ChannelContractFrozenError(name, "; ".join(problems[:5]))
    canon = json.dumps([docs[f] for f in schema.FILES], sort_keys=True, separators=(",", ":"))
    return ChannelContract(name, *(_freeze(docs[f]) for f in schema.FILES),
                           digest=hashlib.sha256(canon.encode()).hexdigest())


def load_all(root: Path = CHANNELS_DIR) -> ChannelRegistry:
    """Load every channel directory. Invalid channels are frozen, never silently dropped."""
    registry = ChannelRegistry()
    if not root.is_dir():
        return registry
    for directory in sorted(p for p in root.iterdir() if p.is_dir() and not p.name.startswith(".")):
        try:
            registry.contracts[directory.name] = load_channel(directory)
        except ChannelContractFrozenError as exc:
            registry.freeze(directory.name, exc.reason)
    return registry

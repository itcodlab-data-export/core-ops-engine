"""Pre-launch readiness check: `python -m core_os.wiring.preflight_check`.

Checks env completeness, key separation, Neon pool policy, the Rs 0/month ceiling and
health probes (injectable; defaults: Neon SELECT 1 and an EAC bad-request round trip).
Exit 0 only when every check passes and at least one probe ran; anything else exits 1.
Output names checks and variables only, never values.
"""
from __future__ import annotations

import os
import sys
from dataclasses import dataclass
from typing import Callable, Mapping, Sequence

from ..webhooks.dispatcher_dlq import InMemoryDLQ
from ..webhooks.hmac_signer import InMemoryNonceStore
from .config_loader import MissingConfigError, check_key_separation, load_settings
from .network_bindings import NeonPoolPolicy
from .runtime_factory import Runtime, UnboundTransport, build_runtime

BUDGET_ENV = "CORE_OS_MONTHLY_BUDGET_INR"
MAX_ADAPTERS = 10
Probe = Callable[[Runtime], bool]


@dataclass(frozen=True)
class CheckResult:
    name: str
    ok: bool
    detail: str = ""


def probe_neon(rt: Runtime) -> bool:
    with rt.db.session() as conn:
        return conn.execute("SELECT 1 AS ok").fetchone()["ok"] == 1


def probe_eac(rt: Runtime) -> bool:
    answer = rt.eac.revalidate({})  # an empty request must be refused as BAD_REQUEST
    return answer.get("verdict") == "DENY" and answer.get("reason") == "BAD_REQUEST"


DEFAULT_PROBES: Mapping[str, Probe] = {"neon_select_1": probe_neon, "eac_bad_request": probe_eac}


def _cost_ceiling(env: Mapping[str, str], rt: Runtime) -> CheckResult:
    budget = (env.get(BUDGET_ENV) or "0").strip()
    if budget != "0":
        return CheckResult("zero_cost_ceiling", False, f"{BUDGET_ENV} must be 0")
    if len(rt.adapters) > MAX_ADAPTERS:
        return CheckResult("zero_cost_ceiling", False, f"more than {MAX_ADAPTERS} adapter endpoints")
    if rt.pool_policy.min_size != 0 or rt.pool_policy.idle_poll:
        return CheckResult("zero_cost_ceiling", False, "pool keeps Neon awake")
    return CheckResult("zero_cost_ceiling", True)


def run_preflight(env: Mapping[str, str] | None = None, *, probes: Mapping[str, Probe] | None = None,
                  pool_policy: NeonPoolPolicy | None = None, **factory_kw) -> list[CheckResult]:
    env = os.environ if env is None else env
    try:
        settings = load_settings(env, check_separation=False)
    except MissingConfigError as exc:
        return [CheckResult("env_complete", False, str(exc))]
    results = [CheckResult("env_complete", True)]
    try:
        check_key_separation(settings)
    except MissingConfigError as exc:
        return results + [CheckResult("key_separation", False, str(exc))]
    results.append(CheckResult("key_separation", True))
    try:
        rt = build_runtime(settings, transport=UnboundTransport(), dlq=InMemoryDLQ(),
                           nonces=InMemoryNonceStore(), pool_policy=pool_policy, **factory_kw)
    except Exception as exc:  # noqa: BLE001 - report the type only, never the message
        return results + [CheckResult("runtime_build", False, type(exc).__name__)]
    results += [CheckResult("runtime_build", True), _cost_ceiling(env, rt)]
    chosen = DEFAULT_PROBES if probes is None else probes
    if not chosen:
        return results + [CheckResult("probes", False, "no health probe configured")]
    for name, probe in chosen.items():
        try:
            ok = probe(rt) is True
            results.append(CheckResult(f"probe:{name}", ok, "" if ok else "unhealthy"))
        except Exception as exc:  # noqa: BLE001
            results.append(CheckResult(f"probe:{name}", False, type(exc).__name__))
    return results


def passed(results: Sequence[CheckResult]) -> bool:
    return bool(results) and all(r.ok for r in results) and any(r.name.startswith("probe:") for r in results)


def main(argv: Sequence[str] | None = None, *, env: Mapping[str, str] | None = None,
         probes: Mapping[str, Probe] | None = None, out=None, **factory_kw) -> int:
    out = out or sys.stdout
    results = run_preflight(env, probes=probes, **factory_kw)
    for r in results:
        out.write(f"{'PASS' if r.ok else 'FAIL'} {r.name}{': ' + r.detail if r.detail else ''}\n")
    ok = passed(results)
    out.write(f"PREFLIGHT: {'PASS' if ok else 'FAIL'}\n")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

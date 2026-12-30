"""python -m core_os.ops_cli: read the control plane and act on it without a browser.

Exit codes: 0 done, 1 refused or failed, 2 wrong usage, 3 not configured. Results are JSON on stdout, errors are
one code on stderr. The review token is read from CONTROL_REVIEW_TOKEN, because arguments show up in process lists.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence, TextIO

from .wire import CliError, Target, Wire, call, default_wire, target_from_env

REVIEW_TOKEN_ENV = "CONTROL_REVIEW_TOKEN"
EVIDENCE = {"confirm": ("CONFIRM", "SENT"), "abort": ("SAFE_ABORT", "NOT_SENT")}
TICKET_ACTIONS = {"request-token": "REQUEST_TOKEN", "approve": "APPROVE", "abort": "ABORT_RELEASE_LOCKS"}
FEEDS = ("channel-validation", "strikes", "gate-matrix", "rate-limits", "watchdog", "suppression")


def _ref(text: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9:_.\-]{0,127}", text):
        raise argparse.ArgumentTypeError("must be a plain reference (letters, digits, : _ . -)")
    return text


def _key(text: str) -> str:
    if not re.fullmatch(r"ik_[0-9a-f]{64}", text):
        raise argparse.ArgumentTypeError("must look like ik_ and 64 hex digits")
    return text


def _reason(text: str) -> str:
    if not 3 <= len(text.strip()) <= 500:
        raise argparse.ArgumentTypeError("must have 3 to 500 characters")
    return text.strip()


def parser() -> argparse.ArgumentParser:
    top = argparse.ArgumentParser(prog="python -m core_os.ops_cli", description=(__doc__ or "").split("\n")[0])
    sub = top.add_subparsers(dest="command", required=True)
    sub.add_parser("overview", help="kill switch, compute, sync, gateway")
    sub.add_parser("extended-status", help="which services are wired, and the six read feeds")
    kill = sub.add_parser("kill-switch", help="stop or allow all sending")
    kill.add_argument("state", choices=("on", "off"))
    channels = sub.add_parser("channels", help="pause or resume one channel")
    channels.add_argument("action", choices=("pause", "resume"))
    channels.add_argument("channel", type=_ref)
    rec = sub.add_parser("reconcile", help="settle an unknown send the way the provider's check answered")
    rec.add_argument("action", choices=tuple(EVIDENCE))
    rec.add_argument("job_id", type=_ref)
    rec.add_argument("--idempotency-key", type=_key, required=True)
    for p in (kill, channels, rec):
        p.add_argument("--reason", type=_reason, required=True)
    tickets = sub.add_parser("approvals", help="act on a human approval ticket").add_subparsers(dest="sub", required=True)
    act = tickets.add_parser("action")
    act.add_argument("ticket_id", type=_ref)
    act.add_argument("action", choices=tuple(TICKET_ACTIONS))
    act.add_argument("--reason", type=_reason)
    doctor = sub.add_parser("doctor", help="check that API, feeds and dashboard still agree on every field")
    doctor.add_argument("--openapi", type=Path, help="read the core API schema from a file instead of the api package")
    doctor.add_argument("--dashboard-contract", type=Path, help="path of the dashboard's contract.ts")
    return top


def _reconcile(wire: Wire, a: argparse.Namespace) -> Any:
    """Refuses before sending when the queue disagrees. The API checks the same things again."""
    action, evidence = EVIDENCE[a.action]
    item = next((q for q in call(wire, "GET", "/reconciliation?limit=200").get("queue", ())
                 if isinstance(q, dict) and q.get("job_id") == a.job_id), None)
    if item is not None:  # not listed: maybe settled already, and then the API answers with the stored result
        if item.get("idempotency_key") != a.idempotency_key:
            raise CliError("IDEMPOTENCY_KEY_MISMATCH")
        if item.get("provider_check") != evidence:
            known = item.get("provider_check") in ("SENT", "NOT_SENT")
            raise CliError("PROVIDER_CHECK_DISAGREES" if known else "PROVIDER_CHECK_REQUIRED")
    return call(wire, "POST", f"/reconciliation/{a.job_id}/resolve",
                {"action": action, "idempotency_key": a.idempotency_key, "reason": a.reason})


def _ticket(wire: Wire, a: argparse.Namespace, env: Mapping[str, str]) -> Any:
    body: dict[str, Any] = {"action": TICKET_ACTIONS[a.action]}
    if a.action == "approve":
        token = env.get(REVIEW_TOKEN_ENV, "")
        if len(token) < 16:
            raise CliError("CONTROL_REVIEW_TOKEN_MISSING", 3)
        body["review_token"] = token
    if a.reason:
        body["reason"] = a.reason
    return call(wire, "POST", f"/approvals/{a.ticket_id}/action", body)


def _extended(wire: Wire) -> Any:
    status = call(wire, "GET", "/extended/status")
    return {**status, "feeds": {f: call(wire, "GET", f"/extended/{f}") for f in FEEDS}}


def _run(wire: Wire, a: argparse.Namespace, env: Mapping[str, str]) -> Any:
    if a.command == "overview":
        return call(wire, "GET", "/overview")
    if a.command == "extended-status":
        return _extended(wire)
    if a.command == "kill-switch":
        want = a.state == "on"
        done = call(wire, "POST", "/kill-switch", {"engaged": want, "reason": a.reason})
        if done.get("engaged") is not want:
            raise CliError("KILL_SWITCH_NOT_APPLIED")
        if done.get("sync") != "PUSHED":  # stored, but the executor has not confirmed it yet
            raise CliError("KILL_SWITCH_SAVED_NOT_PUSHED")
        return done
    if a.command == "channels":
        done = call(wire, "POST", f"/channels/{a.channel}/pause", {"action": a.action.upper(), "reason": a.reason})
        if done.get("paused") is not (a.action == "pause"):
            raise CliError("CHANNEL_CHANGE_NOT_APPLIED")
        return done
    return _reconcile(wire, a) if a.command == "reconcile" else _ticket(wire, a, env)


def main(argv: Sequence[str] | None = None, *, env: Mapping[str, str] | None = None,
         connect: Callable[[Target], Wire] = default_wire, out: TextIO | None = None, err: TextIO | None = None) -> int:
    out, err = out or sys.stdout, err or sys.stderr
    a = parser().parse_args(argv)
    source = os.environ if env is None else env
    try:
        if a.command == "doctor":
            from .contract_doctor import diagnose  # needs FastAPI; the other commands do not
            result = diagnose(openapi_file=a.openapi, contract_file=a.dashboard_contract)
        else:
            result = _run(connect(target_from_env(source)), a, source)
    except CliError as exc:
        print(f"error: {exc.code}", file=err)
        return exc.exit_code
    print(json.dumps(result, indent=2, sort_keys=True), file=out)
    return 1 if result.get("result") == "FAIL" else 0

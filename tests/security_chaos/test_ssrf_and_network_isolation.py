"""Network reach of core_os, and secrets in logs, reprs and tracebacks."""
from __future__ import annotations

import ast
import base64
import traceback
from pathlib import Path

import psycopg
import pytest

from core_os import eac as eac_mod
from core_os import secret_broker as sb
from core_os.db import Database
from core_os.eac import HttpEACClient, verdict_of
from core_os.errors import EACUnavailable, SecretBrokerError

from . import contracts, payloads

NETWORK = {"socket", "ssl", "http", "urllib", "urllib3", "requests", "httpx", "aiohttp", "smtplib", "imaplib", "ftplib",
           "telnetlib", "websockets", "asyncio", "subprocess", "ctypes"}
TOKEN = "chaos-revalidate-token-0001"
SYNC_TOKEN = "chaos-sync-token-0001"


def client(base: str) -> HttpEACClient:
    return HttpEACClient(base, SYNC_TOKEN, TOKEN, timeout_s=2)


def test_only_the_eac_client_can_reach_the_network():
    """main has no fetcher and no user-supplied URL, so this is its SSRF boundary."""
    users, opens = set(), set()
    for path in sorted(Path(eac_mod.__file__).parent.rglob("*.py")):
        for n in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            names = [a.name for a in n.names] if isinstance(n, ast.Import) else [n.module or ""] if isinstance(n, ast.ImportFrom) and not n.level else []
            users |= {path.name for m in names if m.split(".")[0] in NETWORK}
            if isinstance(n, ast.Attribute) and n.attr in ("urlopen", "Request", "build_opener"):
                opens.add((path.name, n.attr))
    assert users == {"eac.py"} and opens == {("eac.py", "Request"), ("eac.py", "build_opener")}


@pytest.mark.parametrize("answer", [None, [], "ALLOW", {"verdict": "allow"}, {"verdict": ["ALLOW"]}, {"verdict": True}, {"ok": True}])
def test_a_spoofed_answer_is_never_an_allow(answer):
    try:
        verdict = verdict_of(answer)[0]
    except TypeError:  # unhashable verdict: no decision, so no send
        verdict = "HOLD"
    assert verdict == "HOLD"


@pytest.mark.parametrize("url", ["http://127.0.0.1:1", "https://127.0.0.1:1", "file:///etc/hostname"])
def test_unreachable_or_odd_targets_fail_closed_without_showing_the_token(url):
    with pytest.raises(EACUnavailable) as err:
        client(url).revalidate({"job_id": "j"})
    text = "".join(traceback.format_exception(err.value)) + repr(client("http://127.0.0.1:1"))
    assert TOKEN not in text and SYNC_TOKEN not in text


def test_database_errors_and_repr_hide_the_password():
    db = Database("postgresql://svc:chaos-db-pass-0001@127.0.0.1:1/x", connect_timeout=1)
    with pytest.raises(psycopg.OperationalError) as err:
        with db.session():
            pass
    assert "chaos-db-pass-0001" not in "".join(traceback.format_exception(err.value)) + repr(db) + str(db)


def test_broker_errors_hide_keys_and_plaintext():
    raw = base64.b64encode(b"R" * 32).decode()
    ring = sb.KeyRing.from_env({"ROOT_MASTER_KEY_V1": raw})
    broker = sb.SecretBroker(ring)
    env = broker.seal("b1", "acct", "chaos-plain-0001")
    shown = [repr(ring), repr(broker), repr(sb.BackupCipher(b"B" * 32, ring))]
    calls = (lambda: sb.decrypt(ring, "b2", "acct", env), lambda: sb.decrypt(ring, "b1", "acct", env[:-6] + "AAAA=="),
             lambda: broker.redeem("lease_unknown"), lambda: sb.KeyRing.from_env({"ROOT_MASTER_KEY_V1": raw[:-8]}))
    for call in calls:
        with pytest.raises(SecretBrokerError) as err:
            call()
        shown.append("".join(traceback.format_exception(err.value)))
    text = "\n".join(shown)
    assert "chaos-plain-0001" not in text and raw[:-8] not in text


@pytest.mark.parametrize("line,secret", [
    ("authorization: Bearer abcdefghij0123456789", "abcdefghij0123456789"),
    ("dsn postgres" + "ql://svc:chaos-pw-1@db.example/x", "chaos-pw-1"),  # split: the repo scanners flag whole DSNs
    ("token lease_ABCDEFGHIJKLMNOPQRSTUVWX", "lease_ABCDEFGHIJKLMNOPQRSTUVWX"),
])
def test_known_secret_shapes_are_redacted_without_registration(line, secret):
    assert secret not in sb.redact(line)


# ---------------- closed gaps, now enforced (details in test_eac_transport_lock.py) ----------------
def test_eac_client_never_sends_its_token_to_a_redirect_target():
    contracts.redirects_do_not_leak(lambda base: client(base).revalidate({"job_id": "j"}), TOKEN)


def test_eac_client_accepts_only_public_https_addresses():
    contracts.urls_are_guarded(client, needs_dns=False)


# ---------------- known gap ----------------
def test_gap_secrets_in_tracebacks_are_not_redacted():
    """RedactingFilter cleans the message but not exc_info, so log.exception() prints the secret."""
    broker = sb.SecretBroker(sb.KeyRing({1: b"r" * 32}))
    broker.seal("b", "a", "chaos-traceback-0001")
    with contracts.known_gap("RedactingFilter covers tracebacks"):
        contracts.logs_hide(sb.RedactingFilter(), "chaos-traceback-0001")


def test_payload_lists_are_consistent():
    assert not set(payloads.BLOCKED_URLS) & set(payloads.ALLOWED_URLS)

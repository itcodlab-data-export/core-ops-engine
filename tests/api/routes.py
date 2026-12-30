"""Every control route with a valid body, shared by the auth and failure tests."""
from .fakes import KEY

READS = ["/overview", "/gates", "/reconciliation", "/approvals", "/channels", "/ops"]
WRITES = [
    ("/kill-switch", {"engaged": True, "reason": "drill"}),
    ("/channels/mail/pause", {"action": "PAUSE", "reason": "bounce spike"}),
    ("/reconciliation/job-1/resolve", {"action": "CONFIRM", "idempotency_key": KEY}),
    ("/approvals/hitl_1/action", {"action": "REQUEST_TOKEN"}),
    ("/onboarding/start", {"channel": "mail", "account_ref": "acct-2", "owner_authorized": True}),
]
ALL = [("GET", p, None) for p in READS] + [("POST", p, b) for p, b in WRITES]

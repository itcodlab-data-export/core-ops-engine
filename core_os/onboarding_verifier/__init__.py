"""D4-ULTRA onboarding verifier: read-only checks of onboarding transitions, DNS readiness and the
14-day warm-up, plus deterministic quarantine directives. Nothing here writes channel state."""
from .quarantine_hooks import Directive, VerificationEvent, evaluate
from .state_verifier import DnsRecords, verify_dns, verify_readiness, verify_transitions, verify_warmup

__all__ = ["Directive", "VerificationEvent", "evaluate", "DnsRecords", "verify_dns", "verify_readiness",
           "verify_transitions", "verify_warmup"]

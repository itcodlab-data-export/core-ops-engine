"""CORE-022: authorized account onboarding (owned / authorized workspace accounts only).

- models: states, request, human approval, OAuth grant (secret fields repr=False)
- dns_check: SPF / DKIM / DMARC / MX / ownership TXT + domain isolation (injected DNS probe)
- pipeline: fail-closed state machine, secrets sealed by core_os.secret_broker
- warmup: 14-day volume ramp taken from the shield's pinned WARMUP_RAMP
"""

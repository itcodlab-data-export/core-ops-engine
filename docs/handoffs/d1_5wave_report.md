# D1-5WAVE handoff report

- Branch: `feat/d1-5wave-hardening-warmup-spintax-linter` (from `main` d2da45d)
- Code commit: `e0ebde1` (this report is committed on top of it)
- Paths touched: `core_os/spam_linter/`, `core_os/hardening_gates/`, `tests/d1_5wave_hardening/`, this file. Nothing else.

## Deliverables
- Wave 1, `spam_linter/copy_linter.py`: subject 2 to 4 words; rejects emoji, `!`, ALL-CAPS shouting, synthetic `Re:`/`Fwd:`, multi-line. Body 40 to 85 words; on the first email rejects links, images, tracking pixels and HTML. Placeholder guard fails closed on empty, None, N/A, null, whitespace and unresolved `{...}` style tokens.
- Wave 2, `spam_linter/footer_builder.py`: one static, non-rotating plain-text opt-out line (reply "no thanks"). Zero links, zero tracking. Rejects missing or invalid postal metadata and leaked PII or secrets.
- Wave 3, `hardening_gates/`: pre-shift audit (CLAUDE.md domain-cleanup readiness, zero secrets and PII, path-boundary compliance; CLI exit 0 READY / 1 BLOCKED). Bounded retry with deterministic max attempts and capped jittered backoff, non-retriable short-circuit, redacted error payloads, and a replay-safe, bounded DLQ keyed by event id.
- Wave 4, `tests/d1_5wave_hardening/`: unit, boundary, tamper and negative tests for every rule, plus scope-guard tests asserting no spam-word list, spintax resolver or warm-up ring modules exist. RFC 2606 fixtures only.

## Left out (refused, non-evasion)
Warm-up engine v2 / peer-reply inbox farming, spintax resolvers, spam-word dictionaries and rotating opt-out lines were not built; `warmup_engine_v2/` and `spintax_engine/` do not exist.

## Pre-shift audit on the real repo
BLOCKED, 2 findings, both outside this PR's paths: `CLAUDE.md:39` real domain (Master Shift item) and `tests/test_core006_secrets.py:107` an existing fake secret-shaped test fixture. All new files: 0 findings.

## Test counts (fresh, after final edits)
- `pytest tests/d1_5wave_hardening/ -q`: 268 passed, 0 failed, 0 skipped, 0 xfailed
- `pytest -q` (full): 519 passed, 0 failed, 0 skipped, 0 xfailed
- `tools/check_pr_rules.py`: OK (R1-R12)

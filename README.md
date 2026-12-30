# core-ops-engine

A generic, config-driven, fail-closed execution core: a fenced job queue, a single policy gate for every
outbound action, an external authorization coordinator (Cloudflare Worker + SQLite Durable Object),
a scoped HKDF secret broker and an inbound return loop. The repository ships no live configuration:
every endpoint, DSN, key and policy is supplied at runtime (see `core_os/config.py`), and the engine
refuses to start without them.

Start with CLAUDE.md, then STATE.md and ARCHITECTURE.md. Tests use synthetic data only.

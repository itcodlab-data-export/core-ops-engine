"""Production composition root: env-only settings, network bindings, runtime factory, preflight.

Nothing here opens a socket at import time. Real network clients are injected or created
lazily by the factory, so every test stays offline and deterministic.
"""

"""D3-ULTRA adaptive quota governor: Neon CU-hours + EAC request budget, 75 / 85 / 95 % guard.

The CU levels come from core_os.cu_guard (the PR #1 guard on main); this package adds the
EAC budget, burn-rate projection, hysteresis and fail-closed telemetry handling on top.
"""

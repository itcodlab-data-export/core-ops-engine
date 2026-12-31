"""Read-only patch plan for the Master Shift. Nothing in this package writes a file.

    python -m core_os.shift_manifest            the plan as JSON; exit 0 only when no step is blocked
    python -m core_os.shift_manifest --patch    the ready steps as one patch for `git apply`
"""

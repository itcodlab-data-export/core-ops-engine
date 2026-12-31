"""Stops sends while the kill switch is on, a channel is paused or the provider's evidence disagrees.

    upe = GuardedUPE(db, eac, source=SqlPauseSource(db), events=SqlEventSink(db), branch_policy=...)
"""
from .dispatch_guard_hook import GuardedUPE, PauseAwareEAC, UnguardedDispatchError, assert_guarded
from .event_sink import GuardEvent, SqlEventSink
from .pause_gate import PauseFacts, evaluate, reconciliation_allowed
from .pause_source import SqlPauseSource

__all__ = ["GuardEvent", "GuardedUPE", "PauseAwareEAC", "PauseFacts", "SqlEventSink", "SqlPauseSource",
           "UnguardedDispatchError", "assert_guarded", "evaluate", "reconciliation_allowed"]

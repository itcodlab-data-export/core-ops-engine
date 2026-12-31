"""Offline rehearsal engines: an X15 Sent-folder simulator and a multi-domain DNS drift matrix.

Both are deterministic and network-free, so operators and CI can replay reconciliation and drift
scenarios before anything touches a real mailbox or zone.
"""
from .dns_drift_matrix import DomainRecords, DriftMatrix, evaluate_matrix
from .x15_simulator import ABSENT, REQUIRED, SENT, SimulatedSentFolder, X15Rehearsal

__all__ = ["DomainRecords", "DriftMatrix", "evaluate_matrix", "ABSENT", "REQUIRED", "SENT",
           "SimulatedSentFolder", "X15Rehearsal"]

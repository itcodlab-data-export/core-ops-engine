"""CD-09 weekly DNS drift sentinel and CD-05 / CD-06 reputation gate for cold sending domains.

All DNS and reputation answers come from injected ports; nothing here opens a socket.
Critical drift or a degraded reputation pauses only the affected domain's mailboxes.
"""
from .blacklist_guard import BlacklistGuard, ReputationDecision
from .drift_detector import DriftReport, detect_drift
from .dns_snapshot import DnsSnapshot, MonitoredDomain, take_snapshot

__all__ = ["BlacklistGuard", "ReputationDecision", "DriftReport", "detect_drift", "DnsSnapshot",
           "MonitoredDomain", "take_snapshot"]

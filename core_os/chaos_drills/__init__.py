"""D3-ULTRA chaos drills: multi-region failover / split-brain rehearsal and migration guard.

Everything here is a rehearsal harness. Simulated parts (regions, witnesses, network
partitions, the fenced delivery ledger) live in this package only and never reach a
provider. The Postgres drills reuse the real execution core (mbc fencing, UPE, EAC).
"""

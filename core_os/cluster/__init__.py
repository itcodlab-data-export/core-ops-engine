"""CORE-020: Cloud Core Cluster.

- channel_loader / channel_schema / yaml_lite: declarative 3-YAML channel plug-ins (fail-closed freeze)
- core_rules (M): pinned ceilings joined with channel policy; channels may only tighten
- worker_brain (WB): internal task dispatcher; never an outbound action (only core_os/upe.py dispatches)
- research_manager (RM): research intake, PII refused, handed to WB
- dev_memory (DEV M): structured PR / CI ledger in dev_memory_events
"""

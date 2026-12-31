"""D4-ULTRA cluster contracts: WB / M / RM / DEV M report parity against the C2 and C4 envelopes,
and reproducible checksum manifests for handoff artifacts. Own contracts, no import of the
unmerged cluster package."""
from .handoff_indexer import Manifest, build_manifest, d4_ultra_paths, from_json, verify_manifest
from .parity_suite import ContractDrift, check_contracts, parity, to_c2, to_c4, verify_c4

__all__ = ["Manifest", "build_manifest", "d4_ultra_paths", "from_json", "verify_manifest", "ContractDrift",
           "check_contracts", "parity", "to_c2", "to_c4",
           "verify_c4"]

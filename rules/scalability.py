"""Rules for scalability and capacity planning: SG-007.

================================================================================
MILESTONE STATUS: MILESTONE 3 (Pending - Post-Milestone 2)
================================================================================
Implemented so far:
- Milestone 1 (100% complete): Parser & schema representation.
- Milestone 2 (~65-70% complete): Report contract, audit engine, SG-001, SG-002, SG-003.

WHAT HAS YET TO BE DONE IN MILESTONE 3:
1. SG-007 (Primary-key capacity advisory):
   - Map MySQL integer types to row capacities (TINYINT, SMALLINT, MEDIUMINT, INT, BIGINT).
   - Compare with user-provided projected row volumes.
   - Warn on small PK types (TINYINT/SMALLINT) without declaring INT inherently defective.
================================================================================
"""

from typing import List
from models.schema_model import AuditConfig, Finding, Schema


def check_primary_key_capacity(schema: Schema, config: AuditConfig) -> List[Finding]:
    """
    SG-007: Primary-key capacity advisory.
    TODO [Milestone 3]: Implement integer capacity boundaries and projected volume analysis.
    """
    return []

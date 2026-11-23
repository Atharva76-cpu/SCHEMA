"""Rules for data modeling and normalization heuristics: SG-008.

================================================================================
MILESTONE STATUS: MILESTONE 3 (Pending - Post-Milestone 2)
================================================================================
Implemented so far:
- Milestone 1 (100% complete): Parser & schema representation.
- Milestone 2 (~65-70% complete): Report contract, audit engine, SG-001, SG-002, SG-003.

WHAT HAS YET TO BE DONE IN MILESTONE 3:
1. SG-008 (Possible normalization smell):
   - Detect repeating numbered groups (e.g., phone_1, phone_2, phone_3) as 1NF smell.
   - Detect embedded entity attributes alongside foreign keys (e.g. customer_id alongside
     customer_name, customer_email) as 3NF smell.
   - Document heuristic nature: distinguish intentional historical snapshots from unnormalized designs.
================================================================================
"""

from typing import List
from models.schema_model import AuditConfig, Finding, Schema


def check_normalization_patterns(schema: Schema, config: AuditConfig) -> List[Finding]:
    """
    SG-008: Possible normalization smell.
    TODO [Milestone 3]: Implement repeating numbered column and embedded entity attribute heuristics.
    """
    return []

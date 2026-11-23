"""Rules for schema design and conventions: SG-005 and SG-006.

================================================================================
MILESTONE STATUS: MILESTONE 3 (Pending - Post-Milestone 2)
================================================================================
Implemented so far:
- Milestone 1 (100% complete): Parser & schema representation.
- Milestone 2 (~65-70% complete): Report contract, audit engine, SG-001, SG-002, SG-003.

WHAT HAS YET TO BE DONE IN MILESTONE 3:
1. SG-005 (Broad text type on controlled-value fields):
   - Detect controlled column names (status, role, priority, category, state).
   - Check if declared as unconstrained TEXT or broad VARCHAR(255+) without ENUM or CHECK constraints.
   - Suggest ENUM or CHECK constraints for domain validation.
2. SG-006 (Missing audit timestamps):
   - Detect absence of created_at / updated_at conventions.
   - Support table exemptions and configurable requirements (e.g. append-only logs).
================================================================================
"""

from typing import List
from models.schema_model import AuditConfig, Finding, Schema


def check_text_constraints(schema: Schema, config: AuditConfig) -> List[Finding]:
    """
    SG-005: Broad text type heuristics.
    TODO [Milestone 3]: Implement detection of unrestricted text on status/role columns.
    """
    return []


def check_audit_timestamps(schema: Schema, config: AuditConfig) -> List[Finding]:
    """
    SG-006: Missing audit timestamps.
    TODO [Milestone 3]: Implement created_at and updated_at convention checks.
    """
    return []

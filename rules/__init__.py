"""Rule Registry for SchemaGuardian AI."""

from typing import Dict, List
from models.schema_model import AuditConfig, Finding, Schema
from rules.base import RuleFunc
from rules.performance import check_foreign_key_indexes
from rules.security import check_sensitive_columns
from rules.structure import check_foreign_key_integrity, check_missing_primary_key

# Registry mapping rule IDs to their execution functions.
# Only implemented rules are registered. Stubs (SG-005..SG-008) and not-yet-
# implemented rules (SG-009..SG-011) are intentionally absent so that enabling
# them in a policy fails closed instead of silently returning "no findings".
RULE_REGISTRY: Dict[str, RuleFunc] = {
    "SG-001": check_missing_primary_key,
    "SG-002": check_foreign_key_integrity,
    "SG-003": check_foreign_key_indexes,
    "SG-004": check_sensitive_columns,
}

ALL_RULES: List[RuleFunc] = list(RULE_REGISTRY.values())

__all__ = [
    "RULE_REGISTRY",
    "ALL_RULES",
    "check_missing_primary_key",
    "check_foreign_key_integrity",
    "check_foreign_key_indexes",
    "check_sensitive_columns",
]

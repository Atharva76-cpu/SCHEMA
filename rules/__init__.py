"""Rule Registry for SchemaGuardian AI."""

from typing import Dict, List
from models.schema_model import AuditConfig, Finding, Schema
from rules.base import RuleFunc
from rules.design import check_audit_timestamps, check_text_constraints
from rules.normalization import check_normalization_patterns
from rules.performance import check_foreign_key_indexes
from rules.scalability import check_primary_key_capacity
from rules.security import check_sensitive_columns
from rules.structure import check_foreign_key_integrity, check_missing_primary_key

# Registry mapping rule IDs to their execution functions
RULE_REGISTRY: Dict[str, RuleFunc] = {
    "SG-001": check_missing_primary_key,
    "SG-002": check_foreign_key_integrity,
    "SG-003": check_foreign_key_indexes,
    "SG-004": check_sensitive_columns,
    "SG-005": check_text_constraints,
    "SG-006": check_audit_timestamps,
    "SG-007": check_primary_key_capacity,
    "SG-008": check_normalization_patterns,
}

ALL_RULES: List[RuleFunc] = list(RULE_REGISTRY.values())

__all__ = [
    "RULE_REGISTRY",
    "ALL_RULES",
    "check_missing_primary_key",
    "check_foreign_key_integrity",
    "check_foreign_key_indexes",
    "check_sensitive_columns",
    "check_text_constraints",
    "check_audit_timestamps",
    "check_primary_key_capacity",
    "check_normalization_patterns",
]

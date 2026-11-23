"""Base definitions and helper utilities for audit rules."""

from typing import Callable, List, Optional
from models.schema_model import AuditConfig, Finding, Schema

# Type definition for an audit rule function
RuleFunc = Callable[[Schema, AuditConfig], List[Finding]]


def make_finding(
    rule_id: str,
    title: str,
    category: str,
    default_severity: str,
    rationale: str,
    recommendation: str,
    confidence: str,
    limitations: str,
    table: Optional[str] = None,
    column: Optional[str] = None,
    evidence: Optional[dict] = None,
    config: Optional[AuditConfig] = None,
) -> Finding:
    """Helper to create a Finding object with optional severity override from config."""
    severity = default_severity
    if config and config.severity_overrides and rule_id in config.severity_overrides:
        severity = config.severity_overrides[rule_id]

    return Finding(
        rule_id=rule_id,
        title=title,
        category=category,
        severity=severity,
        table=table,
        column=column,
        rationale=rationale,
        recommendation=recommendation,
        confidence=confidence,
        limitations=limitations,
        evidence=evidence or {},
    )

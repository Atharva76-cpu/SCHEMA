"""Audit Execution Engine for SchemaGuardian AI."""

from typing import List, Optional, Tuple
from models.schema_model import AuditConfig, Finding, Schema, SEVERITY_ORDER
from rules import RULE_REGISTRY


class AuditEngine:
    """Orchestrates rule execution across a parsed database schema."""

    def __init__(self, config: Optional[AuditConfig] = None):
        self.config = config or AuditConfig()

    def run(self, schema: Schema) -> Tuple[List[Finding], List[str]]:
        """
        Executes all active rules against the schema.

        Returns:
            (findings, failed_rule_ids)
            - findings: sorted list of Finding objects from all rules that succeeded
            - failed_rule_ids: list of rule IDs whose execution raised an exception

        A non-empty failed_rule_ids means the audit is incomplete. The caller is
        responsible for marking the report incomplete and exiting with code 2.
        Each failure is also appended to schema.parse_warnings so it appears in
        both text and JSON output.
        """
        findings: List[Finding] = []
        failed_rule_ids: List[str] = []

        # Check workload assumptions against declared tables
        if self.config.projected_row_volumes:
            for tbl_name in sorted(self.config.projected_row_volumes.keys()):
                if schema.get_table(tbl_name) is None:
                    warn_msg = f"Workload assumption references undeclared table '{tbl_name}'."
                    if warn_msg not in schema.parse_warnings:
                        schema.parse_warnings.append(warn_msg)

        # Determine which rules to execute.
        # All implemented rules in RULE_REGISTRY run by default (minus disabled),
        # plus any rule the policy explicitly enables - including unimplemented
        # ones, which fail closed below. This means an unlisted registered rule
        # still runs at its default, while an explicitly-enabled but missing
        # rule makes the audit incomplete (exit 2).
        candidate_rules = set(RULE_REGISTRY.keys()) - set(self.config.disabled_rules)
        candidate_rules.update(self.config.explicitly_enabled_rules)
        candidate_rules = sorted(candidate_rules)

        # Execute rules with isolation
        for rule_id in candidate_rules:
            rule_func = RULE_REGISTRY.get(rule_id)
            if rule_func is None:
                # Enabled but not implemented: fail closed.
                failed_rule_ids.append(rule_id)
                warn_msg = f"rule {rule_id} is not implemented"
                if warn_msg not in schema.parse_warnings:
                    schema.parse_warnings.append(warn_msg)
                continue
            try:
                rule_findings = rule_func(schema, self.config)
                findings.extend(rule_findings)
            except Exception as exc:
                # Isolate unexpected failure; record ID and surface as warning
                failed_rule_ids.append(rule_id)
                warn_msg = f"Rule '{rule_id}' failed to execute: {type(exc).__name__}: {str(exc)}"
                if warn_msg not in schema.parse_warnings:
                    schema.parse_warnings.append(warn_msg)

        # Predictable sorting: Severity first, then table name, then rule_id
        def sort_key(f: Finding):
            sev_rank = SEVERITY_ORDER.get(f.severity.lower(), 99)
            tbl = f.table or ""
            col = f.column or ""
            return (sev_rank, tbl, col, f.rule_id)

        findings.sort(key=sort_key)
        return findings, failed_rule_ids


def run_audit(schema: Schema, config: Optional[AuditConfig] = None) -> Tuple[List[Finding], List[str]]:
    """Convenience functional wrapper for AuditEngine. Returns (findings, failed_rule_ids)."""
    engine = AuditEngine(config=config)
    return engine.run(schema)

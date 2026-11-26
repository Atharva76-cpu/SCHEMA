"""Audit Report Generation and JSON formatting with reproducibility blocks."""

from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
from typing import Any, Dict, List, Optional
from models.schema_model import Finding, Schema

ENGINE_VERSION = "1.0.0"
RULESET_VERSION = "2026.11"


def compute_content_sha256(content: Optional[str]) -> Optional[str]:
    """Computes SHA-256 hash of text content."""
    if content is None:
        return None
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


def generate_audit_report(
    schema: Schema,
    findings: List[Finding],
    raw_sql: Optional[str] = None,
    policy_content: Optional[str] = None,
    now_utc: Optional[str] = None,
    is_default_policy: bool = False,
    incomplete: bool = False,
    failed_rule_ids: Optional[List[str]] = None,
    source_path: Optional[str] = None,
    policy_sha256: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Builds the standardized dictionary matching the SchemaGuardian JSON contract.
    Includes reproducibility block (hashes of input and policy, default policy indicator) and supports clock injection.
    When incomplete=True, the report includes "incomplete": true and "failed_rules" listing failed rule IDs.
    `source_path` is the resolved policy file path (None for built-in defaults). `policy_sha256` is the
    normalized policy digest; for the default policy it is the hash of DEFAULT_POLICY_DICT, never null.
    """
    active_findings = [f for f in findings if not f.baselined]
    sev_counts = Counter(f.severity.lower() for f in active_findings)
    cat_counts = Counter(f.category.lower() for f in active_findings)

    summary = {
        "tables_scanned": len(schema.tables),
        "findings_total": len(active_findings),
        "by_severity": {
            "critical": sev_counts.get("critical", 0),
            "high": sev_counts.get("high", 0),
            "medium": sev_counts.get("medium", 0),
            "low": sev_counts.get("low", 0),
            "informational": sev_counts.get("informational", 0),
        },
        "by_category": dict(cat_counts),
    }

    timestamp = now_utc or datetime.now(timezone.utc).isoformat()

    reproducibility_block = {
        "engine_version": ENGINE_VERSION,
        "ruleset_version": RULESET_VERSION,
        "dialect": schema.dialect,
        "input_sha256": compute_content_sha256(raw_sql),
        "policy_sha256": (
            policy_sha256 if policy_sha256 is not None else compute_content_sha256(policy_content)
        ),
        "is_default_policy": is_default_policy,
        "timestamp_utc": timestamp,
        "signing_status": "unsigned (cryptographic signing planned for future release)",
    }

    report: Dict[str, Any] = {
        "report_version": "1.0",
        "tool": "SchemaGuardian",
        "dialect": schema.dialect,
        "source_name": schema.source_name,
        "source_path": source_path,
        "summary": summary,
        "reproducibility_block": reproducibility_block,
        "parse_warnings": schema.parse_warnings,
        "findings": [f.to_dict() for f in findings],
    }

    if incomplete:
        report["incomplete"] = True
        report["failed_rules"] = sorted(failed_rule_ids or [])

    return report


def format_json_report(
    schema: Schema,
    findings: List[Finding],
    raw_sql: Optional[str] = None,
    policy_content: Optional[str] = None,
    now_utc: Optional[str] = None,
    is_default_policy: bool = False,
    incomplete: bool = False,
    failed_rule_ids: Optional[List[str]] = None,
    source_path: Optional[str] = None,
    policy_sha256: Optional[str] = None,
    indent: int = 2,
) -> str:
    """Serializes the audit report into a valid UTF-8 formatted JSON string."""
    report_dict = generate_audit_report(
        schema=schema,
        findings=findings,
        raw_sql=raw_sql,
        policy_content=policy_content,
        now_utc=now_utc,
        is_default_policy=is_default_policy,
        incomplete=incomplete,
        failed_rule_ids=failed_rule_ids,
        source_path=source_path,
        policy_sha256=policy_sha256,
    )
    return json.dumps(report_dict, indent=indent, ensure_ascii=False)

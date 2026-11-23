"""Data models representing parsed schema objects, configurations, and audit findings."""

import fnmatch
import hashlib
import json
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


SEVERITIES = ("critical", "high", "medium", "low", "informational")

SEVERITY_ORDER: Dict[str, int] = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "informational": 4,
}


def _normalize_for_fingerprint(val: Any) -> Any:
    """Recursively normalizes strings, lists, and dicts for stable fingerprinting."""
    if isinstance(val, str):
        return val.strip().lower()
    elif isinstance(val, list):
        return sorted([_normalize_for_fingerprint(x) for x in val], key=lambda x: str(x))
    elif isinstance(val, dict):
        return {k.lower(): _normalize_for_fingerprint(v) for k, v in sorted(val.items())}
    return val


def compute_fingerprint(
    rule_id: str,
    table: Optional[str] = None,
    column: Optional[str] = None,
    evidence: Optional[Dict[str, Any]] = None,
) -> str:
    """
    Computes a stable, deterministic SHA-256 fingerprint for a finding.
    
    Guarantees:
    - Excludes line numbers, wording, human-readable messages, and timestamps.
    - Normalizes identifier case to lowercase.
    - Deterministically serializes evidence keys and values.
    """
    payload = json.dumps(
        {
            "rule_id": (rule_id or "").upper().strip(),
            "table": (table or "").strip().lower(),
            "column": (column or "").strip().lower(),
            "evidence": _normalize_for_fingerprint(evidence or {}),
        },
        sort_keys=True,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


@dataclass
class Column:
    """Represents a database column definition."""
    name: str
    data_type: str
    nullable: bool = True
    default: Optional[str] = None
    is_primary_key: bool = False
    is_unique: bool = False
    is_auto_increment: bool = False
    is_unsigned: bool = False
    table_name: str = ""
    source_location: Optional[str] = None


@dataclass
class ForeignKey:
    """Represents a foreign key constraint referencing another table and columns."""
    source_table: str
    source_columns: List[str]
    target_table: str
    target_columns: List[str]
    name: Optional[str] = None
    on_delete: Optional[str] = None
    on_update: Optional[str] = None


@dataclass
class Index:
    """Represents an explicitly declared table index."""
    name: str
    table_name: str
    columns: List[str]  # In declared order
    is_unique: bool = False
    is_primary: bool = False


@dataclass
class Table:
    """Represents a database table definition with columns, keys, and indexes."""
    name: str
    columns: Dict[str, Column] = field(default_factory=dict)
    primary_key: List[str] = field(default_factory=list)  # Column names in PK order
    foreign_keys: List[ForeignKey] = field(default_factory=list)
    indexes: List[Index] = field(default_factory=list)
    unique_constraints: List[List[str]] = field(default_factory=list)
    source_location: Optional[str] = None

    def get_column(self, col_name: str) -> Optional[Column]:
        """Case-insensitive column lookup."""
        for name, col in self.columns.items():
            if name.lower() == col_name.lower():
                return col
        return None


@dataclass
class Schema:
    """Represents the complete parsed database schema."""
    dialect: str = "mysql"
    source_name: Optional[str] = None
    tables: Dict[str, Table] = field(default_factory=dict)
    parse_warnings: List[str] = field(default_factory=list)

    def get_table(self, table_name: str) -> Optional[Table]:
        """Case-insensitive table lookup."""
        for name, tbl in self.tables.items():
            if name.lower() == table_name.lower():
                return tbl
        return None


@dataclass
class Finding:
    """Represents a standardized audit finding."""
    rule_id: str
    title: str
    category: str  # structural, integrity, performance, privacy, design, scalability
    severity: str  # critical, high, medium, low, informational
    rationale: str
    recommendation: str
    confidence: str  # detected, heuristic, unverifiable
    limitations: str
    table: Optional[str] = None
    column: Optional[str] = None
    evidence: Dict[str, Any] = field(default_factory=dict)
    baselined: bool = False

    @property
    def fingerprint(self) -> str:
        """Deterministic fingerprint that survives reformatting and message revisions."""
        return compute_fingerprint(self.rule_id, self.table, self.column, self.evidence)

    def to_dict(self) -> Dict[str, Any]:
        """Converts finding to serializable dictionary for JSON report."""
        obj_ref: Dict[str, Any] = {}
        if self.table:
            obj_ref["table"] = self.table
        if self.column:
            obj_ref["column"] = self.column

        return {
            "fingerprint": self.fingerprint,
            "rule_id": self.rule_id,
            "title": self.title,
            "category": self.category,
            "severity": self.severity,
            "object": obj_ref if obj_ref else None,
            "rationale": self.rationale,
            "recommendation": self.recommendation,
            "confidence": self.confidence,
            "limitations": self.limitations,
            "evidence": self.evidence,
            "baselined": self.baselined,
        }


@dataclass
class AuditConfig:
    """Configuration options for schema auditing."""
    enabled_rules: Optional[List[str]] = None  # None => run all registered rules by default
    explicitly_enabled_rules: List[str] = field(default_factory=list)  # rule IDs the policy explicitly enables (incl. unimplemented ones, for fail-closed)
    disabled_rules: List[str] = field(default_factory=list)
    fail_on: str = "high"  # critical, high, medium, low, never
    exempt_tables_pk: List[str] = field(default_factory=list)
    exempt_tables_timestamps: List[str] = field(default_factory=list)
    require_updated_at: bool = True
    projected_row_volume: Optional[int] = None  # Global fallback row volume
    projected_row_volumes: Dict[str, int] = field(default_factory=dict)  # Table-specific row volumes (normalized lowercase)
    custom_sensitive_patterns: Optional[Dict[str, Dict[str, Any]]] = None
    severity_overrides: Dict[str, str] = field(default_factory=dict)
    policy_sha256: Optional[str] = None
    is_default_policy: bool = False

    def is_table_exempt_pk(self, table_name: str) -> bool:
        """Checks if a table matches any primary key exemption pattern via fnmatch."""
        tbl_lower = (table_name or "").lower()
        return any(fnmatch.fnmatchcase(tbl_lower, pat.lower()) for pat in self.exempt_tables_pk)

    def is_table_exempt_timestamps(self, table_name: str) -> bool:
        """Checks if a table matches any timestamp exemption pattern via fnmatch."""
        tbl_lower = (table_name or "").lower()
        return any(fnmatch.fnmatchcase(tbl_lower, pat.lower()) for pat in self.exempt_tables_timestamps)

    def get_projected_volume(self, table_name: str) -> Optional[int]:
        """Looks up table-specific volume assumption, falling back to global assumption."""
        tbl_lower = (table_name or "").lower()
        if tbl_lower in self.projected_row_volumes:
            return self.projected_row_volumes[tbl_lower]
        return self.projected_row_volume

    def should_fail(self, findings: List[Finding]) -> bool:
        """
        Evaluates whether unsuppressed findings breach the fail_on threshold.
        Applies AFTER rule severity overrides are taken into account.
        'never' always returns False (passes gate).
        """
        threshold = (self.fail_on or "high").lower().strip()
        if threshold == "never":
            return False

        if threshold not in SEVERITY_ORDER:
            # Default to high if invalid threshold encountered
            threshold = "high"

        threshold_rank = SEVERITY_ORDER[threshold]
        for f in findings:
            sev_rank = SEVERITY_ORDER.get(f.severity.lower(), 99)
            if sev_rank <= threshold_rank:
                return True
        return False

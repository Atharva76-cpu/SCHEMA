"""Rules for structural and relational integrity: SG-001 and SG-002."""

from typing import List
from models.schema_model import AuditConfig, Finding, Schema
from rules.base import make_finding


def check_missing_primary_key(schema: Schema, config: AuditConfig) -> List[Finding]:
    """
    SG-001: Missing primary key.
    Detects tables that have no declared primary key in the parsed DDL.
    """
    findings: List[Finding] = []

    for table_name, table in schema.tables.items():
        if config.is_table_exempt_pk(table_name):
            continue

        if not table.primary_key:
            findings.append(
                make_finding(
                    rule_id="SG-001",
                    title="Missing primary key",
                    category="structural",
                    default_severity="medium",
                    table=table_name,
                    column=None,
                    rationale=(
                        f"Table '{table_name}' has no declared primary key. "
                        "Without a primary key, rows cannot be uniquely addressed, "
                        "and MySQL InnoDB must generate an internal 6-byte row ID."
                    ),
                    recommendation=(
                        "Review whether this table requires a stable unique identifier (surrogate key) "
                        "or a valid natural/composite primary key."
                    ),
                    confidence="detected",
                    limitations=(
                        "Some staging, lookup, log, or externally managed tables may intentionally omit a primary key. "
                        "Such tables can be exempted via configuration."
                    ),
                    evidence={"declared_primary_key": []},
                    config=config,
                )
            )

    return findings


def check_foreign_key_integrity(schema: Schema, config: AuditConfig) -> List[Finding]:
    """
    SG-002: Unresolved foreign-key reference.
    Checks whether foreign key definitions reference existing tables and columns
    in the submitted schema.
    """
    findings: List[Finding] = []

    for table_name, table in schema.tables.items():
        for fk in table.foreign_keys:
            target_table_name = fk.target_table
            target_table = schema.get_table(target_table_name)

            if target_table is None:
                findings.append(
                    make_finding(
                        rule_id="SG-002",
                        title="Unresolved foreign-key table reference",
                        category="integrity",
                        default_severity="critical",
                        table=table_name,
                        column=", ".join(fk.source_columns),
                        rationale=(
                            f"Foreign key in table '{table_name}' references table '{target_table_name}', "
                            "which is not declared in the submitted schema."
                        ),
                        recommendation=(
                            f"Ensure table '{target_table_name}' is declared prior to referencing it, "
                            "or verify whether the submitted DDL represents an incomplete schema fragment."
                        ),
                        confidence="detected",
                        limitations=(
                            "If the submitted DDL is a partial migration script or references an external/system table, "
                            "this finding may reflect missing context rather than a production defect."
                        ),
                        evidence={
                            "source_columns": fk.source_columns,
                            "target_table": target_table_name,
                            "target_columns": fk.target_columns,
                        },
                        config=config,
                    )
                )
                continue

            # Target table exists: check column count match
            if len(fk.source_columns) != len(fk.target_columns):
                findings.append(
                    make_finding(
                        rule_id="SG-002",
                        title="Foreign-key column count mismatch",
                        category="integrity",
                        default_severity="critical",
                        table=table_name,
                        column=", ".join(fk.source_columns),
                        rationale=(
                            f"Foreign key in table '{table_name}' defines {len(fk.source_columns)} source column(s) "
                            f"but references {len(fk.target_columns)} target column(s) in '{target_table_name}'."
                        ),
                        recommendation="The number of referencing and referenced columns must match exactly.",
                        confidence="detected",
                        limitations="None. Mismatched column count causes immediate DDL execution failure in MySQL.",
                        evidence={
                            "source_columns": fk.source_columns,
                            "target_columns": fk.target_columns,
                        },
                        config=config,
                    )
                )
                continue

            # Check if each referenced column exists in the target table
            missing_cols = []
            for col_name in fk.target_columns:
                if target_table.get_column(col_name) is None:
                    missing_cols.append(col_name)

            if missing_cols:
                findings.append(
                    make_finding(
                        rule_id="SG-002",
                        title="Unresolved foreign-key column reference",
                        category="integrity",
                        default_severity="critical",
                        table=table_name,
                        column=", ".join(fk.source_columns),
                        rationale=(
                            f"Foreign key in table '{table_name}' references non-existent column(s) "
                            f"[{', '.join(missing_cols)}] in table '{target_table_name}'."
                        ),
                        recommendation=(
                            f"Verify that column(s) [{', '.join(missing_cols)}] exist in table '{target_table_name}' "
                            "and check for spelling differences."
                        ),
                        confidence="detected",
                        limitations="DDL cannot resolve columns that were renamed or omitted from the input script.",
                        evidence={
                            "missing_columns": missing_cols,
                            "target_table": target_table_name,
                            "declared_target_columns": list(target_table.columns.keys()),
                        },
                        config=config,
                    )
                )

    return findings

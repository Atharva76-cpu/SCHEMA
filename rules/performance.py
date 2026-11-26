"""Rules for performance and indexing: SG-003."""

from typing import List
from models.schema_model import AuditConfig, Finding, Schema
from rules.base import make_finding


def check_foreign_key_indexes(schema: Schema, config: AuditConfig) -> List[Finding]:
    """
    SG-003: Foreign-key index coverage.
    Checks whether a declared foreign key has suitable explicit index coverage
    following the leftmost prefix rule in the submitted DDL.
    """
    findings: List[Finding] = []

    for table_name, table in schema.tables.items():
        for fk in table.foreign_keys:
            fk_cols_lower = [c.lower() for c in fk.source_columns]
            fk_len = len(fk_cols_lower)

            # Check if any declared index starts with the foreign key columns in order
            covered = False
            covering_index_name = ""

            for idx in table.indexes:
                idx_cols_lower = [c.lower() for c in idx.columns]
                # Check leading-column match
                if len(idx_cols_lower) >= fk_len and idx_cols_lower[:fk_len] == fk_cols_lower:
                    covered = True
                    covering_index_name = idx.name
                    break

            if not covered:
                findings.append(
                    make_finding(
                        rule_id="SG-003",
                        title="No declared index coverage for foreign key",
                        category="performance",
                        default_severity="medium",
                        table=table_name,
                        column=", ".join(fk.source_columns),
                        rationale=(
                            f"Foreign key ({', '.join(fk.source_columns)}) in table '{table_name}' has no "
                            "explicitly declared index starting with these columns. While MySQL InnoDB creates an "
                            "index automatically at runtime if omitted, relying on implicit engine indexes harms migration "
                            "predictability, prevents composite index optimization, and fails on engines like PostgreSQL."
                        ),
                        recommendation=(
                            f"Add an explicit index on table '{table_name}' with leading column(s) ({', '.join(fk.source_columns)}), "
                            f"e.g.: CREATE INDEX idx_{table_name.lower()}_{'_'.join(c.lower() for c in fk.source_columns)} "
                            f"ON {table_name} ({', '.join(fk.source_columns)});"
                        ),
                        confidence="heuristic",
                        limitations=(
                            "DDL-level observation only. In MySQL/InnoDB, the storage engine will automatically create "
                            "an internal index at migration time if one is absent. This finding does not assert that a "
                            "live deployed MySQL database lacks index coverage."
                        ),
                        evidence={
                            "fk_columns": fk.source_columns,
                            "declared_indexes": [
                                {"name": idx.name, "columns": idx.columns} for idx in table.indexes
                            ],
                        },
                        config=config,
                    )
                )

    return findings

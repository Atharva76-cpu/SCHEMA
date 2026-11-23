"""SQLGlot Parser Adapter for MySQL DDL."""

import re
from typing import Any, List, Optional, Tuple
import sqlglot
from sqlglot import exp
from sqlglot.errors import ParseError

from models.schema_model import (
    Column,
    ForeignKey,
    Index,
    Schema,
    Table,
)

MAX_INPUT_BYTES = 5 * 1024 * 1024  # 5 MB


class SchemaParserError(Exception):
    """Raised when SQL input cannot be parsed or validated."""
    def __init__(self, message: str, line: Optional[int] = None, col: Optional[int] = None):
        super().__init__(message)
        self.message = message
        self.line = line
        self.col = col


def validate_sql_input(sql_text: str, max_bytes: int = MAX_INPUT_BYTES) -> None:
    """Validates basic input conditions before passing to SQLGlot."""
    if not sql_text or not sql_text.strip():
        raise SchemaParserError("SQL input is empty. Please provide MySQL DDL statements.")

    byte_len = len(sql_text.encode("utf-8"))
    if byte_len > max_bytes:
        raise SchemaParserError(
            f"Input size ({byte_len} bytes) exceeds the maximum allowed limit of {max_bytes} bytes."
        )


def _clean_identifier(name: Any) -> str:
    """Strips quotes and backticks from SQL identifiers."""
    if name is None:
        return ""
    if isinstance(name, str):
        raw = name.strip()
    elif hasattr(name, "name"):
        raw = str(name.name).strip()
    elif hasattr(name, "this"):
        raw = str(name.this).strip()
    else:
        raw = str(name).strip()
    return raw.strip("`'\"")


def _is_unsigned(datatype_sql: str) -> bool:
    """Checks if a data type includes the UNSIGNED attribute."""
    return "unsigned" in datatype_sql.lower()


def parse_mysql_ddl(sql_text: str, source_name: Optional[str] = None) -> Schema:
    """
    Parses MySQL DDL statements using SQLGlot and transforms them into an internal Schema model.
    """
    validate_sql_input(sql_text)

    try:
        statements = sqlglot.parse(sql_text, read="mysql")
    except ParseError as exc:
        line = getattr(exc, "line", None)
        col = getattr(exc, "col", None)
        raise SchemaParserError(
            f"MySQL syntax parsing failed: {str(exc)}",
            line=line,
            col=col,
        ) from exc
    except Exception as exc:
        raise SchemaParserError(f"Unexpected parsing error: {str(exc)}") from exc

    if not statements or all(stmt is None for stmt in statements):
        raise SchemaParserError("No valid SQL statements found in the input.")

    schema = Schema(dialect="mysql", source_name=source_name)
    standalone_indexes: List[Tuple[str, Index]] = []

    for stmt in statements:
        if stmt is None:
            continue

        # Handle CREATE TABLE
        if isinstance(stmt, exp.Create):
            target = stmt.this
            kind = stmt.args.get("kind", "")
            kind_str = str(kind).upper() if kind else ""

            # Check if this is a table creation
            if kind_str == "TABLE" or isinstance(target, (exp.Schema, exp.Table)):
                table = _extract_table_from_create(stmt)
                if table:
                    # Check for duplicate table definitions
                    if table.name.lower() in [t.lower() for t in schema.tables.keys()]:
                        schema.parse_warnings.append(
                            f"Duplicate definition found for table '{table.name}'. Overwriting with later definition."
                        )
                    schema.tables[table.name] = table
            elif kind_str == "INDEX" or isinstance(target, exp.Index):
                idx_info = _extract_standalone_index(stmt)
                if idx_info:
                    standalone_indexes.append(idx_info)
            else:
                schema.parse_warnings.append(
                    f"Skipping unsupported CREATE {kind_str or type(target).__name__} statement."
                )

        elif isinstance(stmt, exp.Index):
            idx_info = _extract_standalone_index(stmt)
            if idx_info:
                standalone_indexes.append(idx_info)

        elif isinstance(stmt, (exp.Insert, exp.Select, exp.Update, exp.Delete)):
            schema.parse_warnings.append(
                f"Ignored non-DDL statement ({type(stmt).__name__}). SchemaGuardian only audits schema declarations."
            )
        elif isinstance(stmt, exp.Alter):
            schema.parse_warnings.append(
                "ALTER TABLE statements are not fully supported in the MVP. Declare full schema in CREATE TABLE."
            )
        else:
            schema.parse_warnings.append(
                f"Skipping unhandled statement type: {type(stmt).__name__}."
            )

    # Attach standalone indexes to their respective tables
    for tbl_name, idx in standalone_indexes:
        table_obj = schema.get_table(tbl_name)
        if table_obj:
            table_obj.indexes.append(idx)
        else:
            schema.parse_warnings.append(
                f"Standalone index '{idx.name}' references undeclared table '{tbl_name}'."
            )

    if not schema.tables:
        schema.parse_warnings.append(
            "No CREATE TABLE statements were detected in the input."
        )

    return schema


def _extract_table_from_create(create_stmt: exp.Create) -> Optional[Table]:
    """Extracts table name, columns, keys, and indexes from exp.Create."""
    schema_expr = create_stmt.this
    if isinstance(schema_expr, exp.Schema):
        table_expr = schema_expr.this
        table_name = _clean_identifier(table_expr)
        expressions = schema_expr.expressions
    elif isinstance(schema_expr, exp.Table):
        table_name = _clean_identifier(schema_expr)
        expressions = create_stmt.expressions or []
    else:
        table_name = _clean_identifier(schema_expr)
        expressions = create_stmt.expressions or []

    if not table_name:
        return None

    table = Table(name=table_name)

    # Process all column definitions and table-level constraints
    for expr in expressions:
        if isinstance(expr, exp.ColumnDef):
            col = _extract_column(expr, table_name)
            table.columns[col.name] = col
            if col.is_primary_key and col.name not in table.primary_key:
                table.primary_key.append(col.name)
            if col.is_unique:
                table.unique_constraints.append([col.name])

        elif isinstance(expr, exp.PrimaryKey):
            # Table-level PRIMARY KEY (col1, col2)
            cols = [_clean_identifier(c) for c in expr.expressions]
            for col_name in cols:
                if col_name not in table.primary_key:
                    table.primary_key.append(col_name)
                if col_name in table.columns:
                    table.columns[col_name].is_primary_key = True
                    table.columns[col_name].nullable = False

        elif isinstance(expr, exp.ForeignKey):
            fk = _extract_foreign_key(expr, table_name)
            if fk:
                table.foreign_keys.append(fk)

        elif type(expr).__name__ in ("Unique", "UniqueKey") or (isinstance(expr, exp.Index) and "unique" in expr.sql(dialect="mysql").lower()):
            # Table-level UNIQUE (col1, col2)
            cols = [_clean_identifier(c) for c in expr.expressions]
            if cols:
                table.unique_constraints.append(cols)
                idx_name = _clean_identifier(expr.this) if expr.this else f"uq_{'_'.join(cols)}"
                table.indexes.append(
                    Index(
                        name=idx_name,
                        table_name=table_name,
                        columns=cols,
                        is_unique=True,
                    )
                )

        elif isinstance(expr, (exp.Index, exp.IndexColumnConstraint)) or type(expr).__name__ in ("Index", "IndexColumnConstraint"):
            idx = _extract_table_index(expr, table_name)
            if idx:
                table.indexes.append(idx)

        elif isinstance(expr, exp.Constraint):
            # General constraint wrapping a PK, FK, or UNIQUE
            c_name = _clean_identifier(expr.this)
            pk_inner = expr.find(exp.PrimaryKey)
            fk_inner = expr.find(exp.ForeignKey)

            if pk_inner:
                cols = [_clean_identifier(c) for c in pk_inner.expressions]
                for col_name in cols:
                    if col_name not in table.primary_key:
                        table.primary_key.append(col_name)
                    if col_name in table.columns:
                        table.columns[col_name].is_primary_key = True
                        table.columns[col_name].nullable = False
            elif fk_inner:
                fk = _extract_foreign_key(fk_inner, table_name, constraint_name=c_name)
                if fk:
                    table.foreign_keys.append(fk)
            elif "unique" in expr.sql(dialect="mysql").lower():
                cols = [_clean_identifier(c) for c in expr.find_all(exp.Column)]
                if cols:
                    table.unique_constraints.append(cols)
                    table.indexes.append(
                        Index(
                            name=c_name or f"uq_{'_'.join(cols)}",
                            table_name=table_name,
                            columns=cols,
                            is_unique=True,
                        )
                    )

    # In MySQL, primary key automatically functions as a unique clustered index
    if table.primary_key:
        table.indexes.append(
            Index(
                name="PRIMARY",
                table_name=table_name,
                columns=list(table.primary_key),
                is_unique=True,
                is_primary=True,
            )
        )

    return table


def _extract_column(col_def: exp.ColumnDef, table_name: str) -> Column:
    """Extracts column attributes from an exp.ColumnDef."""
    col_name = _clean_identifier(col_def.this)
    kind_sql = col_def.kind.sql(dialect="mysql") if col_def.kind else "TEXT"

    is_pk = False
    is_unique = False
    nullable = True
    is_ai = False
    default_val = None

    # Check column constraints
    for constraint in col_def.find_all(exp.ColumnConstraint):
        c_kind = constraint.kind
        if isinstance(c_kind, exp.PrimaryKeyColumnConstraint):
            is_pk = True
            nullable = False
        elif isinstance(c_kind, exp.UniqueColumnConstraint):
            is_unique = True
        elif isinstance(c_kind, exp.NotNullColumnConstraint):
            nullable = False
        elif isinstance(c_kind, exp.AutoIncrementColumnConstraint):
            is_ai = True
        elif isinstance(c_kind, exp.DefaultColumnConstraint):
            default_val = c_kind.this.sql(dialect="mysql") if c_kind.this else None

    # Auto-increment columns in MySQL cannot be nullable
    if is_ai:
        nullable = False

    return Column(
        name=col_name,
        data_type=kind_sql,
        nullable=nullable,
        default=default_val,
        is_primary_key=is_pk,
        is_unique=is_unique,
        is_auto_increment=is_ai,
        is_unsigned=_is_unsigned(kind_sql),
        table_name=table_name,
    )


def _extract_foreign_key(
    fk_expr: exp.ForeignKey, table_name: str, constraint_name: Optional[str] = None
) -> Optional[ForeignKey]:
    """Extracts ForeignKey attributes from exp.ForeignKey."""
    source_cols = [_clean_identifier(c) for c in fk_expr.expressions]
    reference = fk_expr.find(exp.Reference)
    if not reference:
        return None

    # Target table is inside Reference (as Table node or Schema node)
    table_node = reference.find(exp.Table)
    target_table = _clean_identifier(table_node) if table_node else ""

    # Referenced target columns
    if hasattr(reference, "this") and hasattr(reference.this, "expressions") and reference.this.expressions:
        target_cols = [_clean_identifier(c) for c in reference.this.expressions]
    else:
        target_cols = [_clean_identifier(c) for c in reference.expressions]

    if not target_cols:
        target_cols = [_clean_identifier(c) for c in reference.find_all(exp.Identifier) if _clean_identifier(c) != target_table]

    # Look for ON DELETE / ON UPDATE actions
    on_delete = None
    on_update = None
    for act in reference.find_all(exp.Expression):
        act_sql = act.sql(dialect="mysql").upper()
        if "ON DELETE CASCADE" in act_sql:
            on_delete = "CASCADE"
        elif "ON DELETE SET NULL" in act_sql:
            on_delete = "SET NULL"
        if "ON UPDATE CASCADE" in act_sql:
            on_update = "CASCADE"

    return ForeignKey(
        source_table=table_name,
        source_columns=source_cols,
        target_table=target_table,
        target_columns=target_cols,
        name=constraint_name,
        on_delete=on_delete,
        on_update=on_update,
    )


def _extract_table_index(idx_expr: exp.Index, table_name: str) -> Optional[Index]:
    """Extracts Index from table-level INDEX definition."""
    idx_name = _clean_identifier(idx_expr.this) if idx_expr.this else "idx_unnamed"
    cols = [_clean_identifier(c) for c in idx_expr.expressions]
    is_unique = False
    idx_sql = idx_expr.sql(dialect="mysql").upper()
    if "UNIQUE" in idx_sql:
        is_unique = True

    return Index(
        name=idx_name,
        table_name=table_name,
        columns=cols,
        is_unique=is_unique,
    )


def _extract_standalone_index(stmt: exp.Expression) -> Optional[Tuple[str, Index]]:
    """Extracts table name and Index from standalone CREATE [UNIQUE] INDEX."""
    if isinstance(stmt, exp.Create):
        idx_expr = stmt.this
    else:
        idx_expr = stmt

    if not isinstance(idx_expr, exp.Index):
        return None

    idx_name = _clean_identifier(idx_expr.this)
    
    # Locate target table across stmt or idx_expr
    table_node = stmt.find(exp.Table) or idx_expr.args.get("table")
    target_table = _clean_identifier(table_node) if table_node else ""

    # Locate indexed columns: either expressions or Column nodes
    cols = [_clean_identifier(c) for c in idx_expr.expressions]
    if not cols:
        cols = [_clean_identifier(c) for c in stmt.find_all(exp.Column)]

    stmt_sql = stmt.sql(dialect="mysql").upper()
    is_unique = "UNIQUE" in stmt_sql

    if not target_table:
        return None

    return target_table, Index(
        name=idx_name or f"idx_{'_'.join(cols)}",
        table_name=target_table,
        columns=cols,
        is_unique=is_unique,
    )

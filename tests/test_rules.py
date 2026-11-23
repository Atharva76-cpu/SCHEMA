"""Unit and integration tests for Milestone 2 (100% Completed) and Release Gate primitives.

Tests cover:
- Milestone 1: SQL parser integration & schema object extraction.
- Milestone 2: Finding model, JSON report contract, Audit Engine execution.
- Milestone 2 Rules (100%):
  - SG-001 (Missing PK)
  - SG-002 (FK Integrity - 'critical' severity)
  - SG-003 (FK Index Coverage with MySQL nuance)
  - SG-004 (Sensitive Field Scanner with token-aware matching & false-positive filters)
- Release Gate Primitives:
  - Stable finding fingerprints (casing/whitespace normalization, wording invariance)
  - Reproducibility block with clock injection and input/policy SHA-256 digests
"""

import json
from auditor.engine import AuditEngine, run_audit
from models.schema_model import AuditConfig, Finding, compute_fingerprint
from parser.sql_parser import parse_mysql_ddl
from reports.formatter import format_json_report, generate_audit_report
from rules.performance import check_foreign_key_indexes
from rules.security import check_sensitive_columns
from rules.structure import check_foreign_key_integrity, check_missing_primary_key


# ============================================================================
# Rule 1: SG-001 (Missing Primary Key) — Milestone 2
# ============================================================================

def test_sg001_missing_pk_detected():
    """Positive test: Table without primary key triggers SG-001."""
    sql = "CREATE TABLE log_data (msg TEXT, created_at TIMESTAMP);"
    schema = parse_mysql_ddl(sql)
    findings = check_missing_primary_key(schema, AuditConfig())
    assert len(findings) == 1
    assert findings[0].rule_id == "SG-001"
    assert findings[0].table == "log_data"
    assert findings[0].severity == "medium"
    assert findings[0].confidence == "detected"


def test_sg001_pk_present_no_finding():
    """Negative test: Table with single or composite PK does not trigger SG-001."""
    sql = """
    CREATE TABLE t1 (id INT PRIMARY KEY);
    CREATE TABLE t2 (a INT, b INT, PRIMARY KEY (a, b));
    """
    schema = parse_mysql_ddl(sql)
    findings = check_missing_primary_key(schema, AuditConfig())
    assert len(findings) == 0


def test_sg001_exempt_table():
    """Edge case: Table without PK is exempted via configuration."""
    sql = "CREATE TABLE staging_table (col VARCHAR(100));"
    schema = parse_mysql_ddl(sql)
    config = AuditConfig(exempt_tables_pk=["staging_table"])
    findings = check_missing_primary_key(schema, config)
    assert len(findings) == 0


# ============================================================================
# Rule 2: SG-002 (Foreign Key Reference Integrity) — Milestone 2 ('critical')
# ============================================================================

def test_sg002_missing_target_table():
    """Positive test: Referencing a table not in schema triggers SG-002 with critical severity."""
    sql = """
    CREATE TABLE orders (
        order_id INT PRIMARY KEY,
        customer_id INT,
        FOREIGN KEY (customer_id) REFERENCES customers(id)
    );
    """
    schema = parse_mysql_ddl(sql)
    findings = check_foreign_key_integrity(schema, AuditConfig())
    assert len(findings) == 1
    assert findings[0].rule_id == "SG-002"
    assert findings[0].severity == "critical"
    assert "Unresolved foreign-key table reference" in findings[0].title


def test_sg002_missing_target_column():
    """Positive test: Target table exists but referenced column does not."""
    sql = """
    CREATE TABLE customers (customer_id INT PRIMARY KEY);
    CREATE TABLE orders (
        order_id INT PRIMARY KEY,
        cid INT,
        FOREIGN KEY (cid) REFERENCES customers(wrong_col)
    );
    """
    schema = parse_mysql_ddl(sql)
    findings = check_foreign_key_integrity(schema, AuditConfig())
    assert len(findings) == 1
    assert findings[0].rule_id == "SG-002"
    assert findings[0].severity == "critical"
    assert "Unresolved foreign-key column reference" in findings[0].title


def test_sg002_column_count_mismatch():
    """Positive test: Referenced column count does not match source column count."""
    sql = """
    CREATE TABLE parent (a INT, b INT, PRIMARY KEY (a, b));
    CREATE TABLE child (
        c_id INT PRIMARY KEY,
        a_ref INT,
        FOREIGN KEY (a_ref) REFERENCES parent(a, b)
    );
    """
    schema = parse_mysql_ddl(sql)
    findings = check_foreign_key_integrity(schema, AuditConfig())
    assert len(findings) == 1
    assert findings[0].rule_id == "SG-002"
    assert findings[0].severity == "critical"
    assert "mismatch" in findings[0].title.lower()


def test_sg002_valid_fk_no_finding():
    """Negative test: Valid FK reference produces no finding."""
    sql = """
    CREATE TABLE parent (p_id INT PRIMARY KEY);
    CREATE TABLE child (
        c_id INT PRIMARY KEY,
        p_id INT,
        FOREIGN KEY (p_id) REFERENCES parent(p_id)
    );
    """
    schema = parse_mysql_ddl(sql)
    findings = check_foreign_key_integrity(schema, AuditConfig())
    assert len(findings) == 0


# ============================================================================
# Rule 3: SG-003 (Foreign Key Index Coverage) — Milestone 2
# ============================================================================

def test_sg003_unindexed_foreign_key():
    """Positive test: FK has no declared covering index."""
    sql = """
    CREATE TABLE authors (author_id INT PRIMARY KEY);
    CREATE TABLE books (
        book_id INT PRIMARY KEY,
        author_id INT,
        FOREIGN KEY (author_id) REFERENCES authors(author_id)
    );
    """
    schema = parse_mysql_ddl(sql)
    findings = check_foreign_key_indexes(schema, AuditConfig())
    assert len(findings) == 1
    assert findings[0].rule_id == "SG-003"
    assert findings[0].table == "books"
    assert "MySQL/InnoDB" in findings[0].limitations


def test_sg003_covered_by_index():
    """Negative test: Explicit index covers the FK leading columns."""
    sql = """
    CREATE TABLE authors (author_id INT PRIMARY KEY);
    CREATE TABLE books (
        book_id INT PRIMARY KEY,
        author_id INT,
        title VARCHAR(100),
        FOREIGN KEY (author_id) REFERENCES authors(author_id),
        INDEX idx_author_title (author_id, title)
    );
    """
    schema = parse_mysql_ddl(sql)
    findings = check_foreign_key_indexes(schema, AuditConfig())
    assert len(findings) == 0


def test_sg003_wrong_leading_column_in_composite_index():
    """Edge case: Composite index exists but FK is NOT the leading column."""
    sql = """
    CREATE TABLE authors (author_id INT PRIMARY KEY);
    CREATE TABLE books (
        book_id INT PRIMARY KEY,
        author_id INT,
        title VARCHAR(100),
        FOREIGN KEY (author_id) REFERENCES authors(author_id),
        INDEX idx_title_author (title, author_id)
    );
    """
    schema = parse_mysql_ddl(sql)
    findings = check_foreign_key_indexes(schema, AuditConfig())
    assert len(findings) == 1
    assert findings[0].rule_id == "SG-003"


# ============================================================================
# Rule 4: SG-004 (Sensitive Columns) — Milestone 2 (100% Completed)
# ============================================================================

def test_sg004_sensitive_column_patterns():
    """Positive test: Sensitive column names are detected with token-aware matching."""
    sql = """
    CREATE TABLE accounts (
        id INT PRIMARY KEY,
        user_password VARCHAR(255),
        user_ssn VARCHAR(20),
        credit_card VARCHAR(30),
        contact_phone VARCHAR(20),
        email_address VARCHAR(255)
    );
    """
    schema = parse_mysql_ddl(sql)
    findings = check_sensitive_columns(schema, AuditConfig())
    assert len(findings) == 5

    flagged_cols = {f.column for f in findings}
    assert flagged_cols == {"user_password", "user_ssn", "credit_card", "contact_phone", "email_address"}

    # Password should recommend one-way salted hashing
    pwd_finding = [f for f in findings if f.column == "user_password"][0]
    assert pwd_finding.severity == "high"
    assert "Argon2id" in pwd_finding.recommendation or "hashing" in pwd_finding.recommendation.lower()


def test_sg004_false_positive_filtering():
    """Edge case: Qualified names like email_template or card_type should NOT trigger findings."""
    sql = """
    CREATE TABLE notification_templates (
        template_id INT PRIMARY KEY,
        email_template TEXT,
        email_subject VARCHAR(200),
        card_type VARCHAR(50),
        phone_count INT
    );
    """
    schema = parse_mysql_ddl(sql)
    findings = check_sensitive_columns(schema, AuditConfig())
    assert len(findings) == 0, f"Expected 0 findings for non-sensitive templates, got: {[f.column for f in findings]}"


def test_sg004_composite_token_distinctions():
    """Verify boolean verification flags and type qualifiers are excluded while actual data columns fire."""
    sql = """
    CREATE TABLE user_contacts (
        id INT PRIMARY KEY,
        user_email VARCHAR(255),
        user_email_verified TINYINT(1),
        contact_phone VARCHAR(20),
        phone_number_type VARCHAR(20)
    );
    """
    schema = parse_mysql_ddl(sql)
    findings = check_sensitive_columns(schema, AuditConfig())
    flagged = {f.column for f in findings}
    
    # user_email and contact_phone must fire
    assert "user_email" in flagged
    assert "contact_phone" in flagged

    # Status flags and type indicators must NOT fire
    assert "user_email_verified" not in flagged
    assert "phone_number_type" not in flagged


def test_sg004_password_hash_never_excluded():
    """Assert password_hash or user_password_hash is always flagged and never excluded."""
    sql = """
    CREATE TABLE auth_credentials (
        user_id INT PRIMARY KEY,
        password_hash VARCHAR(255) NOT NULL,
        user_password_hash VARCHAR(255) NOT NULL
    );
    """
    schema = parse_mysql_ddl(sql)
    findings = check_sensitive_columns(schema, AuditConfig())
    flagged = {f.column for f in findings}
    assert "password_hash" in flagged
    assert "user_password_hash" in flagged


# ============================================================================
# Stable Finding Fingerprint Tests — Release Gate Primitives
# ============================================================================

def test_finding_fingerprint_delimiting_collision_prevention():
    """Verify that table 'ab' with column 'c' does not collide with table 'a' and column 'bc'."""
    fp1 = compute_fingerprint("SG-003", table="ab", column="c")
    fp2 = compute_fingerprint("SG-003", table="a", column="bc")
    assert fp1 != fp2, "Canonical JSON encoding must prevent concatenation field boundary collisions"


def test_finding_fingerprint_wording_invariance():
    """Assert that changing rationale, recommendation, or title leaves the fingerprint identical."""
    base_finding = Finding(
        rule_id="SG-004",
        title="Original title",
        category="privacy",
        severity="high",
        table="users",
        column="password",
        rationale="Old explanation text.",
        recommendation="Old remediation advice.",
        confidence="heuristic",
        limitations="Old limitations.",
        evidence={"type": "varchar"},
    )
    revised_finding = Finding(
        rule_id="SG-004",
        title="Completely revised OWASP title",
        category="privacy",
        severity="high",
        table="users",
        column="password",
        rationale="New detailed Argon2id guidance.",
        recommendation="New step-by-step remediation.",
        confidence="heuristic",
        limitations="Updated limitation notes.",
        evidence={"type": "varchar"},
    )
    assert base_finding.fingerprint == revised_finding.fingerprint

def test_finding_fingerprint_deterministic_and_normalized():
    """Verify fingerprints are stable, normalize casing, and ignore wording changes."""
    f1 = Finding(
        rule_id="SG-001",
        title="Missing primary key",
        category="structural",
        severity="medium",
        table="USERS",
        column=None,
        rationale="Table has no primary key.",
        recommendation="Add a primary key.",
        confidence="detected",
        limitations="Some tables intentionally lack PK.",
        evidence={"pk": []},
    )

    f2 = Finding(
        rule_id="sg-001",
        title="Different wording title",
        category="structural",
        severity="medium",
        table="users",
        column=None,
        rationale="Completely altered rationale text.",
        recommendation="Completely different recommendation.",
        confidence="detected",
        limitations="Different limitations.",
        evidence={"pk": []},
    )

    # Identical rule, normalized table, column, and evidence must produce identical fingerprint
    assert f1.fingerprint == f2.fingerprint
    assert len(f1.fingerprint) == 64  # Valid SHA-256 hex string


def test_finding_fingerprint_differs_on_object():
    """Verify fingerprints differ when table or rule differs."""
    fp1 = compute_fingerprint("SG-001", table="users")
    fp2 = compute_fingerprint("SG-001", table="orders")
    fp3 = compute_fingerprint("SG-002", table="users")

    assert fp1 != fp2
    assert fp1 != fp3


# ============================================================================
# Engine & Report Contract Integration Tests — Milestone 2
# ============================================================================

def test_audit_engine_execution_and_sorting():
    """Test AuditEngine runs enabled rules and sorts critical before high and medium."""
    sql = """
    CREATE TABLE unindexed_child (
        id INT PRIMARY KEY,
        parent_id INT,
        FOREIGN KEY (parent_id) REFERENCES missing_parent(id)
    );
    CREATE TABLE no_pk_table (
        user_password VARCHAR(255)
    );
    """
    schema = parse_mysql_ddl(sql)
    engine = AuditEngine()
    findings, _failed = engine.run(schema)

    rule_ids = [f.rule_id for f in findings]
    assert "SG-001" in rule_ids  # Missing PK (medium)
    assert "SG-002" in rule_ids  # Missing Parent Table (critical)
    assert "SG-004" in rule_ids  # Password column (high)

    # Verify severity sorting: critical precedes high, which precedes medium
    severities = [f.severity for f in findings]
    assert severities.index("critical") < severities.index("high")
    assert severities.index("high") < severities.index("medium")


def test_json_report_contract_and_reproducibility_block():
    """Verify generated JSON report adheres to contract with reproducibility block and clock injection."""
    sql = "CREATE TABLE t1 (user_password VARCHAR(255));"
    schema = parse_mysql_ddl(sql)
    findings, _failed = run_audit(schema)

    fixed_clock = "2026-11-23T12:00:00Z"
    report_dict = generate_audit_report(
        schema=schema,
        findings=findings,
        raw_sql=sql,
        policy_content="fail_on: high",
        now_utc=fixed_clock,
    )

    assert report_dict["report_version"] == "1.0"
    assert report_dict["tool"] == "SchemaGuardian"
    assert report_dict["dialect"] == "mysql"
    assert "summary" in report_dict
    assert "critical" in report_dict["summary"]["by_severity"]
    assert report_dict["summary"]["tables_scanned"] == 1

    # Reproducibility block verification
    rep = report_dict["reproducibility_block"]
    assert rep["timestamp_utc"] == fixed_clock
    assert rep["input_sha256"] is not None
    assert rep["policy_sha256"] is not None
    assert len(rep["input_sha256"]) == 64

    # Fingerprint presence in serialized findings
    first_finding = report_dict["findings"][0]
    assert "fingerprint" in first_finding
    assert len(first_finding["fingerprint"]) == 64


def test_deterministic_output_across_runs_with_injected_clock():
    """Verify identical input + injected clock produces identical byte-for-byte report JSON."""
    sql = """
    CREATE TABLE t1 (msg TEXT);
    CREATE TABLE t2 (id INT PRIMARY KEY, t1_ref INT, FOREIGN KEY (t1_ref) REFERENCES t1(non_existent));
    """
    fixed_time = "2026-11-23T10:00:00Z"

    schema1 = parse_mysql_ddl(sql)
    findings1, _failed1 = run_audit(schema1)
    json1 = format_json_report(schema1, findings1, raw_sql=sql, now_utc=fixed_time)

    schema2 = parse_mysql_ddl(sql)
    findings2, _failed2 = run_audit(schema2)
    json2 = format_json_report(schema2, findings2, raw_sql=sql, now_utc=fixed_time)

    assert json1 == json2

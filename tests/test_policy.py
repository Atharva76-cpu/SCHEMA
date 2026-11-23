"""Unit tests for Policy as Code (schemaguardian.yaml) loader and strict validator."""

import os
import pytest
from models.policy import (
    PolicyValidationError,
    compute_policy_sha256,
    load_policy,
    validate_policy_dict,
)
from models.schema_model import Finding
from parser.sql_parser import parse_mysql_ddl
from rules.structure import check_missing_primary_key


def test_valid_schemaguardian_yaml_loads():
    """Verify default schemaguardian.yaml in project root loads and validates cleanly."""
    config = load_policy("schemaguardian.yaml")
    assert config.fail_on == "high"
    assert config.is_default_policy is False
    assert config.policy_sha256 is not None
    assert len(config.policy_sha256) == 64
    assert "SG-001" in config.severity_overrides
    assert config.severity_overrides["SG-001"] == "high"
    assert "SG-005" in config.disabled_rules
    assert "staging_*" in config.exempt_tables_pk
    assert config.get_projected_volume("orders") == 5_000_000_000


def test_missing_policy_returns_builtin_defaults():
    """Verify omitting policy path produces safe default config without errors."""
    config = load_policy(None)
    assert config.is_default_policy is True
    assert config.fail_on == "high"
    assert config.policy_sha256 is not None
    assert len(config.policy_sha256) == 64


def test_nonexistent_policy_file_raises_error():
    """Verify pointing to a non-existent file strictly raises PolicyValidationError."""
    with pytest.raises(PolicyValidationError) as exc_info:
        load_policy("nonexistent_policy.yaml")
    assert "not found" in str(exc_info.value).lower()


def test_malformed_yaml_syntax_raises_error(tmp_path):
    """Verify malformed YAML syntax produces a clear PolicyValidationError."""
    bad_file = tmp_path / "bad.yaml"
    bad_file.write_text("version: 1.0\npolicy:\n  rules: [unclosed list", encoding="utf-8")

    with pytest.raises(PolicyValidationError) as exc_info:
        load_policy(str(bad_file))
    assert "malformed yaml" in str(exc_info.value).lower()


def test_unknown_top_level_key_rejected():
    """Strictness: Reject unknown top-level keys."""
    raw = {
        "version": "1.0",
        "dialect": "mysql",
        "fail_on": "high",
        "unauthorized_key": True,
    }
    with pytest.raises(PolicyValidationError) as exc:
        validate_policy_dict(raw)
    assert "unknown top-level key" in str(exc.value).lower()


def test_unsupported_version_rejected():
    """Strictness: Reject version other than 1.0."""
    raw = {"version": "2.0", "dialect": "mysql", "fail_on": "high"}
    with pytest.raises(PolicyValidationError) as exc:
        validate_policy_dict(raw)
    assert "unsupported policy version" in str(exc.value).lower()


def test_invalid_fail_on_threshold_rejected():
    """Strictness: Reject invalid fail_on severity."""
    raw = {"version": "1.0", "dialect": "mysql", "fail_on": "catastrophic"}
    with pytest.raises(PolicyValidationError) as exc:
        validate_policy_dict(raw)
    assert "invalid fail_on threshold" in str(exc.value).lower()


def test_unknown_rule_id_rejected():
    """Strictness: Reject unknown rule ID in policy.rules."""
    raw = {
        "version": "1.0",
        "dialect": "mysql",
        "fail_on": "high",
        "policy": {
            "rules": {
                "SG-999": {"enabled": True, "severity": "high"}
            }
        }
    }
    with pytest.raises(PolicyValidationError) as exc:
        validate_policy_dict(raw)
    assert "unknown rule id 'sg-999'" in str(exc.value).lower()


def test_invalid_rule_severity_rejected():
    """Strictness: Reject invalid severity value inside a rule."""
    raw = {
        "version": "1.0",
        "dialect": "mysql",
        "fail_on": "high",
        "policy": {
            "rules": {
                "SG-001": {"severity": "blocker"}
            }
        }
    }
    with pytest.raises(PolicyValidationError) as exc:
        validate_policy_dict(raw)
    assert "invalid severity 'blocker'" in str(exc.value).lower()


def test_non_positive_workload_volume_rejected():
    """Strictness: Workload row volumes must be positive integers, rejecting negatives, zero, booleans, and floats."""
    # Test negative integer
    raw_neg = {
        "version": "1.0",
        "dialect": "mysql",
        "fail_on": "high",
        "policy": {"workload": {"projected_row_volumes": {"orders": -500}}}
    }
    with pytest.raises(PolicyValidationError) as exc:
        validate_policy_dict(raw_neg)
    assert "positive integer" in str(exc.value).lower()

    # Test zero
    raw_zero = {
        "version": "1.0",
        "dialect": "mysql",
        "fail_on": "high",
        "policy": {"workload": {"projected_row_volumes": {"orders": 0}}}
    }
    with pytest.raises(PolicyValidationError) as exc:
        validate_policy_dict(raw_zero)
    assert "positive integer" in str(exc.value).lower()

    # Test boolean (in Python isinstance(True, int) is True, must be rejected)
    raw_bool = {
        "version": "1.0",
        "dialect": "mysql",
        "fail_on": "high",
        "policy": {"workload": {"projected_row_volumes": {"orders": True}}}
    }
    with pytest.raises(PolicyValidationError) as exc:
        validate_policy_dict(raw_bool)
    assert "positive integer" in str(exc.value).lower()

    # Test float
    raw_float = {
        "version": "1.0",
        "dialect": "mysql",
        "fail_on": "high",
        "policy": {"workload": {"projected_row_volumes": {"orders": 5000.5}}}
    }
    with pytest.raises(PolicyValidationError) as exc:
        validate_policy_dict(raw_float)
    assert "positive integer" in str(exc.value).lower()


def test_duplicate_keys_in_yaml_rejected(tmp_path):
    """Verify duplicate mapping keys in YAML are rejected with PolicyValidationError."""
    dup_file = tmp_path / "duplicate_rule.yaml"
    content = """
version: "1.0"
dialect: mysql
fail_on: high
policy:
  rules:
    SG-001:
      enabled: true
      severity: high
    SG-001:
      enabled: false
      severity: low
"""
    dup_file.write_text(content, encoding="utf-8")
    with pytest.raises(PolicyValidationError) as exc:
        load_policy(str(dup_file))
    assert "duplicate key" in str(exc.value).lower()
    assert "sg-001" in str(exc.value).lower()


def test_unquoted_version_float_accepted(tmp_path):
    """Verify unquoted version: 1.0 (parsed as float 1.0) is accepted and normalized."""
    unquoted_file = tmp_path / "unquoted_version.yaml"
    unquoted_file.write_text("version: 1.0\ndialect: mysql\nfail_on: high\n", encoding="utf-8")
    config = load_policy(str(unquoted_file))
    assert config.fail_on == "high"


def test_unsupported_version_float_rejected(tmp_path):
    """Verify unquoted version: 2.0 (parsed as float 2.0) is rejected."""
    bad_ver_file = tmp_path / "bad_version.yaml"
    bad_ver_file.write_text("version: 2.0\ndialect: mysql\nfail_on: high\n", encoding="utf-8")
    with pytest.raises(PolicyValidationError) as exc:
        load_policy(str(bad_ver_file))
    assert "unsupported policy version" in str(exc.value).lower()


def test_rule_id_case_insensitivity(tmp_path):
    """Verify lowercase rule IDs like sg-001 are accepted and normalized to uppercase."""
    case_file = tmp_path / "lowercase_rules.yaml"
    content = """
version: "1.0"
dialect: mysql
fail_on: high
policy:
  rules:
    sg-001:
      enabled: false
      severity: low
"""
    case_file.write_text(content, encoding="utf-8")
    config = load_policy(str(case_file))
    assert "SG-001" in config.disabled_rules
    assert config.severity_overrides.get("SG-001") == "low"


def test_severity_override_in_yaml_affects_should_fail(tmp_path):
    """Verify overriding rule severity in YAML changes finding severity and affects should_fail()."""
    # Override SG-001 from medium to critical
    policy_file = tmp_path / "override_critical.yaml"
    content = """
version: "1.0"
dialect: mysql
fail_on: critical
policy:
  rules:
    SG-001:
      enabled: true
      severity: critical
"""
    policy_file.write_text(content, encoding="utf-8")
    config = load_policy(str(policy_file))

    sql = "CREATE TABLE orders (item_name VARCHAR(100));"
    schema = parse_mysql_ddl(sql)
    findings = check_missing_primary_key(schema, config)
    assert len(findings) == 1
    assert findings[0].severity == "critical"
    # Because finding is critical and fail_on is critical, should_fail must be True
    assert config.should_fail(findings) is True

    # Now override SG-001 to low with fail_on: high -> should_fail must be False
    policy_file_low = tmp_path / "override_low.yaml"
    content_low = """
version: "1.0"
dialect: mysql
fail_on: high
policy:
  rules:
    SG-001:
      enabled: true
      severity: low
"""
    policy_file_low.write_text(content_low, encoding="utf-8")
    config_low = load_policy(str(policy_file_low))
    findings_low = check_missing_primary_key(schema, config_low)
    assert findings_low[0].severity == "low"
    assert config_low.should_fail(findings_low) is False


def test_enabled_false_removes_rule_findings(tmp_path):
    """Verify enabled: false excludes the rule from execution in AuditEngine."""
    from auditor.engine import AuditEngine

    policy_file = tmp_path / "disable_sg001.yaml"
    content = """
version: "1.0"
dialect: mysql
fail_on: high
policy:
  rules:
    SG-001:
      enabled: false
"""
    policy_file.write_text(content, encoding="utf-8")
    config = load_policy(str(policy_file))

    sql = "CREATE TABLE no_pk_table (msg TEXT);"
    schema = parse_mysql_ddl(sql)
    engine = AuditEngine(config=config)
    findings, _failed = engine.run(schema)

    # SG-001 should not have been executed
    sg001_findings = [f for f in findings if f.rule_id == "SG-001"]
    assert len(sg001_findings) == 0


def test_workload_entry_undeclared_table_produces_warning():
    """Verify workload entry naming a table that doesn't exist produces a warning, not an error."""
    from auditor.engine import AuditEngine

    config = load_policy("schemaguardian.yaml")
    # schemaguardian.yaml specifies workload for 'orders' and 'telemetry_events'
    sql = "CREATE TABLE customers (id INT PRIMARY KEY);"
    schema = parse_mysql_ddl(sql)

    engine = AuditEngine(config=config)
    _findings, _failed = engine.run(schema)

    warnings = [w for w in schema.parse_warnings if "workload assumption" in w.lower()]
    assert len(warnings) >= 1
    assert any("orders" in w for w in warnings)


def test_reproducibility_block_is_default_policy():
    """Verify report reproducibility block accurately reports is_default_policy."""
    from reports.formatter import generate_audit_report

    sql = "CREATE TABLE t (id INT PRIMARY KEY);"
    schema = parse_mysql_ddl(sql)

    # Case 1: Built-in defaults
    default_config = load_policy(None)
    report_default = generate_audit_report(schema, [], is_default_policy=default_config.is_default_policy)
    assert report_default["reproducibility_block"]["is_default_policy"] is True

    # Case 2: Custom policy file
    file_config = load_policy("schemaguardian.yaml")
    report_file = generate_audit_report(schema, [], is_default_policy=file_config.is_default_policy)
    assert report_file["reproducibility_block"]["is_default_policy"] is False


def test_fnmatch_case_insensitive_table_exemption():
    """Verify glob pattern 'staging_*' exempts 'Staging_Orders' and 'staging_audit'."""
    sql = """
    CREATE TABLE Staging_Orders (col1 VARCHAR(50));
    CREATE TABLE real_users (col1 VARCHAR(50));
    """
    schema = parse_mysql_ddl(sql)

    # Policy with staging_* glob
    config = load_policy("schemaguardian.yaml")
    findings = check_missing_primary_key(schema, config)

    flagged_tables = {f.table for f in findings}
    assert "Staging_Orders" not in flagged_tables, "staging_* glob must match Staging_Orders case-insensitively"
    assert "real_users" in flagged_tables


def test_policy_sha256_canonical_stability():
    """Verify policy_sha256 is invariant to key ordering, comments, and whitespace."""
    dict_a = {
        "version": "1.0",
        "dialect": "mysql",
        "fail_on": "high",
        "policy": {
            "rules": {"SG-001": {"enabled": True, "severity": "high"}},
            "exemptions": {"tables_without_pk": ["staging_*"]},
        }
    }

    # Different key insertion order, uppercase casing in string values
    dict_b = {
        "policy": {
            "exemptions": {"tables_without_pk": ["STAGING_*"]},
            "rules": {"SG-001": {"severity": "HIGH", "enabled": True}},
        },
        "fail_on": "HIGH",
        "dialect": "MYSQL",
        "version": "1.0",
    }

    hash_a = compute_policy_sha256(dict_a)
    hash_b = compute_policy_sha256(dict_b)
    assert hash_a == hash_b, "Canonical JSON hashing must produce identical hash across key orders and case"


def test_fail_on_threshold_boundary_cases():
    """Verify gate decision logic: exactly at threshold fails, below threshold passes, never always passes."""
    config_high = load_policy("schemaguardian.yaml")
    config_high.fail_on = "high"

    finding_critical = Finding(
        rule_id="SG-002", title="Unresolved FK", category="integrity",
        severity="critical", rationale="", recommendation="", confidence="detected", limitations=""
    )
    finding_high = Finding(
        rule_id="SG-001", title="Missing PK", category="structural",
        severity="high", rationale="", recommendation="", confidence="detected", limitations=""
    )
    finding_medium = Finding(
        rule_id="SG-003", title="Unindexed FK", category="performance",
        severity="medium", rationale="", recommendation="", confidence="detected", limitations=""
    )

    # 1. Exactly at threshold (high) -> FAILS gate
    assert config_high.should_fail([finding_high]) is True

    # 2. Above threshold (critical with fail_on: high) -> FAILS gate
    assert config_high.should_fail([finding_critical]) is True

    # 3. Strictly below threshold (medium with fail_on: high) -> PASSES gate
    assert config_high.should_fail([finding_medium]) is False

    # 4. fail_on: never -> always passes even with critical findings
    config_never = load_policy("schemaguardian.yaml")
    config_never.fail_on = "never"
    assert config_never.should_fail([finding_critical, finding_high, finding_medium]) is False

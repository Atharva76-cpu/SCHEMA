"""Integration tests for SchemaGuardian CLI Release Gate (invoked via subprocess and main)."""

import json
import os
from pathlib import Path
import subprocess
import sys
from typing import Optional
import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
SAMPLES_DIR = REPO_ROOT / "samples"
GOOD_SCHEMA = str(SAMPLES_DIR / "good_schema.sql")
PROBLEMATIC_SCHEMA = str(SAMPLES_DIR / "problematic_schema.sql")


def run_cli(*args: str, cwd: Optional[Path | str] = None) -> subprocess.CompletedProcess:
    """Helper to invoke CLI in a real subprocess using the current python interpreter and repo root."""
    cmd = [sys.executable, "-m", "schemaguardian", *args]
    return subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        cwd=str(cwd or REPO_ROOT),
    )


def test_cli_exit_0_on_good_schema():
    """Verify clean/compliant schema exits with 0 and reports gate passed."""
    res = run_cli("audit", GOOD_SCHEMA)
    assert res.returncode == 0
    assert "Gate Result       : PASSED (Exit Code 0)" in res.stdout


def test_cli_default_policy_reports_is_default_true():
    """No --policy => built-in defaults; report says is_default_policy true with a non-null policy hash."""
    res = run_cli("audit", GOOD_SCHEMA, "--format", "json")
    assert res.returncode == 0
    data = json.loads(res.stdout)
    assert data["reproducibility_block"]["is_default_policy"] is True
    assert data["reproducibility_block"]["policy_sha256"] is not None
    assert len(data["reproducibility_block"]["policy_sha256"]) == 64
    assert data["source_path"] is None


def test_cli_explicit_policy_reports_is_default_false_and_path():
    """--policy schemaguardian.yaml => is_default_policy false and source_path set to resolved path."""
    res = run_cli("audit", GOOD_SCHEMA, "--policy", "schemaguardian.yaml", "--format", "json")
    # schemaguardian.yaml overrides SG-004 to high, so good_schema fails the gate (exit 1),
    # but the JSON report is still emitted on stdout with source_path set.
    data = json.loads(res.stdout)
    assert data["reproducibility_block"]["is_default_policy"] is False
    assert data["reproducibility_block"]["policy_sha256"] is not None
    assert len(data["reproducibility_block"]["policy_sha256"]) == 64
    assert data["source_path"] is not None
    assert "schemaguardian.yaml" in data["source_path"]


def test_cli_policy_only_sg002_still_runs_other_rules_at_default(tmp_path):
    """A policy listing only SG-002 still runs unlisted registered rules (SG-001, SG-003, SG-004) at default; only enabled: false disables."""
    policy_file = tmp_path / "only_sg002.yaml"
    policy_file.write_text(
        "version: '1.0'\ndialect: mysql\nfail_on: high\npolicy:\n  rules:\n    SG-002:\n      enabled: true\n      severity: critical\n",
        encoding="utf-8",
    )
    res = run_cli("audit", PROBLEMATIC_SCHEMA, "--policy", str(policy_file), "--format", "json")
    # SG-002 is critical and fail_on is high => gate fails (exit 1), but JSON is still on stdout.
    data = json.loads(res.stdout)
    assert data.get("incomplete") is not True
    assert data.get("failed_rules", []) == []
    rule_ids = {f["rule_id"] for f in data["findings"]}
    # SG-002 ran with its override severity
    assert "SG-002" in rule_ids
    sg002 = [f for f in data["findings"] if f["rule_id"] == "SG-002"][0]
    assert sg002["severity"] == "critical"
    # Unlisted registered rules still run at their defaults
    assert "SG-003" in rule_ids
    sg003 = [f for f in data["findings"] if f["rule_id"] == "SG-003"][0]
    assert sg003["severity"] == "medium"  # SG-003 default severity
    assert "SG-004" in rule_ids
    # SG-001 executes at default (this minimal policy has no staging_* exemption,
    # so staging_logs is flagged at default medium severity).
    from models.policy import load_policy
    from parser.sql_parser import parse_mysql_ddl
    from rules.structure import check_missing_primary_key

    cfg = load_policy(str(policy_file))
    schema = parse_mysql_ddl(open(PROBLEMATIC_SCHEMA, encoding="utf-8").read())
    sg001_findings = check_missing_primary_key(schema, cfg)
    assert len(sg001_findings) == 1
    assert sg001_findings[0].rule_id == "SG-001"
    assert sg001_findings[0].table == "staging_logs"
    assert sg001_findings[0].severity == "medium"  # SG-001 default severity


def test_cli_unimplemented_rule_not_in_registry_fails_closed(tmp_path):
    """An enabled rule absent from RULE_REGISTRY fails closed: exit 2, incomplete report."""
    policy_file = tmp_path / "sg009.yaml"
    policy_file.write_text(
        "version: '1.0'\ndialect: mysql\nfail_on: high\npolicy:\n  rules:\n    SG-009:\n      enabled: true\n      severity: critical\n",
        encoding="utf-8",
    )
    res = run_cli("audit", GOOD_SCHEMA, "--policy", str(policy_file), "--format", "json")
    assert res.returncode == 2
    assert "rule SG-009 is not implemented" in res.stderr
    assert "audit incomplete: rule SG-009 failed" in res.stderr
    data = json.loads(res.stdout)
    assert data["incomplete"] is True
    assert "SG-009" in data["failed_rules"]


def test_cli_stub_rule_removed_from_registry_fails_closed(tmp_path):
    """A stub rule (removed from RULE_REGISTRY) enabled in policy fails closed: exit 2."""
    policy_file = tmp_path / "sg005.yaml"
    policy_file.write_text(
        "version: '1.0'\ndialect: mysql\nfail_on: high\npolicy:\n  rules:\n    SG-005:\n      enabled: true\n      severity: low\n",
        encoding="utf-8",
    )
    res = run_cli("audit", GOOD_SCHEMA, "--policy", str(policy_file), "--format", "json")
    assert res.returncode == 2
    assert "rule SG-005 is not implemented" in res.stderr
    assert "audit incomplete: rule SG-005 failed" in res.stderr
    data = json.loads(res.stdout)
    assert data["incomplete"] is True
    assert "SG-005" in data["failed_rules"]


def test_cli_exit_1_on_problematic_schema():
    """Verify schema with high/critical findings exits with 1 when fail_on is high."""
    res = run_cli("audit", PROBLEMATIC_SCHEMA)
    assert res.returncode == 1
    assert "Gate Result       : FAILED (Exit Code 1)" in res.stdout


def test_cli_exit_0_on_problematic_schema_when_fail_on_never(tmp_path):
    """Verify fail_on: never exits 0 on problematic schema, but findings are still printed."""
    policy_file = tmp_path / "never.yaml"
    policy_file.write_text("version: '1.0'\ndialect: mysql\nfail_on: never\n", encoding="utf-8")

    res = run_cli("audit", PROBLEMATIC_SCHEMA, "--policy", str(policy_file))
    assert res.returncode == 0
    assert "Gate Result       : PASSED (Exit Code 0) -- fail_on is set to 'never'." in res.stdout
    assert "Findings (" in res.stdout  # Findings must still be printed


def test_cli_exit_2_on_missing_sql_file():
    """Verify non-existent schema file exits with 2 and prints error to stderr."""
    res = run_cli("audit", str(REPO_ROOT / "non_existent_schema.sql"))
    assert res.returncode == 2
    assert "Error: Schema file not found" in res.stderr


def test_cli_exit_2_on_malformed_sql(tmp_path):
    """Verify malformed SQL DDL exits with 2 and prints parse error to stderr."""
    bad_sql = tmp_path / "syntax_error.sql"
    bad_sql.write_text("CREATE TABLE (id INT);", encoding="utf-8")

    res = run_cli("audit", str(bad_sql))
    assert res.returncode == 2
    assert "Parse Error" in res.stderr


def test_cli_exit_2_on_missing_policy_file(tmp_path):
    """Verify given-but-missing policy file exits with 2 with no fallback."""
    missing_pol = tmp_path / "missing_policy.yaml"
    res = run_cli("audit", GOOD_SCHEMA, "--policy", str(missing_pol))
    assert res.returncode == 2
    assert "Policy Error: Policy file not found" in res.stderr


def test_cli_exit_2_on_invalid_policy(tmp_path):
    """Verify invalid policy file exits with 2 and prints validation error to stderr."""
    invalid_policy = tmp_path / "invalid.yaml"
    invalid_policy.write_text("version: '1.0'\ndialect: mysql\nfail_on: invalid_severity\n", encoding="utf-8")

    res = run_cli("audit", GOOD_SCHEMA, "--policy", str(invalid_policy))
    assert res.returncode == 2
    assert "Policy Error" in res.stderr


def test_cli_exit_2_on_bad_now_timestamp():
    """Verify invalid ISO 8601 timestamp passed to --now exits with 2."""
    res = run_cli("audit", GOOD_SCHEMA, "--now", "not-a-timestamp")
    assert res.returncode == 2
    assert "Invalid ISO 8601 timestamp" in res.stderr


def test_cli_exit_2_on_empty_now_timestamp():
    """Verify empty string passed to --now exits with 2."""
    res = run_cli("audit", GOOD_SCHEMA, "--now", "")
    assert res.returncode == 2
    assert "Invalid ISO 8601 timestamp for --now" in res.stderr


def test_cli_json_format_stdout_parses_cleanly():
    """Verify --format json outputs strictly valid JSON on stdout, with warnings on stderr."""
    res = run_cli("audit", GOOD_SCHEMA, "--format", "json")
    assert res.returncode == 0
    # Must parse cleanly with json.loads
    data = json.loads(res.stdout)
    assert data["report_version"] == "1.0"
    assert data["tool"] == "SchemaGuardian"
    assert "summary" in data
    assert "reproducibility_block" in data


def test_cli_byte_identical_json_with_same_now():
    """Verify identical input with identical --now gives byte-identical JSON."""
    now_ts = "2026-11-23T12:00:00Z"
    res1 = run_cli("audit", GOOD_SCHEMA, "--format", "json", "--now", now_ts)
    res2 = run_cli("audit", GOOD_SCHEMA, "--format", "json", "--now", now_ts)

    assert res1.returncode == 0
    assert res2.returncode == 0
    assert res1.stdout == res2.stdout, "Subprocess JSON output must be byte-identical when --now is fixed"


def test_cli_policy_severity_override_flips_exit_code(tmp_path):
    """Verify a policy severity override flips the CLI exit code between 0 and 1."""
    # 1. Base run on good_schema has only medium findings (SG-004 email, password_hash) -> exits 0 with fail_on: high
    res_base = run_cli("audit", GOOD_SCHEMA)
    assert res_base.returncode == 0

    # 2. Override SG-004 to critical in policy with fail_on: critical -> exit code flips to 1!
    override_policy = tmp_path / "flip.yaml"
    override_policy.write_text(
        "version: '1.0'\ndialect: mysql\nfail_on: critical\npolicy:\n  rules:\n    SG-004:\n      enabled: true\n      severity: critical\n",
        encoding="utf-8"
    )
    res_overridden = run_cli("audit", GOOD_SCHEMA, "--policy", str(override_policy))
    assert res_overridden.returncode == 1
    assert "Gate Result       : FAILED (Exit Code 1)" in res_overridden.stdout


def test_cli_warnings_go_to_stderr_in_both_formats(tmp_path):
    """Verify warnings go to stderr in both text and json formats, and json stdout stays pure JSON."""
    policy_file = tmp_path / "warn_policy.yaml"
    policy_file.write_text(
        "version: '1.0'\ndialect: mysql\nfail_on: high\npolicy:\n  workload:\n    projected_row_volumes:\n      undeclared_table_xyz: 1000\n",
        encoding="utf-8"
    )

    # 1. Text format: Warning should be in stderr
    res_text = run_cli("audit", GOOD_SCHEMA, "--policy", str(policy_file), "--format", "text")
    assert res_text.returncode == 0
    assert "Warning: Workload assumption references undeclared table 'undeclared_table_xyz'." in res_text.stderr

    # 2. JSON format: Warning should be in stderr, stdout must remain strictly parseable JSON
    res_json = run_cli("audit", GOOD_SCHEMA, "--policy", str(policy_file), "--format", "json")
    assert res_json.returncode == 0
    assert "Warning: Workload assumption references undeclared table 'undeclared_table_xyz'." in res_json.stderr
    parsed = json.loads(res_json.stdout)
    assert "reproducibility_block" in parsed


def test_cli_broken_rule_fails_closed_and_marks_incomplete(monkeypatch, capsys):
    """Ensure a crashing rule fails closed: exit 2, report marked incomplete."""
    from rules import RULE_REGISTRY
    import schemaguardian.cli as cli

    def broken_rule(schema, config):
        raise RuntimeError("Deliberately broken rule failure")

    monkeypatch.setitem(RULE_REGISTRY, "SG-001", broken_rule)

    code = cli.main(["audit", GOOD_SCHEMA, "--format", "json"])
    assert code == 2

    captured = capsys.readouterr()
    assert "Warning: Rule 'SG-001' failed to execute: RuntimeError: Deliberately broken rule failure" in captured.err
    assert "audit incomplete: rule SG-001 failed" in captured.err
    data = json.loads(captured.out)
    assert data["incomplete"] is True
    assert data["failed_rules"] == ["SG-001"]
    assert any("SG-001" in w for w in data["parse_warnings"])


def test_cli_internal_error_prints_to_stderr_and_exits_2(monkeypatch, capsys):
    """Verify unexpected exception in the audit path prints 'internal error: <type>: <message>' to stderr and exits 2."""
    import schemaguardian.cli as cli

    def crashing_run(self, schema):
        raise MemoryError("Simulated unexpected engine crash")

    monkeypatch.setattr("auditor.engine.AuditEngine.run", crashing_run)

    code = cli.main(["audit", GOOD_SCHEMA])
    assert code == 2

    captured = capsys.readouterr()
    assert "internal error: MemoryError: Simulated unexpected engine crash" in captured.err

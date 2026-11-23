"""Tests for SchemaGuardian fixture comparison."""

import json
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURES_DIR = REPO_ROOT / "tests" / "fixtures"


def run_audit(schema_path: str) -> dict:
    """Run audit on a schema file and return the parsed JSON findings."""
    cmd = [sys.executable, "-m", "schemaguardian", "audit", schema_path, "--format", "json"]
    result = subprocess.run(cmd, capture_output=True, text=True, cwd=str(REPO_ROOT))
    assert result.returncode in (0, 1, 2), f"Audit failed with exit code {result.returncode}: {result.stderr}"
    data = json.loads(result.stdout)
    return data


def _find_finding(data: dict, rule_id: str, table: str | None, column: str | None) -> dict | None:
    """Find a finding matching rule_id, table, and/or column."""
    for f in data.get("findings", []):
        if f.get("rule_id") == rule_id:
            if f.get("table") == table and f.get("column") == column:
                return f
        if f.get("rule_id") == rule_id and f.get("table") == table and (column is None or f.get("column") == column):
            return f
    return None


def test_fixtures_clean() -> None:
    """Clean schema: no new findings (or only those expected)."""
    data = run_audit("tests/fixtures/clean_schema.sql")
    expected_path = FIXTURES_DIR / "clean_schema_expected.json"
    assert expected_path.exists(), f"Expected file not found: {expected_path}"

    with open(expected_path, encoding="utf-8") as f:
        expected = json.load(f)

    # Compare fingerprints only
    actual_fps = {f["fingerprint"] for f in data["findings"]}
    expected_fps = {e["fingerprint"] for e in expected}
    assert actual_fps == expected_fps, (
        f"Fingerprint mismatch for clean schema:\n  actual:   {actual_fps}\n  expected: {expected_fps}"
    )


def test_fixtures_missing_pk_unk_indexed() -> None:
    """Missing PK + unindexed FK schema findings."""
    data = run_audit("tests/fixtures/missing_pk_unindexed_fk.sql")
    expected_path = FIXTURES_DIR / "missing_pk_unk_indexed_expected.json"
    assert expected_path.exists(), f"Expected file not found: {expected_path}"

    with open(expected_path, encoding="utf-8") as f:
        expected = json.load(f)

    actual_fps = {f["fingerprint"] for f in data["findings"]}
    expected_fps = {e["fingerprint"] for e in expected}
    assert actual_fps == expected_fps, (
        f"Fingerprint mismatch for missing_pk_unk_indexed schema:\n  actual:   {actual_fps}\n  expected: {expected_fps}"
    )


def test_fixtures_sensitive_cols() -> None:
    """Sensitive columns schema findings."""
    data = run_audit("tests/fixtures/sensitive_cols.sql")
    expected_path = FIXTURES_DIR / "sensitive_cols_expected.json"
    assert expected_path.exists(), f"Expected file not found: {expected_path}"

    with open(expected_path, encoding="utf-8") as f:
        expected = json.load(f)

    actual_fps = {f["fingerprint"] for f in data["findings"]}
    expected_fps = {e["fingerprint"] for e in expected}
    assert actual_fps == expected_fps, (
        f"Fingerprint mismatch for sensitive_cols schema:\n  actual:   {actual_fps}\n  expected: {expected_fps}"
    )
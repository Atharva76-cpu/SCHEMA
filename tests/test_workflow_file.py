"""Tests for SchemaGuardian GitHub Action workflow file."""

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
WORKFLOW_PATH = REPO_ROOT / ".github" / "workflows" / "schema-gate.yml"


def test_workflow_trigger_paths() -> None:
    """Verify the workflow triggers on .sql file changes."""
    assert WORKFLOW_PATH.exists(), f"Workflow file not found: {WORKFLOW_PATH}"

    content = WORKFLOW_PATH.read_text(encoding="utf-8")
    assert "on:" in content
    assert "pull_request:" in content
    assert "**.sql" in content


def test_workflow_python_version() -> None:
    """Verify the workflow uses Python 3.11."""
    content = WORKFLOW_PATH.read_text(encoding="utf-8")
    assert "3.11" in content


def test_workflow_smoke_test() -> None:
    """Verify the smoke test step exists."""
    content = WORKFLOW_PATH.read_text(encoding="utf-8")
    assert "good_schema.sql" in content


def test_workflow_audit_command() -> None:
    """Verify the audit command is present in the workflow."""
    content = WORKFLOW_PATH.read_text(encoding="utf-8")
    assert "schemaguardian audit" in content


def test_workflow_policy_flag() -> None:
    """Verify the --policy flag is used in the audit command."""
    content = WORKFLOW_PATH.read_text(encoding="utf-8")
    assert "--policy schemaguardian.yaml" in content
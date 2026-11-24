"""Tests for SchemaGuardian baseline writer subcommand."""

import json
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SAMPLES_DIR = REPO_ROOT / "samples"
GOOD_SCHEMA = str(SAMPLES_DIR / "good_schema.sql")
PROBLEMATIC_SCHEMA = str(SAMPLES_DIR / "problematic_schema.sql")


def run_cli(*args: str, cwd: str | None = None) -> subprocess.CompletedProcess:
    """Helper to invoke CLI in a real subprocess."""
    cmd = [sys.executable, "-m", "schemaguardian", *args]
    return subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        cwd=str(cwd or REPO_ROOT),
    )


def test_baseline_basic_write(tmp_path: Path) -> None:
    """Verify baseline command writes a valid JSON file with expected keys."""
    out = tmp_path / "baseline_test_output.json"
    # Remove if exists from a prior run
    if out.exists():
        out.unlink()

    res = run_cli("baseline", GOOD_SCHEMA, "--output", str(out))
    assert res.returncode == 0, f"Expected exit 0, got {res.returncode}. stderr: {res.stderr}"

    assert out.exists(), "Output file should exist"

    with open(out, encoding="utf-8") as f:
        data = json.load(f)

    assert data["baseline_version"] == "1"
    assert "fingerprints" in data
    assert "reproducibility_block" in data
    assert isinstance(data["fingerprints"], list)
    # Fingerprints should be sorted
    assert data["fingerprints"] == sorted(data["fingerprints"])


def test_baseline_fingerprints_match_audit_json(tmp_path: Path) -> None:
    """Verify baseline fingerprints match audit --format json fingerprints (sorted)."""
    baseline_path = tmp_path / "baseline_fp_match.json"

    # Run audit with json format to get reference fingerprints
    audit_res = run_cli("audit", GOOD_SCHEMA, "--format", "json")
    assert audit_res.returncode == 0, f"Audit failed: {audit_res.stderr}"

    # Run baseline and compare
    res = run_cli("baseline", GOOD_SCHEMA, "--output", str(baseline_path))
    assert res.returncode == 0, f"Baseline exit code: {res.returncode}, stderr: {res.stderr}"

    with open(baseline_path, encoding="utf-8") as f:
        baseline_data = json.load(f)

    audit_json = json.loads(audit_res.stdout)
    audit_fingerprints = sorted(
        f["fingerprint"] for f in audit_json.get("findings", [])
    )

    baseline_fingerprints = baseline_data["fingerprints"]

    assert baseline_fingerprints == audit_fingerprints, (
        f"Fingerprints mismatch:\n  baseline: {baseline_fingerprints}\n  audit:  {audit_fingerprints}"
    )


def _make_incomplete_policy(tmp_path: Path) -> Path:
    """Create a policy that enables an unimplemented rule (SG-009) to trigger incomplete."""
    policy_file = tmp_path / "sg009.yaml"
    policy_file.write_text(
        "version: '1.0'\ndialect: mysql\nfail_on: high\npolicy:\n  rules:\n    SG-009:\n      enabled: true\n      severity: critical\n",
        encoding="utf-8",
    )
    return policy_file


def test_baseline_incomplete_gives_exit2_no_file(tmp_path: Path) -> None:
    """Verify incomplete audit exits 2 and writes no baseline file."""
    baseline_path = tmp_path / "baseline_incomplete.json"

    # Remove if exists
    if baseline_path.exists():
        baseline_path.unlink()

    # Use a policy that enables unimplemented rule SG-009 to trigger incomplete
    policy_file = _make_incomplete_policy(tmp_path)
    res = run_cli("baseline", GOOD_SCHEMA, "--output", str(baseline_path), "--policy", str(policy_file))
    assert res.returncode == 2, f"Expected exit 2 for incomplete audit, got {res.returncode}. stderr: {res.stderr}"

    # File should not have been written
    assert not baseline_path.exists(), "Baseline file should not be written on incomplete audit"

    # Stderr should contain the audit incomplete message
    assert "audit incomplete" in res.stderr


def test_baseline_missing_input_file_exit2(tmp_path: Path) -> None:
    """Verify missing schema file gives exit 2."""
    baseline_path = tmp_path / "baseline_missing_nonexistent.json"

    res = run_cli("baseline", "non_existent_schema.sql", "--output", str(baseline_path))
    assert res.returncode == 2, f"Expected exit 2 for missing input file, got {res.returncode}"
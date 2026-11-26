"""Regression tests for fixed bugs and Streamlit app pipeline helpers."""

import json
import subprocess
import sys
from pathlib import Path

from models.policy import load_policy
from parser.sql_parser import parse_mysql_ddl
from rules.performance import check_foreign_key_indexes
from app import _parse_baseline_json, _parse_uploaded_policy, _run_audit_pipeline

REPO_ROOT = Path(__file__).resolve().parent.parent
GOOD_SCHEMA = str(REPO_ROOT / "samples" / "good_schema.sql")
PROBLEMATIC_SCHEMA = str(REPO_ROOT / "samples" / "problematic_schema.sql")
POLICY_PATH = str(REPO_ROOT / "schemaguardian.yaml")


def test_sg003_recommendation_interpolates_table_and_columns() -> None:
    sql = """
    CREATE TABLE parent (id INT PRIMARY KEY);
    CREATE TABLE child (
        id INT PRIMARY KEY,
        parent_id INT,
        FOREIGN KEY (parent_id) REFERENCES parent(id)
    );
    """
    schema = parse_mysql_ddl(sql)
    findings = check_foreign_key_indexes(schema, load_policy(None))
    assert len(findings) == 1
    rec = findings[0].recommendation
    assert "idx_child_parent_id" in rec
    assert "{table_name" not in rec


def test_baseline_summary_excludes_baselined_findings(tmp_path: Path) -> None:
    baseline_path = tmp_path / "baseline.json"
    gen = subprocess.run(
        [sys.executable, "-m", "schemaguardian", "baseline", GOOD_SCHEMA, "--output", str(baseline_path)],
        capture_output=True,
        text=True,
        cwd=str(REPO_ROOT),
    )
    assert gen.returncode == 0, gen.stderr

    baseline_data = json.loads(baseline_path.read_text(encoding="utf-8"))
    assert baseline_data["reproducibility_block"]["timestamp_utc"] is not None

    audit = subprocess.run(
        [
            sys.executable,
            "-m",
            "schemaguardian",
            "audit",
            GOOD_SCHEMA,
            "--baseline",
            str(baseline_path),
            "--format",
            "json",
        ],
        capture_output=True,
        text=True,
        cwd=str(REPO_ROOT),
    )
    assert audit.returncode == 0, audit.stderr
    report = json.loads(audit.stdout)
    assert len(report["findings"]) == 2
    assert all(f["baselined"] is True for f in report["findings"])
    assert report["summary"]["findings_total"] == 0
    assert report["summary"]["by_severity"] == {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "informational": 0,
    }


def test_baseline_policy_sha256_matches_audit(tmp_path: Path) -> None:
    baseline_path = tmp_path / "baseline.json"
    gen = subprocess.run(
        [
            sys.executable,
            "-m",
            "schemaguardian",
            "baseline",
            GOOD_SCHEMA,
            "--policy",
            POLICY_PATH,
            "--output",
            str(baseline_path),
            "--now",
            "2026-11-26T12:00:00Z",
        ],
        capture_output=True,
        text=True,
        cwd=str(REPO_ROOT),
    )
    assert gen.returncode == 0, gen.stderr

    audit = subprocess.run(
        [
            sys.executable,
            "-m",
            "schemaguardian",
            "audit",
            GOOD_SCHEMA,
            "--policy",
            POLICY_PATH,
            "--format",
            "json",
            "--now",
            "2026-11-26T12:00:00Z",
        ],
        capture_output=True,
        text=True,
        cwd=str(REPO_ROOT),
    )
    assert audit.returncode == 1, audit.stderr

    b_data = json.loads(baseline_path.read_text(encoding="utf-8"))
    a_data = json.loads(audit.stdout)
    assert b_data["reproducibility_block"]["policy_sha256"] == a_data["reproducibility_block"]["policy_sha256"]


def test_app_pipeline_and_helpers() -> None:
    sql_text = Path(PROBLEMATIC_SCHEMA).read_text(encoding="utf-8")
    policy_text = Path(POLICY_PATH).read_text(encoding="utf-8")
    config, raw_policy = _parse_uploaded_policy(policy_text)
    result = _run_audit_pipeline(
        sql_text=sql_text,
        source_name="problematic_schema.sql",
        config=config,
        policy_content=raw_policy,
        source_path=POLICY_PATH,
        baselined_fps=set(),
    )
    assert result["gate_failed"] is True
    assert result["failing_count"] > 0
    parsed_fps = _parse_baseline_json(result["baseline_json"])
    assert len(parsed_fps) == len(result["findings"])

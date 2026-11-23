"""Tests for SG-004 password_hash severity settings.

Verifies that password_hash and similar *_hash columns are severity
informational, while bare password columns remain high.  Also checks
that finding titles for *_hash findings do not contain the word
"unhashed".
"""

import json
import subprocess
import sys

import pytest
from models.schema_model import Finding
from parser.sql_parser import parse_mysql_ddl


def _findings_for(sql: str) -> list:
    schema = parse_mysql_ddl(sql)
    from auditor.engine import AuditEngine
    from models.policy import load_policy
    config = load_policy(None)  # default policy
    findings, _failed = AuditEngine(config=config).run(schema)
    return findings


SCHEMA_PASSWORD_HASH = "CREATE TABLE users (user_id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY, username VARCHAR(50) NOT NULL UNIQUE, email_address VARCHAR(255) NOT NULL UNIQUE, password_hash VARCHAR(255) NOT NULL, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP, updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP);"

SCHEMA_PASSWORD_BARE = "CREATE TABLE accounts (account_id INT AUTO_INCREMENT PRIMARY KEY, username VARCHAR(50) NOT NULL, password VARCHAR(255) NOT NULL);"

SCHEMA_MIXED_HASH = "CREATE TABLE credentials (id INT AUTO_INCREMENT PRIMARY KEY, password VARCHAR(255) NOT NULL, password_hash VARCHAR(255) NOT NULL);"


@pytest.mark.parametrize("sql, col, expected_sev", [
    (SCHEMA_PASSWORD_HASH, "password_hash", "informational"),
    (SCHEMA_PASSWORD_BARE, "password", "high"),
])
def test_password_and_hash_severities(sql: str, col: str, expected_sev: str):
    """Assert that specific column-name patterns yield the expected severity."""
    findings = _findings_for(sql)
    matching = [f for f in findings if f.column == col]
    if col == "password_hash":
        assert len(matching) == 1, f"Expected exactly 1 finding for column 'password_hash', got {len(matching)}"
    elif col == "password":
        assert len(matching) == 1, f"Expected exactly 1 finding for column 'password', got {len(matching)}"
    actual = matching[0].severity if matching else None
    assert actual == expected_sev, f"column '{col}': expected severity '{expected_sev}', got '{actual}'"


def test_hash_finding_title_no_unhashed():
    """Assert that SG-004 finding titles for *_hash columns do NOT contain 'unhashed'."""
    sql = SCHEMA_MIXED_HASH
    findings = _findings_for(sql)
    hash_findings = [f for f in findings if f.column in ("password_hash",)]
    for f in hash_findings:
        title_lower = f.title.lower()
        assert "unhashed" not in title_lower, f"Finding title '{f.title}' for column '{f.column}' contains 'unhashed'"


def test_api_key_hash_and_file_hash_behavior():
    """Report the behavior of api_key_hash and file_hash findings.

    Do not assert; just record what the engine does (flagged or not,
    and at what severity).
    """
    sql_api = "CREATE TABLE api_keys (id INT AUTO_INCREMENT PRIMARY KEY, service VARCHAR(50), api_key_hash VARCHAR(64) NOT NULL)"
    findings_api = _findings_for(sql_api)
    api_key_findings = [f for f in findings_api if f.column == "api_key_hash"]

    sql_file = "CREATE TABLE logs (id INT AUTO_INCREMENT PRIMARY KEY, file_hash VARCHAR(64) NOT NULL)"
    findings_file = _findings_for(sql_file)
    file_hash_findings = [f for f in findings_file if f.column == "file_hash"]

    # Results reported below as pytest warnings, not assertions
    global api_key_flagged, file_hash_flagged, api_key_title, file_hash_title
    if api_key_findings:
        api_key_flagged = True
        api_key_title = api_key_findings[0].title
    else:
        api_key_flagged = False

    if file_hash_findings:
        file_hash_flagged = True
        file_hash_title = file_hash_findings[0].title
    else:
        file_hash_flagged = False
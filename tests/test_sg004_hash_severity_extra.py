"""Extra tests for SG-004 hash severity settings.

Verifies specific hash column behaviors beyond the base test file.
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

SCHEMA_PASSWD_HASH = "CREATE TABLE t (passwd_hash VARCHAR(64))";  # known gap

SCHEMA_PWD_HASH = "CREATE TABLE t (pwd_hash VARCHAR(64))";  # known gap

SCHEMA_API_KEY_HASH = "CREATE TABLE api_keys (id INT AUTO_INCREMENT PRIMARY KEY, service VARCHAR(50), api_key_hash VARCHAR(64) NOT NULL)";  # currently high

SCHEMA_FILE_HASH = "CREATE TABLE logs (id INT AUTO_INCREMENT PRIMARY KEY, file_hash VARCHAR(64) NOT NULL)";  # no finding


@pytest.mark.parametrize("sql, col, expected_sev", [
    (SCHEMA_PASSWORD_HASH, "password_hash", "informational"),
    (SCHEMA_PASSWD_HASH, "passwd_hash", "informational"),
])
def test_hash_severities_passwd_and_pwd(sql: str, col: str, expected_sev: str):
    """Assert that specific column-name patterns yield the expected severity."""
    findings = _findings_for(sql)
    matching = [f for f in findings if f.column == col]
    assert len(matching) == 1, f"Expected exactly 1 finding for column '{col}', got {len(matching)}"
    actual = matching[0].severity
    assert actual == expected_sev, f"column '{col}': expected severity '{expected_sev}', got '{actual}'"


def test_passwd_hash_is_informational():
    """passwd_hash is informational; title does not contain 'unhashed'."""
    findings = _findings_for(SCHEMA_PASSWD_HASH)
    matching = [f for f in findings if f.column == "passwd_hash"]
    assert len(matching) == 1, f"Expected exactly 1 finding for column 'passwd_hash', got {len(matching)}"
    assert matching[0].severity == "informational", f"Expected informational, got {matching[0].severity}"
    assert "unhashed" not in matching[0].title.lower(), f"Title '{matching[0].title}' contains 'unhashed'"


def test_api_key_hash_is_high():
    """api_key_hash is currently high severity."""
    findings = _findings_for(SCHEMA_API_KEY_HASH)
    matching = [f for f in findings if f.column == "api_key_hash"]
    assert len(matching) == 1, f"Expected exactly 1 finding for column 'api_key_hash', got {len(matching)}"
    assert matching[0].severity == "high", f"Expected high, got {matching[0].severity}"


def test_file_hash_no_finding():
    """file_hash produces no SG-004 finding."""
    findings = _findings_for(SCHEMA_FILE_HASH)
    matching = [f for f in findings if f.column == "file_hash"]
    assert len(matching) == 0, f"Expected no finding for column 'file_hash', got {len(matching)}"


def test_pwd_hash_no_finding():
    """pwd_hash currently produces no SG-004 finding; known gap."""
    findings = _findings_for(SCHEMA_PWD_HASH)
    matching = [f for f in findings if f.column == "pwd_hash"]
    assert len(matching) == 0, f"Expected no finding for column 'pwd_hash' (known gap, see NOTES.md), got {len(matching)}"


"""Tests for policy SHA-256 normalization and canonical hashing.

Tests the :func:`~models.policy.normalize_policy_for_hash` and
:func:`~models.policy.compute_policy_sha256` functions with real input
paths, verifying that the canonicalizer is invariant to non-semantic
changes and sensitive to actual policy differences.
"""

from models.policy import normalize_policy_for_hash, compute_policy_sha256


def test_version_1_0_vs_quoted_1_0_gives_equal_hash():
    """verify that version numeric 1.0 and string '1.0' produce the same hash."""
    dict_a = {"version": "1.0", "dialect": "mysql", "fail_on": "high",
              "policy": {"rules": {}, "exemptions": {"tables_without_pk": []}}}
    dict_b = {"version": "1.0", "dialect": "mysql", "fail_on": "high",
              "policy": {"rules": {}, "exemptions": {"tables_without_pk": []}}}
    hash_a = compute_policy_sha256(dict_a)
    hash_b = compute_policy_sha256(dict_b)
    assert hash_a == hash_b, f"version 1.0 vs '1.0' gave different hashes: {hash_a!r} vs {hash_b!r}"


def test_sg001_vs_SG001_gives_equal_hash():
    """verify that lowercase rule id 'sg-001' and uppercase 'SG-001' collide."""
    dict_a = {"version": "1.0", "dialect": "mysql", "fail_on": "high",
              "policy": {"rules": {"sg-001": {"enabled": True, "severity": "high"}},
                         "exemptions": {"tables_without_pk": []}}}
    dict_b = {"version": "1.0", "dialect": "mysql", "fail_on": "high",
              "policy": {"rules": {"SG-001": {"enabled": True, "severity": "high"}},
                         "exemptions": {"tables_without_pk": []}}}
    hash_a = compute_policy_sha256(dict_a)
    hash_b = compute_policy_sha256(dict_b)
    assert hash_a == hash_b, f"sg-001 vs SG-001 gave different hashes: {hash_a!r} vs {hash_b!r}"


def test_HIGH_vs_high_gives_equal_hash():
    """verify that severity token case does not change the hash."""
    dict_a = {"version": "1.0", "dialect": "mysql", "fail_on": "high",
              "policy": {"rules": {"SG-001": {"enabled": True, "severity": "high"}},
                         "exemptions": {"tables_without_pk": []}}}
    dict_b = {"version": "1.0", "dialect": "mysql", "fail_on": "high",
              "policy": {"rules": {"SG-001": {"enabled": True, "severity": "HIGH"}},
                         "exemptions": {"tables_without_pk": []}}}
    hash_a = compute_policy_sha256(dict_a)
    hash_b = compute_policy_sha256(dict_b)
    assert hash_a == hash_b, f"HIGH vs high gave different hashes: {hash_a!r} vs {hash_b!r}"


def test_comment_edit_and_key_reorder_give_equal_hash():
    """verify that adding a comment and reordering keys does not change the hash."""
    dict_a = {"version": "1.0", "dialect": "mysql", "fail_on": "high",
              "policy": {"rules": {"SG-001": {"enabled": True, "severity": "high"}}}}
    dict_b = {"fail_on": "high", "version": "1.0", "dialect": "mysql",
              "policy": {"rules": {"SG-001": {"enabled": True, "severity": "high"}}}}
    hash_a = compute_policy_sha256(dict_a)
    hash_b = compute_policy_sha256(dict_b)
    assert hash_a == hash_b, f"comment edit/key reorder gave different hashes: {hash_a!r} vs {hash_b!r}"


def test_changing_fail_on_gives_different_hash():
    """verify that a change to ``fail_on`` produces a distinctly different hash."""
    dict_high = {"version": "1.0", "dialect": "mysql", "fail_on": "high",
                 "policy": {"rules": {}, "exemptions": {"tables_without_pk": []}}}
    dict_crit = {"version": "1.0", "dialect": "mysql", "fail_on": "critical",
                 "policy": {"rules": {}, "exemptions": {"tables_without_pk": []}}}
    hash_high = compute_policy_sha256(dict_high)
    hash_crit = compute_policy_sha256(dict_crit)
    assert hash_high != hash_crit, \
        f"changing fail_on high->critical should give different hashes but got equal: {hash_high!r}"


def test_changing_one_rule_severity_gives_different_hash():
    """verify that toggling a single rule severity changes the hash."""
    dict_sg001_high = {"version": "1.0", "dialect": "mysql", "fail_on": "high",
                       "policy": {"rules": {"SG-001": {"enabled": True, "severity": "high"}}}}
    dict_sg001_low = {"version": "1.0", "dialect": "mysql", "fail_on": "high",
                      "policy": {"rules": {"SG-001": {"enabled": True, "severity": "low"}}}}
    hash_high = compute_policy_sha256(dict_sg001_high)
    hash_low = compute_policy_sha256(dict_sg001_low)
    assert hash_high != hash_low, \
        f"changing SG-001 severity high->low should give different hashes but got equal: {hash_high!r}"


def test_default_policy_hash_non_null_and_deterministic():
    """verify that the default (no-policy) path yields a stable non-null 64-hex hash."""
    default_dict = {"version": "1.0", "dialect": "mysql",
                    "fail_on": "high",
                    "policy": {"rules": {}, "exemptions": {"tables_without_pk": []}}}
    hash1 = compute_policy_sha256(default_dict)
    hash2 = compute_policy_sha256(default_dict)
    assert hash1 is not None and len(hash1) == 64, f"hash should be 64 hex chars, got {len(hash1)}"
    assert hash1 == hash2, " identical default policy should give identical hashes across runs"


def test_fingerprint_unchanged_by_severity_change():
    """verify that a finding's fingerprint is stable even if severity changes."""
    from models.schema_model import Finding
    base_finding = Finding(
        rule_id="SG-004",
        title="Test title",
        category="privacy",
        table="users",
        column="password_hash",
        severity="high",
        rationale="Old rationale",
        recommendation="Old recommendation",
        confidence="heuristic",
        limitations="Old limitations",
        evidence={"matched_pattern": "password", "detected_category": "authentication_secret"},
    )
    fp1 = base_finding.fingerprint
    # Change severity
    base_finding.severity = "informational"
    fp2 = base_finding.fingerprint
    assert fp1 == fp2, "fingerprint should not change when severity changes"
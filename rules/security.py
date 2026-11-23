"""Rules for security and privacy: SG-004.

================================================================================
MILESTONE 2: SG-004 (Sensitive Field Scanner)
================================================================================
Implements token-aware matching for sensitive columns:
- Authentication secrets (passwords, tokens, secret keys)
- Government identifiers (SSN, national IDs)
- Payment card data (PAN, CVV)
- Personal contact information (email, phone)
Accounts for false-positive suppressions (e.g. email_template, card_type).
================================================================================
"""

import re
from typing import Any, Dict, List, Set
from models.schema_model import AuditConfig, Finding, Schema
from rules.base import make_finding

DEFAULT_SENSITIVE_PATTERNS: Dict[str, Dict[str, Any]] = {
    "password": {
        "category": "authentication_secret",
        "title": "Potentially unhashed authentication secret",
        "severity": "high",
        "tokens": {"password", "passwd", "passphrase"},
        "exclude_tokens": set(),
        "recommendation": (
            "Verify secure one-way password hashing (e.g., Argon2id, bcrypt, or PBKDF2) with random per-user salts. "
            "Never store passwords in plaintext or using reversible encryption."
        ),
    },
    "secret": {
        "category": "authentication_secret",
        "title": "Potential credential or secret key",
        "severity": "high",
        "tokens": {"secret", "api_key", "secret_key", "private_key"},
        "exclude_tokens": set(),
        "recommendation": (
            "Application secrets, private keys, and API tokens should be stored in a dedicated KMS/vault "
            "rather than raw database columns."
        ),
    },
    "ssn": {
        "category": "sensitive_identifier",
        "title": "Government/National identification number",
        "severity": "high",
        "tokens": {"ssn", "social_security", "national_id", "tax_id"},
        "exclude_tokens": set(),
        "recommendation": (
            "Evaluate data minimization: store only if legally mandated. Protect with column-level encryption at rest "
            "and enforce strict row-level auditing under GDPR/HIPAA standards."
        ),
    },
    "credit_card": {
        "category": "payment_information",
        "title": "Payment card or financial instrument",
        "severity": "high",
        "tokens": {"credit_card", "card_number", "pan", "cvv", "cvc"},
        "exclude_tokens": {"type", "brand", "issuer", "category"},
        "recommendation": (
            "Ensure strict PCI-DSS compliance: Primary Account Numbers (PAN) must be tokenized or strongly encrypted; "
            "sensitive authentication data (CVV/CVC) must never be retained after authorization."
        ),
    },
    "email": {
        "category": "personal_information",
        "title": "Personal contact information (Email)",
        "severity": "medium",
        "tokens": {"email", "email_address"},
        "exclude_tokens": {
            "template", "tpl", "subject", "body", "count", "domain",
            "status", "verified", "verify", "type", "opt_in", "preference", "flag",
        },
        "recommendation": (
            "Personal contact details are subject to privacy regulations (GDPR/CCPA). Verify access controls, "
            "retention schedules, and ensure values are masked in test and development environments."
        ),
    },
    "phone": {
        "category": "personal_information",
        "title": "Personal contact information (Phone)",
        "severity": "medium",
        "tokens": {"phone", "mobile", "cellphone", "telephone"},
        "exclude_tokens": {
            "type", "carrier", "count", "verified", "verify", "status", "preference", "flag",
        },
        "recommendation": (
            "Review whether phone numbers require restricted access, consent management, or masking."
        ),
    },
}


def tokenize_identifier(name: str) -> List[str]:
    """Splits column names by underscores or camelCase into normalized lowercase tokens."""
    s1 = re.sub(r"(.)([A-Z][a-z]+)", r"\1_\2", name)
    s2 = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", s1)
    tokens = [t.lower() for t in s2.split("_") if t]
    return tokens


def check_sensitive_columns(schema: Schema, config: AuditConfig) -> List[Finding]:
    """
    SG-004: Potentially sensitive column scan.
    Identifies column names matching patterns of sensitive personal data or secrets.
    Uses token-aware matching and filters out common non-sensitive false positives (e.g. email_template).
    """
    findings: List[Finding] = []
    patterns = config.custom_sensitive_patterns or DEFAULT_SENSITIVE_PATTERNS

    for table_name, table in schema.tables.items():
        for col_name, column in table.columns.items():
            name_lower = col_name.lower()
            tokens = set(tokenize_identifier(col_name))

            matched_pattern_key = None
            matched_info = None

            for key, info in patterns.items():
                target_tokens: Set[str] = info.get("tokens", {key})
                exclude_tokens: Set[str] = info.get("exclude_tokens", set())

                # Check if any exclusionary token is present in the column identifier
                if tokens.intersection(exclude_tokens):
                    continue

                # Match full name or any target token
                if name_lower in target_tokens or tokens.intersection(target_tokens):
                    matched_pattern_key = key
                    matched_info = info
                    break
                # Also check compound substring match (e.g. user_password or ssn_number)
                elif any(tt in name_lower for tt in target_tokens if "_" in tt or len(tt) >= 4):
                    matched_pattern_key = key
                    matched_info = info
                    break

            if matched_info and matched_pattern_key:
                category = matched_info.get("category", "privacy")
                default_sev = matched_info.get("severity", "high")
                rec = matched_info.get("recommendation", "Review data protection controls.")
                title = matched_info.get("title", f"Potentially sensitive column ({matched_pattern_key})")

                # Differentiate explicitly labeled hashes from raw unhashed password fields
                if matched_pattern_key == "password" and any(h in tokens for h in ("hash", "hashed", "digest")):
                    default_sev = "informational"
                    title = "Authentication secret hash (verify algorithm)"
                    rec = (
                        "Column appears to store a password hash. Verify that an approved memory-hard algorithm "
                        "(Argon2id or bcrypt >= 12) with per-user salt is enforced by the application layer."
                    )

                findings.append(
                    make_finding(
                        rule_id="SG-004",
                        title=title,
                        category=category,
                        default_severity=default_sev,
                        table=table_name,
                        column=col_name,
                        rationale=(
                            f"Column '{col_name}' in table '{table_name}' matches sensitive data category '{category}'. "
                            f"Identified keyword: '{matched_pattern_key}'."
                        ),
                        recommendation=rec,
                        confidence="heuristic",
                        limitations=(
                            "Static DDL analysis inspects identifier names only. It cannot verify whether the column "
                            "is encrypted at rest, securely hashed by the application layer, or subjected to access control."
                        ),
                        evidence={
                            "matched_pattern": matched_pattern_key,
                            "detected_category": category,
                            "declared_type": column.data_type,
                        },
                        config=config,
                    )
                )

    return findings

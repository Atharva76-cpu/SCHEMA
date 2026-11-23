"""Policy as Code (schemaguardian.yaml) loader and strict validator."""

import hashlib
import json
import os
from typing import Any, Dict, List, Optional, Set, Tuple
import yaml

from models.schema_model import AuditConfig, SEVERITIES, SEVERITY_ORDER

VALID_VERSIONS: Set[str] = {"1.0"}
VALID_DIALECTS: Set[str] = {"mysql"}
VALID_FAIL_ON: Set[str] = {"critical", "high", "medium", "low", "never"}

# Canonical built-in default policy (used when --policy is omitted).
# Hashing this yields a stable, non-null policy_sha256 for the default policy.
DEFAULT_POLICY_DICT: Dict[str, Any] = {
    "version": "1.0",
    "dialect": "mysql",
    "fail_on": "high",
    "policy": {
        "rules": {},
        "exemptions": {
            "tables_without_pk": [],
            "tables_without_timestamps": [],
        },
        "workload": {
            "default_growth_rate": "high",
            "projected_row_volumes": {},
        },
    },
}

VALID_RULE_IDS: Set[str] = {
    f"SG-{i:03d}" for i in range(1, 12)  # SG-001 through SG-011
}

ALLOWED_TOP_LEVEL_KEYS: Set[str] = {"version", "dialect", "fail_on", "policy"}
ALLOWED_POLICY_KEYS: Set[str] = {"rules", "exemptions", "workload"}
ALLOWED_EXEMPTION_KEYS: Set[str] = {"tables_without_pk", "tables_without_timestamps"}
ALLOWED_WORKLOAD_KEYS: Set[str] = {"default_growth_rate", "projected_row_volumes"}
ALLOWED_RULE_KEYS: Set[str] = {"enabled", "severity"}


class PolicyValidationError(Exception):
    """Raised when schemaguardian.yaml violates schema, contains unknown keys, or invalid values."""
    pass


class UniqueKeySafeLoader(yaml.SafeLoader):
    """Safe YAML loader that raises PolicyValidationError on duplicate mapping keys."""
    pass


def _construct_mapping_with_duplicate_check(loader: yaml.Loader, node: yaml.Node, deep: bool = False) -> Dict[Any, Any]:
    mapping: Dict[Any, Any] = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in mapping:
            raise PolicyValidationError(f"Duplicate key detected in YAML policy: '{key}'")
        mapping[key] = loader.construct_object(value_node, deep=deep)
    return mapping


UniqueKeySafeLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
    _construct_mapping_with_duplicate_check,
)


def normalize_policy_for_hash(policy_dict: Dict[str, Any]) -> str:
    """
    Produces a canonical JSON string for hashing.
    Ensures that whitespace, comments, and dictionary ordering do not alter the policy hash.
    """
    def _normalize(val: Any) -> Any:
        if isinstance(val, dict):
            return {k.lower().strip(): _normalize(v) for k, v in sorted(val.items())}
        elif isinstance(val, list):
            return [_normalize(x) for x in val]
        elif isinstance(val, str):
            return val.lower().strip()
        return val

    normalized = _normalize(policy_dict)
    return json.dumps(normalized, sort_keys=True)


def compute_policy_sha256(policy_dict: Dict[str, Any]) -> str:
    """Computes SHA-256 digest of canonical policy JSON."""
    canonical_json = normalize_policy_for_hash(policy_dict)
    return hashlib.sha256(canonical_json.encode("utf-8")).hexdigest()


def validate_policy_dict(raw: Any) -> Dict[str, Any]:
    """Strictly validates the parsed YAML policy structure."""
    if not isinstance(raw, dict):
        raise PolicyValidationError(f"Policy must be a YAML mapping/dictionary, got {type(raw).__name__}.")

    # 1. Reject unknown top-level keys
    unknown_top = set(raw.keys()) - ALLOWED_TOP_LEVEL_KEYS
    if unknown_top:
        raise PolicyValidationError(
            f"Unknown top-level key(s) in policy: {sorted(unknown_top)}. "
            f"Allowed keys are: {sorted(ALLOWED_TOP_LEVEL_KEYS)}"
        )

    # 2. Validate version (accepts string '1.0' or float 1.0 from unquoted YAML)
    raw_version = raw.get("version", "1.0")
    if isinstance(raw_version, (int, float)):
        version = "1.0" if raw_version == 1.0 else str(raw_version)
    elif isinstance(raw_version, str):
        version = raw_version.strip()
    else:
        raise PolicyValidationError(f"Invalid type for 'version': {type(raw_version).__name__}.")

    if version not in VALID_VERSIONS:
        raise PolicyValidationError(
            f"Unsupported policy version '{raw_version}'. Allowed version(s): {sorted(VALID_VERSIONS)}"
        )

    # 3. Validate dialect
    dialect = str(raw.get("dialect", "mysql")).strip().lower()
    if dialect not in VALID_DIALECTS:
        raise PolicyValidationError(
            f"Unsupported dialect '{dialect}'. Supported dialect(s): {sorted(VALID_DIALECTS)}"
        )

    # 4. Validate fail_on
    fail_on = str(raw.get("fail_on", "high")).strip().lower()
    if fail_on not in VALID_FAIL_ON:
        raise PolicyValidationError(
            f"Invalid fail_on threshold '{fail_on}'. Allowed values are: {sorted(VALID_FAIL_ON)}"
        )

    policy_sec = raw.get("policy", {})
    if policy_sec is not None and not isinstance(policy_sec, dict):
        raise PolicyValidationError(f"'policy' section must be a mapping, got {type(policy_sec).__name__}.")

    if policy_sec:
        unknown_policy = set(policy_sec.keys()) - ALLOWED_POLICY_KEYS
        if unknown_policy:
            raise PolicyValidationError(
                f"Unknown key(s) in 'policy' section: {sorted(unknown_policy)}. "
                f"Allowed keys are: {sorted(ALLOWED_POLICY_KEYS)}"
            )

        # 5. Validate rules section
        rules_sec = policy_sec.get("rules", {})
        if rules_sec is not None and not isinstance(rules_sec, dict):
            raise PolicyValidationError(f"'policy.rules' must be a mapping, got {type(rules_sec).__name__}.")

        for r_id, r_conf in (rules_sec or {}).items():
            r_id_upper = str(r_id).upper().strip()
            if r_id_upper not in VALID_RULE_IDS:
                raise PolicyValidationError(
                    f"Unknown rule ID '{r_id}' in policy. Known rule IDs: {sorted(VALID_RULE_IDS)}"
                )

            if not isinstance(r_conf, dict):
                raise PolicyValidationError(f"Configuration for rule '{r_id}' must be a mapping.")

            unknown_r_keys = set(r_conf.keys()) - ALLOWED_RULE_KEYS
            if unknown_r_keys:
                raise PolicyValidationError(
                    f"Unknown configuration key(s) for rule '{r_id}': {sorted(unknown_r_keys)}. "
                    f"Allowed: {sorted(ALLOWED_RULE_KEYS)}"
                )

            if "enabled" in r_conf and not isinstance(r_conf["enabled"], bool):
                raise PolicyValidationError(f"'enabled' for rule '{r_id}' must be a boolean.")

            if "severity" in r_conf:
                sev = str(r_conf["severity"]).strip().lower()
                if sev not in SEVERITIES:
                    raise PolicyValidationError(
                        f"Invalid severity '{r_conf['severity']}' for rule '{r_id}'. "
                        f"Allowed severities: {list(SEVERITIES)}"
                    )

        # 6. Validate exemptions section
        exempt_sec = policy_sec.get("exemptions", {})
        if exempt_sec is not None and not isinstance(exempt_sec, dict):
            raise PolicyValidationError(f"'policy.exemptions' must be a mapping, got {type(exempt_sec).__name__}.")

        for ex_k, ex_v in (exempt_sec or {}).items():
            if ex_k not in ALLOWED_EXEMPTION_KEYS:
                raise PolicyValidationError(
                    f"Unknown key '{ex_k}' in policy.exemptions. Allowed: {sorted(ALLOWED_EXEMPTION_KEYS)}"
                )
            if not isinstance(ex_v, list) or not all(isinstance(x, str) for x in ex_v):
                raise PolicyValidationError(f"'policy.exemptions.{ex_k}' must be a list of string patterns.")

        # 7. Validate workload section
        workload_sec = policy_sec.get("workload", {})
        if workload_sec is not None and not isinstance(workload_sec, dict):
            raise PolicyValidationError(f"'policy.workload' must be a mapping, got {type(workload_sec).__name__}.")

        if workload_sec:
            unknown_wl = set(workload_sec.keys()) - ALLOWED_WORKLOAD_KEYS
            if unknown_wl:
                raise PolicyValidationError(
                    f"Unknown key(s) in policy.workload: {sorted(unknown_wl)}. "
                    f"Allowed: {sorted(ALLOWED_WORKLOAD_KEYS)}"
                )

            row_vols = workload_sec.get("projected_row_volumes", {})
            if row_vols is not None and not isinstance(row_vols, dict):
                raise PolicyValidationError(
                    f"'policy.workload.projected_row_volumes' must be a mapping, got {type(row_vols).__name__}."
                )

            for tbl, vol in (row_vols or {}).items():
                if isinstance(vol, bool) or not isinstance(vol, int) or vol <= 0:
                    raise PolicyValidationError(
                        f"Projected row volume for table '{tbl}' must be a positive integer, got: {repr(vol)}"
                    )

    return raw


def policy_to_audit_config(raw: Dict[str, Any], policy_sha256: Optional[str] = None) -> AuditConfig:
    """Transforms a validated policy dictionary into an AuditConfig object."""
    fail_on = str(raw.get("fail_on", "high")).strip().lower()
    policy_sec = raw.get("policy", {}) or {}

    disabled_rules: List[str] = []
    severity_overrides: Dict[str, str] = {}
    # None => run every implemented rule (RULE_REGISTRY) by default.
    # Only an explicit "enabled: false" removes a rule; unlisted rules run by default.
    enabled_rules: Optional[List[str]] = None
    explicitly_enabled_rules: List[str] = []
    rules_sec = policy_sec.get("rules", {})
    for r_id, r_conf in rules_sec.items():
        r_id_upper = str(r_id).upper().strip()
        if r_conf.get("enabled") is False:
            disabled_rules.append(r_id_upper)
        else:
            explicitly_enabled_rules.append(r_id_upper)
        if "severity" in r_conf:
            severity_overrides[r_id_upper] = str(r_conf["severity"]).strip().lower()

    exempt_sec = policy_sec.get("exemptions", {}) or {}
    exempt_pk = exempt_sec.get("tables_without_pk", [])
    exempt_ts = exempt_sec.get("tables_without_timestamps", [])

    workload_sec = policy_sec.get("workload", {}) or {}
    row_vols = workload_sec.get("projected_row_volumes", {}) or {}
    normalized_row_vols = {str(k).lower().strip(): v for k, v in row_vols.items()}

    return AuditConfig(
        disabled_rules=disabled_rules,
        enabled_rules=enabled_rules,
        explicitly_enabled_rules=explicitly_enabled_rules,
        fail_on=fail_on,
        exempt_tables_pk=list(exempt_pk),
        exempt_tables_timestamps=list(exempt_ts),
        projected_row_volumes=normalized_row_vols,
        severity_overrides=severity_overrides,
        policy_sha256=policy_sha256,
        is_default_policy=False,
    )


def load_policy(file_path: Optional[str] = None) -> AuditConfig:
    """
    Loads and strictly validates schemaguardian.yaml.
    
    Behavior:
    - If file_path is None: uses built-in default config (fail_on: high, is_default_policy: True).
    - If file_path does not exist: raises PolicyValidationError.
    - If file_path has duplicate keys: raises PolicyValidationError.
    - If file_path is invalid YAML or schema: raises PolicyValidationError (never silent fallback).
    """
    if file_path is None:
        policy_hash = compute_policy_sha256(DEFAULT_POLICY_DICT)
        return AuditConfig(
            fail_on="high",
            is_default_policy=True,
            policy_sha256=policy_hash,
        )

    if not os.path.exists(file_path):
        raise PolicyValidationError(f"Policy file not found: {file_path}")

    try:
        with open(file_path, "r", encoding="utf-8") as f:
            raw = yaml.load(f, Loader=UniqueKeySafeLoader)
    except yaml.YAMLError as exc:
        raise PolicyValidationError(f"Malformed YAML in policy file '{file_path}': {str(exc)}") from exc
    except PolicyValidationError:
        raise
    except Exception as exc:
        raise PolicyValidationError(f"Unable to read policy file '{file_path}': {str(exc)}") from exc

    if raw is None:
        raise PolicyValidationError(f"Policy file '{file_path}' is empty.")

    validated = validate_policy_dict(raw)
    policy_hash = compute_policy_sha256(validated)
    return policy_to_audit_config(validated, policy_sha256=policy_hash)

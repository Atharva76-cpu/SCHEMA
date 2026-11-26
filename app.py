"""Streamlit Web Interface for SchemaGuardian — Explainable Database Schema Release Gate."""

from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

import streamlit as st
import yaml

from auditor.engine import AuditEngine
from models.policy import (
    PolicyValidationError,
    UniqueKeySafeLoader,
    compute_policy_sha256,
    load_policy,
    policy_to_audit_config,
    validate_policy_dict,
)
from models.schema_model import AuditConfig, Finding, SEVERITIES, SEVERITY_ORDER
from parser.sql_parser import SchemaParserError, parse_mysql_ddl
from reports.formatter import (
    ENGINE_VERSION,
    RULESET_VERSION,
    compute_content_sha256,
    format_json_report,
    generate_audit_report,
)

REPO_ROOT = Path(__file__).resolve().parent
DEFAULT_POLICY_FILE = REPO_ROOT / "schemaguardian.yaml"
GOOD_SAMPLE_FILE = REPO_ROOT / "samples" / "good_schema.sql"
PROBLEMATIC_SAMPLE_FILE = REPO_ROOT / "samples" / "problematic_schema.sql"

SEVERITY_BADGE = {
    "critical": "🔴 CRITICAL",
    "high": "🟠 HIGH",
    "medium": "🟡 MEDIUM",
    "low": "🔵 LOW",
    "informational": "⚪ INFO",
}


def _load_sample_sql(path: Path) -> str:
    """Reads a sample SQL file if it exists."""
    if path.is_file():
        return path.read_text(encoding="utf-8")
    return ""


def _parse_uploaded_policy(raw_text: str) -> Tuple[AuditConfig, str]:
    """Parses and strictly validates uploaded YAML policy text."""
    try:
        raw = yaml.load(raw_text, Loader=UniqueKeySafeLoader)
    except yaml.YAMLError as exc:
        raise PolicyValidationError(f"Malformed YAML: {exc}") from exc

    if raw is None:
        raise PolicyValidationError("Uploaded policy YAML file is empty.")

    validated = validate_policy_dict(raw)
    policy_hash = compute_policy_sha256(validated)
    return policy_to_audit_config(validated, policy_sha256=policy_hash), raw_text


def _parse_baseline_json(raw_text: str) -> Set[str]:
    """Parses and validates an uploaded baseline JSON file."""
    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Baseline file is not valid JSON: {exc}") from exc

    if not isinstance(data, dict) or data.get("baseline_version") != "1":
        raise ValueError("Baseline file must have baseline_version == '1'.")

    fps = data.get("fingerprints")
    if not isinstance(fps, list) or not all(isinstance(x, str) for x in fps):
        raise ValueError("Baseline 'fingerprints' must be a list of strings.")

    return set(fps)


def _format_object_ref(finding: Finding) -> str:
    """Formats table.column target string for display."""
    if finding.table and finding.column:
        return f"`{finding.table}.{finding.column}`"
    if finding.table:
        return f"`{finding.table}`"
    if finding.column:
        return f"`{finding.column}`"
    return "`(schema)`"


def _run_audit_pipeline(
    sql_text: str,
    source_name: str,
    config: AuditConfig,
    policy_content: Optional[str],
    source_path: Optional[str],
    baselined_fps: Set[str],
) -> Dict[str, Any]:
    """Executes parsing, auditing, baseline matching, and report generation."""
    schema = parse_mysql_ddl(sql_text, source_name=source_name)
    engine = AuditEngine(config=config)
    findings, failed_rule_ids = engine.run(schema)
    is_incomplete = len(failed_rule_ids) > 0

    for finding in findings:
        finding.baselined = finding.fingerprint in baselined_fps

    non_baselined = [f for f in findings if not f.baselined]
    gate_failed = config.should_fail(non_baselined)

    threshold = (config.fail_on or "high").lower().strip()
    failing_count = 0
    if threshold != "never" and threshold in SEVERITY_ORDER:
        t_rank = SEVERITY_ORDER[threshold]
        failing_count = sum(
            1 for f in non_baselined if SEVERITY_ORDER.get(f.severity.lower(), 99) <= t_rank
        )

    now_utc = datetime.now(timezone.utc).isoformat()
    report_dict = generate_audit_report(
        schema=schema,
        findings=findings,
        raw_sql=sql_text,
        policy_content=policy_content,
        now_utc=now_utc,
        is_default_policy=config.is_default_policy,
        incomplete=is_incomplete,
        failed_rule_ids=failed_rule_ids,
        source_path=source_path,
        policy_sha256=config.policy_sha256,
    )
    report_json = format_json_report(
        schema=schema,
        findings=findings,
        raw_sql=sql_text,
        policy_content=policy_content,
        now_utc=now_utc,
        is_default_policy=config.is_default_policy,
        incomplete=is_incomplete,
        failed_rule_ids=failed_rule_ids,
        source_path=source_path,
        policy_sha256=config.policy_sha256,
    )

    baseline_payload = json.dumps(
        {
            "baseline_version": "1",
            "fingerprints": sorted([f.fingerprint for f in findings]),
            "reproducibility_block": {
                "engine_version": ENGINE_VERSION,
                "ruleset_version": RULESET_VERSION,
                "dialect": schema.dialect,
                "input_sha256": compute_content_sha256(sql_text),
                "policy_sha256": config.policy_sha256,
                "is_default_policy": config.is_default_policy,
                "timestamp_utc": now_utc,
                "signing_status": "unsigned (cryptographic signing planned for future release)",
            },
        },
        indent=2,
    )

    return {
        "schema": schema,
        "findings": findings,
        "failed_rule_ids": failed_rule_ids,
        "is_incomplete": is_incomplete,
        "gate_failed": gate_failed,
        "failing_count": failing_count,
        "fail_on": config.fail_on,
        "report_dict": report_dict,
        "report_json": report_json,
        "baseline_json": baseline_payload,
        "source_name": source_name,
    }


def _render_sidebar() -> Tuple[AuditConfig, Optional[str], Optional[str], Set[str], Optional[str]]:
    """Renders sidebar configuration controls and returns (config, policy_content, source_path, baselined_fps, error_msg)."""
    with st.sidebar:
        st.header("Configuration")

        st.selectbox("SQL Dialect", options=["MySQL (MVP)"], index=0, disabled=True)

        policy_options = ["Built-in Default (fail_on: high)"]
        if DEFAULT_POLICY_FILE.is_file():
            policy_options.append("Project Policy (schemaguardian.yaml)")
        policy_options.append("Upload Custom Policy (.yaml)")

        default_idx = 1 if DEFAULT_POLICY_FILE.is_file() else 0
        policy_choice = st.radio("Policy Source", options=policy_options, index=default_idx)

        config: Optional[AuditConfig] = None
        policy_content: Optional[str] = None
        source_path: Optional[str] = None
        config_error: Optional[str] = None

        try:
            if policy_choice == "Built-in Default (fail_on: high)":
                config = load_policy(None)
            elif policy_choice == "Project Policy (schemaguardian.yaml)":
                policy_content = DEFAULT_POLICY_FILE.read_text(encoding="utf-8")
                config = load_policy(str(DEFAULT_POLICY_FILE))
                source_path = str(DEFAULT_POLICY_FILE)
            else:
                uploaded_policy = st.file_uploader(
                    "Upload policy YAML", type=["yaml", "yml"], key="policy_uploader"
                )
                if uploaded_policy is not None:
                    raw_yaml = uploaded_policy.getvalue().decode("utf-8")
                    config, policy_content = _parse_uploaded_policy(raw_yaml)
                    source_path = uploaded_policy.name
                else:
                    config = load_policy(None)
                    st.caption("No YAML uploaded yet — using built-in defaults.")
        except PolicyValidationError as exc:
            config_error = f"Policy Error: {exc}"
            config = load_policy(None)

        if config_error:
            st.error(config_error)
        elif config is not None:
            st.caption(f"Gate threshold: `fail_on = {config.fail_on}`")

        st.divider()
        st.subheader("Baseline Ratchet (Optional)")
        uploaded_baseline = st.file_uploader(
            "Upload baseline.json", type=["json"], key="baseline_uploader"
        )
        baselined_fps: Set[str] = set()
        if uploaded_baseline is not None:
            try:
                baselined_fps = _parse_baseline_json(
                    uploaded_baseline.getvalue().decode("utf-8")
                )
                st.success(f"Loaded {len(baselined_fps)} baselined fingerprint(s).")
            except ValueError as exc:
                config_error = str(exc)
                st.error(config_error)

        st.divider()
        st.subheader("Sample Schemas")
        col_a, col_b = st.columns(2)
        with col_a:
            if st.button("Good Schema", use_container_width=True):
                st.session_state["sql_input"] = _load_sample_sql(GOOD_SAMPLE_FILE)
                st.session_state["sql_source_name"] = "good_schema.sql"
                st.rerun()
        with col_b:
            if st.button("Problematic", use_container_width=True):
                st.session_state["sql_input"] = _load_sample_sql(PROBLEMATIC_SAMPLE_FILE)
                st.session_state["sql_source_name"] = "problematic_schema.sql"
                st.rerun()

    assert config is not None
    return config, policy_content, source_path, baselined_fps, config_error


def _render_results(result: Dict[str, Any]) -> None:
    """Renders gate decision, metrics, filters, findings, and export controls."""
    schema = result["schema"]
    findings: List[Finding] = result["findings"]
    report_dict: Dict[str, Any] = result["report_dict"]
    summary = report_dict["summary"]

    st.divider()
    st.subheader("Audit Results")

    # Gate status banner
    if result["is_incomplete"]:
        st.error(
            f"**Audit Incomplete (Exit Code 2)** — Rule(s) failed closed: "
            f"`{', '.join(sorted(result['failed_rule_ids']))}`"
        )
    elif result["gate_failed"]:
        st.error(
            f"**Release Gate: FAILED (Exit Code 1)** — {result['failing_count']} active finding(s) "
            f"meet or exceed `fail_on = '{result['fail_on']}'`."
        )
    else:
        st.success(
            f"**Release Gate: PASSED (Exit Code 0)** — 0 active findings meet or exceed "
            f"`fail_on = '{result['fail_on']}'`."
        )

    # Metric tiles
    baselined_count = sum(1 for f in findings if f.baselined)
    by_sev = summary["by_severity"]
    m1, m2, m3, m4, m5, m6 = st.columns(6)
    m1.metric("Tables Scanned", summary["tables_scanned"])
    m2.metric("Active Findings", summary["findings_total"])
    m3.metric("Baselined", baselined_count)
    m4.metric("Critical", by_sev.get("critical", 0))
    m5.metric("High", by_sev.get("high", 0))
    m6.metric("Medium / Low", by_sev.get("medium", 0) + by_sev.get("low", 0))

    if schema.parse_warnings:
        with st.expander(f"Warnings ({len(schema.parse_warnings)})", expanded=False):
            for warn in schema.parse_warnings:
                st.warning(warn)

    # Export buttons
    dl1, dl2 = st.columns(2)
    base_name = Path(result["source_name"]).stem or "schema"
    with dl1:
        st.download_button(
            label="Download JSON Report",
            data=result["report_json"],
            file_name=f"{base_name}_audit_report.json",
            mime="application/json",
            use_container_width=True,
        )
    with dl2:
        st.download_button(
            label="Download Baseline JSON",
            data=result["baseline_json"],
            file_name=f"{base_name}_baseline.json",
            mime="application/json",
            use_container_width=True,
            disabled=result["is_incomplete"],
        )

    # Filters
    st.markdown("### Findings")
    if not findings:
        st.info("No schema issues detected. All active checks passed.")
    else:
        available_sevs = [s for s in SEVERITIES if any(f.severity.lower() == s for f in findings)]
        available_cats = sorted({f.category.lower() for f in findings})
        available_rules = sorted({f.rule_id for f in findings})

        f_col1, f_col2, f_col3, f_col4 = st.columns([2, 2, 2, 1.5])
        with f_col1:
            selected_sevs = st.multiselect(
                "Severity", options=available_sevs, default=available_sevs
            )
        with f_col2:
            selected_cats = st.multiselect(
                "Category", options=available_cats, default=available_cats
            )
        with f_col3:
            selected_rules = st.multiselect(
                "Rule ID", options=available_rules, default=available_rules
            )
        with f_col4:
            show_baselined = st.checkbox("Show baselined", value=True)

        filtered = [
            f
            for f in findings
            if f.severity.lower() in selected_sevs
            and f.category.lower() in selected_cats
            and f.rule_id in selected_rules
            and (show_baselined or not f.baselined)
        ]

        st.caption(f"Showing {len(filtered)} of {len(findings)} finding(s)")

        for idx, finding in enumerate(filtered):
            badge = SEVERITY_BADGE.get(finding.severity.lower(), finding.severity.upper())
            baselined_suffix = " — `[BASELINED]`" if finding.baselined else ""
            header = (
                f"{badge} | **{finding.rule_id}**: {finding.title} — "
                f"{_format_object_ref(finding)}{baselined_suffix}"
            )
            with st.expander(header, expanded=(idx == 0 and not finding.baselined)):
                st.markdown(f"**Rationale:** {finding.rationale}")
                st.markdown(f"**Recommendation:** {finding.recommendation}")
                meta_col1, meta_col2, meta_col3 = st.columns(3)
                meta_col1.markdown(f"**Category:** `{finding.category}`")
                meta_col2.markdown(f"**Confidence:** `{finding.confidence}`")
                meta_col3.markdown(f"**Baselined:** `{finding.baselined}`")
                st.markdown(f"**Limitations:** {finding.limitations}")
                st.markdown(f"**Fingerprint:** `{finding.fingerprint}`")
                if finding.evidence:
                    st.json(finding.evidence)

    with st.expander("Reproducibility Block", expanded=False):
        st.json(report_dict["reproducibility_block"])


def main() -> None:
    st.set_page_config(
        page_title="SchemaGuardian — Database Schema Release Gate",
        page_icon="🛡️",
        layout="wide",
    )

    if "sql_input" not in st.session_state:
        st.session_state["sql_input"] = _load_sample_sql(PROBLEMATIC_SAMPLE_FILE)
        st.session_state["sql_source_name"] = "problematic_schema.sql"

    st.title("🛡️ SchemaGuardian — Database Schema Release Gate")
    st.caption(
        "Static, deterministic MySQL DDL analysis with policy-as-code gating, "
        "baseline ratcheting, and explainable findings."
    )

    config, policy_content, source_path, baselined_fps, config_error = _render_sidebar()

    input_tab, upload_tab = st.tabs(["Paste SQL DDL", "Upload .sql File"])
    sql_to_audit = st.session_state.get("sql_input", "")
    source_name = st.session_state.get("sql_source_name", "schema.sql")

    with input_tab:
        pasted_sql = st.text_area(
            "MySQL DDL Script",
            value=st.session_state["sql_input"],
            height=280,
            placeholder="CREATE TABLE users (\n  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY\n);",
        )
        if pasted_sql != st.session_state["sql_input"]:
            st.session_state["sql_input"] = pasted_sql
            st.session_state["sql_source_name"] = "pasted_schema.sql"
        sql_to_audit = pasted_sql
        source_name = st.session_state.get("sql_source_name", "pasted_schema.sql")

    with upload_tab:
        uploaded_sql = st.file_uploader(
            "Upload a MySQL DDL file (.sql)", type=["sql"], key="sql_uploader"
        )
        if uploaded_sql is not None:
            sql_to_audit = uploaded_sql.getvalue().decode("utf-8")
            source_name = uploaded_sql.name
            st.code(sql_to_audit[:1500] + ("\n..." if len(sql_to_audit) > 1500 else ""), language="sql")

    run_clicked = st.button(
        "Run Audit",
        type="primary",
        disabled=bool(config_error),
        use_container_width=False,
    )

    if run_clicked:
        try:
            st.session_state["last_audit_result"] = _run_audit_pipeline(
                sql_text=sql_to_audit,
                source_name=source_name,
                config=config,
                policy_content=policy_content,
                source_path=source_path,
                baselined_fps=baselined_fps,
            )
        except SchemaParserError as exc:
            st.error(f"SQL Parse Error: {exc}")
            st.session_state.pop("last_audit_result", None)
        except Exception as exc:
            st.error(f"Unexpected error: {type(exc).__name__}: {exc}")
            st.session_state.pop("last_audit_result", None)

    if "last_audit_result" in st.session_state:
        _render_results(st.session_state["last_audit_result"])


if __name__ == "__main__":
    main()

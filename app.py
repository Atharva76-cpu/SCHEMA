"""Streamlit Web Interface for SchemaGuardian — Explainable Database Schema Release Gate."""

from datetime import datetime, timezone
from pathlib import Path
import json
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
from ui.components import (
    inject_theme_sync,
    render_finding_details,
    render_gate_banner,
    render_metrics_band,
    render_progress_box,
    render_readiness_panel,
    render_section_label,
    render_topbar,
)
from ui.theme import build_css

REPO_ROOT = Path(__file__).resolve().parent
DEFAULT_POLICY_FILE = REPO_ROOT / "schemaguardian.yaml"
GOOD_SAMPLE_FILE = REPO_ROOT / "samples" / "good_schema.sql"
PROBLEMATIC_SAMPLE_FILE = REPO_ROOT / "samples" / "problematic_schema.sql"

SEVERITY_LABEL = {
    "critical": "CRITICAL",
    "high": "HIGH",
    "medium": "MEDIUM",
    "low": "LOW",
    "informational": "INFO",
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
        return f"{finding.table}.{finding.column}"
    if finding.table:
        return finding.table
    if finding.column:
        return finding.column
    return "(schema)"


def _run_audit_pipeline(
    sql_text: str,
    source_name: str,
    config: AuditConfig,
    policy_content: Optional[str],
    source_path: Optional[str],
    baselined_fps: Set[str],
    progress_slot: Any = None,
) -> Dict[str, Any]:
    """Executes parsing, auditing, baseline matching, and report generation."""
    if progress_slot is not None:
        progress_slot.markdown(
            render_progress_box(
                [
                    ("Parsing schema", "In progress"),
                    ("Validating policy", "Complete"),
                    ("Running rules", "Waiting"),
                    ("Building report", "Waiting"),
                ]
            ),
            unsafe_allow_html=True,
        )

    schema = parse_mysql_ddl(sql_text, source_name=source_name)

    if progress_slot is not None:
        progress_slot.markdown(
            render_progress_box(
                [
                    ("Parsing schema", "Complete"),
                    ("Validating policy", "Complete"),
                    ("Running rules", "In progress"),
                    ("Building report", "Waiting"),
                ]
            ),
            unsafe_allow_html=True,
        )

    engine = AuditEngine(config=config)
    findings, failed_rule_ids = engine.run(schema)
    is_incomplete = len(failed_rule_ids) > 0

    if progress_slot is not None:
        progress_slot.markdown(
            render_progress_box(
                [
                    ("Parsing schema", "Complete"),
                    ("Validating policy", "Complete"),
                    ("Running rules", "Complete"),
                    ("Building report", "In progress"),
                ]
            ),
            unsafe_allow_html=True,
        )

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

    if progress_slot is not None:
        progress_slot.empty()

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


def _resolve_theme() -> str:
    """Resolves active theme ('light' or 'dark') from session state and query params."""
    if "theme" not in st.session_state:
        qp_theme = st.query_params.get("theme")
        st.session_state["theme"] = "dark" if qp_theme == "dark" else "light"
    return st.session_state["theme"]


def _render_configuration_panel() -> (
    Tuple[AuditConfig, Optional[str], Optional[str], Set[str], Optional[str], str]
):
    """Renders 02 / CONFIGURATION panel and returns config tuple + short policy label."""
    render_section_label("02", "CONFIGURATION")

    st.markdown(
        """
        <div class="sg-config-block">
            <div class="sg-kicker">SQL DIALECT</div>
            <div class="sg-kv-val">MySQL / MVP · Locked</div>
            <div class="sg-config-note">Static AST parsing via SQLGlot. No live database execution.</div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    policy_options = ["Built-in default"]
    if DEFAULT_POLICY_FILE.is_file():
        policy_options.append("Project policy (schemaguardian.yaml)")
    policy_options.append("Upload custom policy (.yaml)")

    default_idx = 1 if DEFAULT_POLICY_FILE.is_file() else 0
    policy_choice = st.radio("POLICY SOURCE", options=policy_options, index=default_idx)

    config: Optional[AuditConfig] = None
    policy_content: Optional[str] = None
    source_path: Optional[str] = None
    config_error: Optional[str] = None
    policy_short_label = "Built-in default"

    try:
        if policy_choice == "Built-in default":
            config = load_policy(None)
            policy_short_label = "Built-in default"
        elif policy_choice == "Project policy (schemaguardian.yaml)":
            policy_content = DEFAULT_POLICY_FILE.read_text(encoding="utf-8")
            config = load_policy(str(DEFAULT_POLICY_FILE))
            source_path = str(DEFAULT_POLICY_FILE)
            policy_short_label = "schemaguardian.yaml"
        else:
            uploaded_policy = st.file_uploader(
                "Upload policy YAML", type=["yaml", "yml"], key="policy_uploader"
            )
            if uploaded_policy is not None:
                raw_yaml = uploaded_policy.getvalue().decode("utf-8")
                config, policy_content = _parse_uploaded_policy(raw_yaml)
                source_path = uploaded_policy.name
                policy_short_label = uploaded_policy.name
            else:
                config = load_policy(None)
                policy_short_label = "Built-in default"
                st.caption("No YAML uploaded yet — using built-in defaults.")
    except PolicyValidationError as exc:
        config_error = f"Policy error: {exc}"
        config = load_policy(None)

    if config_error:
        st.error(config_error)
    elif config is not None:
        st.caption(f"Threshold: `fail_on = {config.fail_on}` · Validated")

    st.markdown("---")
    uploaded_baseline = st.file_uploader(
        "BASELINE RATCHET (OPTIONAL — baseline.json)", type=["json"], key="baseline_uploader"
    )
    st.caption(
        "Baselines hide previously accepted findings from the active release count while keeping them visible for reference."
    )
    baselined_fps: Set[str] = set()
    if uploaded_baseline is not None:
        try:
            baselined_fps = _parse_baseline_json(
                uploaded_baseline.getvalue().decode("utf-8")
            )
            st.caption(f"Loaded {len(baselined_fps)} baselined fingerprint(s).")
        except ValueError as exc:
            config_error = str(exc)
            st.error(config_error)

    assert config is not None
    return config, policy_content, source_path, baselined_fps, config_error, policy_short_label


def _render_results(result: Dict[str, Any]) -> None:
    """Renders 03 / AUDIT RESULT section with gate banner, metrics, filters, findings, and metadata."""
    schema = result["schema"]
    findings: List[Finding] = result["findings"]
    report_dict: Dict[str, Any] = result["report_dict"]
    summary = report_dict["summary"]

    st.markdown("<br>", unsafe_allow_html=True)
    render_section_label("03", "AUDIT RESULT")
    st.caption("Review what blocks release.")

    render_gate_banner(
        is_incomplete=result["is_incomplete"],
        gate_failed=result["gate_failed"],
        failing_count=result["failing_count"],
        fail_on=result["fail_on"],
    )

    baselined_count = sum(1 for f in findings if f.baselined)
    by_sev = summary["by_severity"]
    render_metrics_band(
        tables_scanned=summary["tables_scanned"],
        active_findings=summary["findings_total"],
        critical=by_sev.get("critical", 0),
        high=by_sev.get("high", 0),
        baselined=baselined_count,
    )

    # Filters & Active Findings
    st.markdown("#### ACTIVE FINDINGS")
    if not findings:
        st.info("No schema issues detected. All active checks passed.")
    else:
        available_sevs = [s for s in SEVERITIES if any(f.severity.lower() == s for f in findings)]
        available_cats = sorted({f.category.lower() for f in findings})
        available_rules = sorted({f.rule_id for f in findings})

        f_col1, f_col2, f_col3, f_col4 = st.columns([2, 2, 2, 1.4])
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
            st.markdown("<div style='height: 1.65rem'></div>", unsafe_allow_html=True)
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
            sev_label = SEVERITY_LABEL.get(finding.severity.lower(), finding.severity.upper())
            state_tag = "BASELINED" if finding.baselined else "ACTIVE"
            header = (
                f"[{sev_label}]  {finding.rule_id}  ·  {finding.title}  —  "
                f"{_format_object_ref(finding)}  [{state_tag}]"
            )
            with st.expander(header, expanded=(idx == 0 and not finding.baselined)):
                render_finding_details(finding)

    # Secondary sections: Warnings, Exports, Reproducibility
    st.markdown("<br>", unsafe_allow_html=True)
    if schema.parse_warnings:
        with st.expander(f"WARNINGS ({len(schema.parse_warnings)})", expanded=False):
            for warn in schema.parse_warnings:
                st.warning(warn)

    st.markdown("#### EXPORTS")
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

    with st.expander("REPRODUCIBILITY", expanded=False):
        st.caption("This result is reproducible from the metadata below.")
        st.json(report_dict["reproducibility_block"])


def main() -> None:
    st.set_page_config(
        page_title="SCHEMA / GUARDIAN — Schema Release Gate",
        layout="wide",
    )

    if "sql_input" not in st.session_state:
        st.session_state["sql_input"] = _load_sample_sql(PROBLEMATIC_SAMPLE_FILE)
        st.session_state["sql_source_name"] = "problematic_schema.sql"

    theme = _resolve_theme()
    st.markdown(build_css(theme), unsafe_allow_html=True)
    toggle_label = "Light mode" if theme == "dark" else "Dark mode"

    # Top navigation row: brand/meta on left, explicit theme toggle on right
    nav_left, nav_right = st.columns([6, 1.35])
    with nav_right:
        if st.button(toggle_label, key="theme_toggle_btn", use_container_width=True):
            next_theme = "light" if theme == "dark" else "dark"
            st.session_state["theme"] = next_theme
            st.query_params["theme"] = next_theme
            st.rerun()

    inject_theme_sync(theme=theme, toggle_label=toggle_label)

    # Determine current readiness state for hero panel
    last_res: Optional[Dict[str, Any]] = st.session_state.get("last_audit_result")
    if last_res is None:
        state_label, state_class = "READY TO RUN", "ready"
        dot_active = False
    elif last_res["is_incomplete"]:
        state_label, state_class = "AUDIT INCOMPLETE", "incomplete"
        dot_active = True
    elif last_res["gate_failed"]:
        state_label, state_class = "RELEASE BLOCKED", "failed"
        dot_active = True
    else:
        state_label, state_class = "AUDIT COMPLETE", "passed"
        dot_active = True

    # Two-column workspace: Left (SQL Input) and Right (Configuration)
    # Render config first inside right column after hero, or capture values cleanly
    # Using a top placeholder for topbar + hero so policy/baseline labels stay accurate
    topbar_slot = st.empty()
    hero_left, hero_right = st.columns([1.65, 1])

    with hero_left:
        st.markdown(
            """
            <h1 class="sg-hero-title">Schema quality,<br>before release.</h1>
            <p class="sg-hero-sub">Inspect structure. Surface risk. Ship with evidence.</p>
            """,
            unsafe_allow_html=True,
        )
    readiness_slot = hero_right.empty()

    st.markdown("<br>", unsafe_allow_html=True)
    ws_left, ws_right = st.columns([1.55, 1], gap="large")

    with ws_right:
        config, policy_content, source_path, baselined_fps, config_error, policy_short_label = (
            _render_configuration_panel()
        )

    baseline_label = (
        f"{len(baselined_fps)} fingerprint(s)" if baselined_fps else "Not loaded"
    )
    with nav_left:
        topbar_slot.empty()
        render_topbar(
            policy_label=policy_short_label,
            engine_version=ENGINE_VERSION,
            dot_active=dot_active,
        )
    with readiness_slot:
        render_readiness_panel(
            state_label=state_label,
            state_class=state_class,
            dialect="MySQL / MVP",
            policy_label=policy_short_label,
            baseline_label=baseline_label,
        )

    with ws_left:
        render_section_label("01", "SQL INPUT")
        input_tab, upload_tab = st.tabs(["Paste SQL", "Upload .sql file"])
        sql_to_audit = st.session_state.get("sql_input", "")
        source_name = st.session_state.get("sql_source_name", "schema.sql")

        with input_tab:
            pasted_sql = st.text_area(
                "MySQL DDL",
                value=st.session_state["sql_input"],
                height=310,
                placeholder="CREATE TABLE users (\n  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY\n);",
            )
            if pasted_sql != st.session_state["sql_input"]:
                st.session_state["sql_input"] = pasted_sql
                st.session_state["sql_source_name"] = "pasted_schema.sql"
            sql_to_audit = pasted_sql
            source_name = st.session_state.get("sql_source_name", "pasted_schema.sql")
            st.caption(f"{source_name} · {len(sql_to_audit)} characters")

        with upload_tab:
            uploaded_sql = st.file_uploader(
                "Upload a MySQL DDL file (.sql)", type=["sql"], key="sql_uploader"
            )
            if uploaded_sql is not None:
                sql_to_audit = uploaded_sql.getvalue().decode("utf-8")
                source_name = uploaded_sql.name
                st.caption(f"Loaded file: {source_name} · {len(sql_to_audit)} characters")
                st.code(
                    sql_to_audit[:1500] + ("\n..." if len(sql_to_audit) > 1500 else ""),
                    language="sql",
                )

        act_col, sample_a, sample_b = st.columns([1.4, 1, 1])
        with act_col:
            run_clicked = st.button(
                "Run audit ↗",
                type="primary",
                disabled=bool(config_error),
                use_container_width=True,
            )
        with sample_a:
            if st.button("Load Good Schema", use_container_width=True):
                st.session_state["sql_input"] = _load_sample_sql(GOOD_SAMPLE_FILE)
                st.session_state["sql_source_name"] = "good_schema.sql"
                st.rerun()
        with sample_b:
            if st.button("Load Problematic", use_container_width=True):
                st.session_state["sql_input"] = _load_sample_sql(PROBLEMATIC_SAMPLE_FILE)
                st.session_state["sql_source_name"] = "problematic_schema.sql"
                st.rerun()

        progress_slot = st.empty()

    if run_clicked:
        try:
            st.session_state["last_audit_result"] = _run_audit_pipeline(
                sql_text=sql_to_audit,
                source_name=source_name,
                config=config,
                policy_content=policy_content,
                source_path=source_path,
                baselined_fps=baselined_fps,
                progress_slot=progress_slot,
            )
            st.rerun()
        except SchemaParserError as exc:
            progress_slot.empty()
            st.error(f"SQL Parse Error: {exc}")
            st.session_state.pop("last_audit_result", None)
        except Exception as exc:
            progress_slot.empty()
            st.error(f"Unexpected error: {type(exc).__name__}: {exc}")
            st.session_state.pop("last_audit_result", None)

    if "last_audit_result" in st.session_state:
        _render_results(st.session_state["last_audit_result"])


if __name__ == "__main__":
    main()

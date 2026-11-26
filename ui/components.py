"""Reusable UI rendering components for SchemaGuardian."""

import html
from typing import List, Tuple

import streamlit as st
import streamlit.components.v1 as components

from models.schema_model import Finding


def inject_theme_sync(theme: str, toggle_label: str) -> None:
    """
    Synchronizes theme preference with localStorage and system prefers-color-scheme,
    sets data-theme on the parent document, and adds aria-pressed to the theme toggle.
    """
    is_dark = "true" if theme == "dark" else "false"
    components.html(
        f"""
        <script>
        (function() {{
            try {{
                const doc = window.parent.document;
                const root = doc.documentElement;
                const currentTheme = "{theme}";
                root.setAttribute("data-theme", currentTheme);

                const saved = window.parent.localStorage.getItem("sg_theme");
                const urlParams = new URLSearchParams(window.parent.location.search);
                if (!urlParams.has("theme")) {{
                    let preferred = saved;
                    if (!preferred && window.parent.matchMedia && window.parent.matchMedia("(prefers-color-scheme: dark)").matches) {{
                        preferred = "dark";
                    }}
                    if (preferred && preferred !== currentTheme) {{
                        urlParams.set("theme", preferred);
                        const newUrl = window.parent.location.pathname + "?" + urlParams.toString();
                        window.parent.location.replace(newUrl);
                        return;
                    }}
                }}
                window.parent.localStorage.setItem("sg_theme", currentTheme);

                const buttons = doc.querySelectorAll("button");
                buttons.forEach((btn) => {{
                    if (btn.innerText && btn.innerText.trim() === "{toggle_label}") {{
                        btn.setAttribute("aria-pressed", "{is_dark}");
                    }}
                }});
            }} catch (e) {{}}
        }})();
        </script>
        """,
        height=0,
    )


def render_topbar(policy_label: str, engine_version: str, dot_active: bool) -> None:
    """Renders the left/meta portion of the restrained top navigation bar."""
    dot_cls = "sg-mark-dot active" if dot_active else "sg-mark-dot"
    st.markdown(
        f"""
        <div class="sg-topbar">
            <div class="sg-wordmark">
                <span class="sg-mark">[<span class="{dot_cls}"></span>]</span>
                <span>SCHEMA / GUARDIAN</span>
            </div>
            <div class="sg-nav-meta">
                <span>MYSQL / MVP</span>
                <span class="sg-nav-sep">/</span>
                <span>{html.escape(policy_label.upper())}</span>
                <span class="sg-nav-sep">/</span>
                <span>v{html.escape(engine_version)}</span>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_section_label(number: str, title: str) -> None:
    """Renders a numbered section label like '01 / SQL INPUT'."""
    st.markdown(
        f'<div class="sg-section-label">{html.escape(number)}<span class="slash">/</span>{html.escape(title)}</div>',
        unsafe_allow_html=True,
    )


def render_readiness_panel(
    state_label: str,
    state_class: str,
    dialect: str,
    policy_label: str,
    baseline_label: str,
) -> None:
    """Renders the compact right-hand readiness panel in the hero section."""
    st.markdown(
        f"""
        <div class="sg-readiness-panel">
            <div class="sg-kicker">CURRENT STATE</div>
            <div class="sg-readiness-state">
                <span class="sg-state-dot {html.escape(state_class)}"></span>
                <span>{html.escape(state_label)}</span>
            </div>
            <div class="sg-kv-row">
                <span class="sg-kv-label">Dialect</span>
                <span class="sg-kv-val">{html.escape(dialect)}</span>
            </div>
            <div class="sg-kv-row">
                <span class="sg-kv-label">Policy</span>
                <span class="sg-kv-val">{html.escape(policy_label)}</span>
            </div>
            <div class="sg-kv-row">
                <span class="sg-kv-label">Baseline</span>
                <span class="sg-kv-val">{html.escape(baseline_label)}</span>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_progress_box(steps: List[Tuple[str, str]]) -> str:
    """Builds HTML for the explicit 4-step audit progress indicator."""
    rows = []
    for label, status in steps:
        if status == "Complete":
            cls = "status-done"
        elif status == "In progress":
            cls = "status-active"
        else:
            cls = "status-wait"
        rows.append(
            f'<div class="sg-progress-row"><span>{html.escape(label)}</span>'
            f'<span class="{cls}">{html.escape(status)}</span></div>'
        )
    return f'<div class="sg-progress-box">{"".join(rows)}</div>'


def render_gate_banner(
    is_incomplete: bool,
    gate_failed: bool,
    failing_count: int,
    fail_on: str,
) -> None:
    """Renders the dominant Deep Forest release gate banner with exit code."""
    if is_incomplete:
        cls = "incomplete"
        status = "AUDIT INCOMPLETE"
        desc = "Some rules could not be evaluated. Review warnings before relying on this result."
        exit_code = "Exit code 2"
    elif gate_failed:
        cls = "failed"
        status = "FAILED"
        noun = "finding requires" if failing_count == 1 else "findings require"
        desc = (
            f"{failing_count} active {noun} attention before release "
            f"(threshold: fail_on = '{fail_on}')."
        )
        exit_code = "Exit code 1"
    else:
        cls = "passed"
        status = "PASSED"
        desc = f"No active findings meet or exceed fail_on = '{fail_on}'."
        exit_code = "Exit code 0"

    st.markdown(
        f"""
        <div class="sg-gate-banner {cls}">
            <div>
                <div class="sg-gate-kicker">RELEASE GATE</div>
                <div class="sg-gate-status {cls}">{status}</div>
                <div class="sg-gate-desc">{html.escape(desc)}</div>
            </div>
            <div class="sg-exit-box">{exit_code}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_metrics_band(
    tables_scanned: int,
    active_findings: int,
    critical: int,
    high: int,
    baselined: int,
) -> None:
    """Renders one compact, divided horizontal metrics band."""
    crit_cls = " critical" if critical > 0 else ""
    high_cls = " high" if high > 0 else ""
    st.markdown(
        f"""
        <div class="sg-metrics-band">
            <div class="sg-metric-cell">
                <div class="sg-metric-num">{tables_scanned:02d}</div>
                <div class="sg-metric-label">tables scanned</div>
            </div>
            <div class="sg-metric-cell">
                <div class="sg-metric-num">{active_findings:02d}</div>
                <div class="sg-metric-label">active findings</div>
            </div>
            <div class="sg-metric-cell">
                <div class="sg-metric-num{crit_cls}">{critical:02d}</div>
                <div class="sg-metric-label">critical</div>
            </div>
            <div class="sg-metric-cell">
                <div class="sg-metric-num{high_cls}">{high:02d}</div>
                <div class="sg-metric-label">high</div>
            </div>
            <div class="sg-metric-cell">
                <div class="sg-metric-num">{baselined:02d}</div>
                <div class="sg-metric-label">baselined</div>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_finding_details(finding: Finding) -> None:
    """Renders the structured interior of an expanded finding row."""
    st.markdown('<div class="sg-finding-section-title">WHY IT MATTERS</div>', unsafe_allow_html=True)
    st.markdown(f'<div class="sg-finding-body">{html.escape(finding.rationale)}</div>', unsafe_allow_html=True)

    st.markdown('<div class="sg-finding-section-title">RECOMMENDED ACTION</div>', unsafe_allow_html=True)
    st.markdown(f'<div class="sg-finding-body">{html.escape(finding.recommendation)}</div>', unsafe_allow_html=True)

    if finding.evidence:
        st.markdown('<div class="sg-finding-section-title">EVIDENCE</div>', unsafe_allow_html=True)
        st.json(finding.evidence)

    st.markdown('<div class="sg-finding-section-title">DETAILS</div>', unsafe_allow_html=True)
    baselined_str = "Yes" if finding.baselined else "No"
    st.markdown(
        f"""
        <div class="sg-details-grid">
            <div>
                <div class="sg-detail-item-k">Category</div>
                <div class="sg-detail-item-v">{html.escape(finding.category)}</div>
            </div>
            <div>
                <div class="sg-detail-item-k">Confidence</div>
                <div class="sg-detail-item-v">{html.escape(finding.confidence)}</div>
            </div>
            <div>
                <div class="sg-detail-item-k">Baselined</div>
                <div class="sg-detail-item-v">{baselined_str}</div>
            </div>
            <div>
                <div class="sg-detail-item-k">Fingerprint</div>
                <div class="sg-detail-item-v">{html.escape(finding.fingerprint[:16])}…</div>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )
    if finding.limitations:
        st.markdown(
            f'<div class="sg-config-note"><strong>Limitations:</strong> {html.escape(finding.limitations)}</div>',
            unsafe_allow_html=True,
        )

"""Theme tokens, typography, and light/dark CSS system for SchemaGuardian."""

from typing import Dict

LIGHT_TOKENS: Dict[str, str] = {
    "bg": "#F4F3EF",
    "surface": "#FBFAF7",
    "surface_alt": "#EEEEE8",
    "surface_elevated": "#FBFAF7",
    "text": "#171918",
    "text_secondary": "#4B4F4A",
    "text_muted": "#777A74",
    "border": "#D9DAD2",
    "border_strong": "#BFC1B7",
    "forest": "#26352E",
    "forest_elevated": "#33483D",
    "forest_text": "#F2F3ED",
    "forest_muted": "#A4ADA4",
    "chartreuse": "#C7F36B",
    "chartreuse_hover": "#D5FA83",
    "chartreuse_text": "#171918",
    "critical": "#B84A43",
    "critical_surface": "#F8EAE9",
    "warning": "#C88932",
    "warning_surface": "#FBF3E6",
    "success": "#657F5A",
    "success_surface": "#ECF2E9",
}

DARK_TOKENS: Dict[str, str] = {
    "bg": "#121513",
    "surface": "#1A1F1B",
    "surface_alt": "#222A24",
    "surface_elevated": "#29332C",
    "text": "#F2F3ED",
    "text_secondary": "#A4ADA4",
    "text_muted": "#7E8A80",
    "border": "#364139",
    "border_strong": "#4A594D",
    "forest": "#26352E",
    "forest_elevated": "#33483D",
    "forest_text": "#F2F3ED",
    "forest_muted": "#A4ADA4",
    "chartreuse": "#C7F36B",
    "chartreuse_hover": "#D5FA83",
    "chartreuse_text": "#171918",
    "critical": "#EF8178",
    "critical_surface": "#3A2422",
    "warning": "#E0A14D",
    "warning_surface": "#3A2D1D",
    "success": "#9BC18C",
    "success_surface": "#243328",
}


def get_tokens(theme: str) -> Dict[str, str]:
    """Returns token dictionary for 'light' or 'dark' theme."""
    return DARK_TOKENS if theme == "dark" else LIGHT_TOKENS


def build_css(theme: str) -> str:
    """Generates complete CSS for the active theme with responsive rules and reduced-motion support."""
    t = get_tokens(theme)
    return f"""
<style>
@import url('https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@400;500;600&family=Instrument+Serif:ital@0;1&family=Inter:wght@400;500;600;700&display=swap');

:root {{
    --sg-bg: {t["bg"]};
    --sg-surface: {t["surface"]};
    --sg-surface-alt: {t["surface_alt"]};
    --sg-surface-elevated: {t["surface_elevated"]};
    --sg-text: {t["text"]};
    --sg-text-secondary: {t["text_secondary"]};
    --sg-text-muted: {t["text_muted"]};
    --sg-border: {t["border"]};
    --sg-border-strong: {t["border_strong"]};
    --sg-forest: {t["forest"]};
    --sg-forest-elevated: {t["forest_elevated"]};
    --sg-forest-text: {t["forest_text"]};
    --sg-forest-muted: {t["forest_muted"]};
    --sg-chartreuse: {t["chartreuse"]};
    --sg-chartreuse-hover: {t["chartreuse_hover"]};
    --sg-chartreuse-text: {t["chartreuse_text"]};
    --sg-critical: {t["critical"]};
    --sg-critical-surface: {t["critical_surface"]};
    --sg-warning: {t["warning"]};
    --sg-warning-surface: {t["warning_surface"]};
    --sg-success: {t["success"]};
    --sg-success-surface: {t["success_surface"]};
    --sg-font-sans: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
    --sg-font-mono: 'IBM Plex Mono', ui-monospace, SFMono-Regular, Menlo, monospace;
    --sg-font-serif: 'Instrument Serif', Georgia, serif;
}}

/* Hide Streamlit chrome that competes with the instrument top bar */
header[data-testid="stHeader"] {{
    background: transparent !important;
    height: 0 !important;
    min-height: 0 !important;
    overflow: hidden !important;
}}
#MainMenu, footer {{
    visibility: hidden;
}}

/* Base application surface */
html, body, .stApp, [data-testid="stAppViewContainer"], [data-testid="stMain"] {{
    background-color: var(--sg-bg) !important;
    color: var(--sg-text) !important;
    font-family: var(--sg-font-sans) !important;
    transition: background-color 160ms ease, color 160ms ease, border-color 160ms ease;
}}

.block-container {{
    max-width: 1240px !important;
    padding-top: 1.25rem !important;
    padding-bottom: 3rem !important;
    padding-left: 2rem !important;
    padding-right: 2rem !important;
}}

@media (max-width: 768px) {{
    .block-container {{
        padding-left: 1rem !important;
        padding-right: 1rem !important;
    }}
}}

/* Typography defaults */
p, span, label, div, li {{
    font-family: var(--sg-font-sans);
}}
code, pre {{
    font-family: var(--sg-font-mono) !important;
}}

/* Top navigation bar */
.sg-topbar {{
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 0.75rem 0 1rem 0;
    border-bottom: 1px solid var(--sg-border);
    margin-bottom: 1.75rem;
    gap: 1rem;
    flex-wrap: wrap;
}}
.sg-wordmark {{
    display: inline-flex;
    align-items: center;
    gap: 0.65rem;
    font-family: var(--sg-font-mono);
    font-size: 0.82rem;
    font-weight: 600;
    letter-spacing: 0.08em;
    color: var(--sg-text);
    text-transform: uppercase;
}}
.sg-mark {{
    display: inline-flex;
    align-items: center;
    font-family: var(--sg-font-mono);
    font-weight: 600;
    font-size: 0.95rem;
    letter-spacing: 0.02em;
    color: var(--sg-text);
}}
.sg-mark-dot {{
    display: inline-block;
    width: 6px;
    height: 6px;
    border-radius: 50%;
    margin: 0 3px;
    background-color: var(--sg-text-muted);
}}
.sg-mark-dot.active {{
    background-color: var(--sg-chartreuse);
}}
.sg-nav-meta {{
    display: inline-flex;
    align-items: center;
    gap: 1.25rem;
    font-family: var(--sg-font-mono);
    font-size: 0.72rem;
    letter-spacing: 0.08em;
    text-transform: uppercase;
    color: var(--sg-text-muted);
    flex-wrap: wrap;
}}
.sg-nav-sep {{
    color: var(--sg-border-strong);
}}

/* Hero & Readiness */
.sg-hero-title {{
    font-family: var(--sg-font-serif) !important;
    font-size: clamp(2.6rem, 5vw, 4.1rem);
    line-height: 1.02;
    font-weight: 400;
    letter-spacing: -0.02em;
    color: var(--sg-text);
    margin: 0 0 0.75rem 0;
}}
.sg-hero-sub {{
    font-size: 1rem;
    line-height: 1.55;
    color: var(--sg-text-secondary);
    max-width: 34rem;
    margin: 0;
}}
.sg-readiness-panel {{
    background-color: var(--sg-surface);
    border: 1px solid var(--sg-border);
    border-radius: 10px;
    padding: 1rem 1.25rem;
}}
.sg-kicker {{
    font-family: var(--sg-font-mono);
    font-size: 0.68rem;
    font-weight: 600;
    letter-spacing: 0.1em;
    text-transform: uppercase;
    color: var(--sg-text-muted);
    margin-bottom: 0.35rem;
}}
.sg-readiness-state {{
    display: inline-flex;
    align-items: center;
    gap: 0.5rem;
    font-family: var(--sg-font-mono);
    font-size: 0.85rem;
    font-weight: 600;
    letter-spacing: 0.06em;
    color: var(--sg-text);
    margin-bottom: 0.85rem;
}}
.sg-state-dot {{
    width: 8px;
    height: 8px;
    border-radius: 50%;
    display: inline-block;
}}
.sg-state-dot.ready {{ background-color: var(--sg-chartreuse); }}
.sg-state-dot.passed {{ background-color: var(--sg-success); }}
.sg-state-dot.failed {{ background-color: var(--sg-critical); }}
.sg-state-dot.incomplete {{ background-color: var(--sg-warning); }}

.sg-kv-row {{
    display: flex;
    justify-content: space-between;
    align-items: baseline;
    padding: 0.32rem 0;
    border-top: 1px solid var(--sg-border);
    font-size: 0.82rem;
}}
.sg-kv-label {{
    color: var(--sg-text-muted);
    font-family: var(--sg-font-mono);
    font-size: 0.72rem;
    text-transform: uppercase;
    letter-spacing: 0.06em;
}}
.sg-kv-val {{
    color: var(--sg-text);
    font-family: var(--sg-font-mono);
    font-size: 0.78rem;
    font-weight: 500;
}}

/* Section headers: 01 / SQL INPUT */
.sg-section-label {{
    font-family: var(--sg-font-mono);
    font-size: 0.72rem;
    font-weight: 600;
    letter-spacing: 0.1em;
    text-transform: uppercase;
    color: var(--sg-text-muted);
    margin: 0.25rem 0 0.75rem 0;
    padding-bottom: 0.45rem;
    border-bottom: 1px solid var(--sg-border);
}}
.sg-section-label span.slash {{
    color: var(--sg-border-strong);
    margin: 0 0.25rem;
}}

/* SQL Editor (Deep Forest surface) */
div[data-testid="stTextArea"] textarea {{
    background-color: var(--sg-forest) !important;
    color: var(--sg-forest-text) !important;
    font-family: var(--sg-font-mono) !important;
    font-size: 0.86rem !important;
    line-height: 1.6 !important;
    border: 1px solid var(--sg-forest-elevated) !important;
    border-radius: 8px !important;
    padding: 0.9rem 1rem !important;
    caret-color: var(--sg-chartreuse) !important;
}}
div[data-testid="stTextArea"] textarea:focus {{
    border-color: var(--sg-chartreuse) !important;
    box-shadow: 0 0 0 1px var(--sg-chartreuse) !important;
    outline: none !important;
}}
div[data-testid="stTextArea"] label p {{
    font-family: var(--sg-font-mono) !important;
    font-size: 0.75rem !important;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    color: var(--sg-text-muted) !important;
}}

/* Primary Run Audit button (Chartreuse) */
div[data-testid="stButton"] button[kind="primary"],
div[data-testid="stButton"] button[data-testid="stBaseButton-primary"] {{
    background-color: var(--sg-chartreuse) !important;
    color: var(--sg-chartreuse-text) !important;
    border: 1px solid var(--sg-chartreuse) !important;
    border-radius: 7px !important;
    font-family: var(--sg-font-mono) !important;
    font-size: 0.82rem !important;
    font-weight: 600 !important;
    letter-spacing: 0.04em !important;
    padding: 0.55rem 1.25rem !important;
    transition: background-color 160ms ease, border-color 160ms ease, color 160ms ease;
}}
div[data-testid="stButton"] button[kind="primary"] *,
div[data-testid="stButton"] button[data-testid="stBaseButton-primary"] * {{
    color: var(--sg-chartreuse-text) !important;
}}
div[data-testid="stButton"] button[kind="primary"]:hover,
div[data-testid="stButton"] button[data-testid="stBaseButton-primary"]:hover,
div[data-testid="stButton"] button[kind="primary"]:active,
div[data-testid="stButton"] button[data-testid="stBaseButton-primary"]:active {{
    background-color: var(--sg-chartreuse-hover) !important;
    border-color: var(--sg-chartreuse-hover) !important;
    color: var(--sg-chartreuse-text) !important;
}}
div[data-testid="stButton"] button[kind="primary"]:focus-visible,
div[data-testid="stButton"] button[data-testid="stBaseButton-primary"]:focus-visible {{
    outline: 2px solid var(--sg-text) !important;
    outline-offset: 2px !important;
}}
div[data-testid="stButton"] button[kind="primary"]:disabled,
div[data-testid="stButton"] button[data-testid="stBaseButton-primary"]:disabled {{
    background-color: var(--sg-surface-alt) !important;
    border-color: var(--sg-border) !important;
    color: var(--sg-text-muted) !important;
    opacity: 0.75 !important;
    cursor: not-allowed !important;
}}
div[data-testid="stButton"] button[kind="primary"]:disabled *,
div[data-testid="stButton"] button[data-testid="stBaseButton-primary"]:disabled * {{
    color: var(--sg-text-muted) !important;
}}

/* Secondary buttons, download buttons, and file uploader Browse button */
div[data-testid="stButton"] button[kind="secondary"],
div[data-testid="stButton"] button[data-testid="stBaseButton-secondary"],
div[data-testid="stDownloadButton"] button,
div[data-testid="stFileUploader"] button {{
    background-color: var(--sg-surface) !important;
    color: var(--sg-text) !important;
    border: 1px solid var(--sg-border-strong) !important;
    border-radius: 6px !important;
    font-family: var(--sg-font-mono) !important;
    font-size: 0.76rem !important;
    font-weight: 500 !important;
    letter-spacing: 0.03em !important;
    transition: background-color 160ms ease, border-color 160ms ease, color 160ms ease;
}}
div[data-testid="stButton"] button[kind="secondary"] *,
div[data-testid="stButton"] button[data-testid="stBaseButton-secondary"] *,
div[data-testid="stDownloadButton"] button *,
div[data-testid="stFileUploader"] button * {{
    color: var(--sg-text) !important;
}}
div[data-testid="stButton"] button[kind="secondary"]:hover,
div[data-testid="stButton"] button[data-testid="stBaseButton-secondary"]:hover,
div[data-testid="stDownloadButton"] button:hover,
div[data-testid="stFileUploader"] button:hover,
div[data-testid="stButton"] button[kind="secondary"]:active,
div[data-testid="stButton"] button[data-testid="stBaseButton-secondary"]:active,
div[data-testid="stDownloadButton"] button:active {{
    background-color: var(--sg-surface-alt) !important;
    border-color: var(--sg-text-muted) !important;
    color: var(--sg-text) !important;
}}
div[data-testid="stButton"] button[kind="secondary"]:focus-visible,
div[data-testid="stButton"] button[data-testid="stBaseButton-secondary"]:focus-visible,
div[data-testid="stDownloadButton"] button:focus-visible,
div[data-testid="stFileUploader"] button:focus-visible {{
    outline: 2px solid var(--sg-chartreuse) !important;
    outline-offset: 2px !important;
}}
div[data-testid="stDownloadButton"] button:disabled {{
    background-color: var(--sg-surface-alt) !important;
    color: var(--sg-text-muted) !important;
    border-color: var(--sg-border) !important;
    opacity: 0.65 !important;
}}

/* Inputs, selects, file uploaders, radio, multiselect */
div[data-baseweb="select"] > div,
div[data-testid="stFileUploader"] section {{
    background-color: var(--sg-surface) !important;
    border: 1px solid var(--sg-border-strong) !important;
    border-radius: 7px !important;
    color: var(--sg-text) !important;
}}
div[data-baseweb="select"] span,
div[data-baseweb="select"] input,
div[data-baseweb="select"] svg,
div[data-testid="stFileUploader"] small,
div[data-testid="stFileUploader"] span,
div[data-testid="stFileUploaderFile"] *,
div[data-testid="stRadio"] label,
div[data-testid="stRadio"] label *,
div[data-testid="stCheckbox"] label,
div[data-testid="stCheckbox"] label * {{
    color: var(--sg-text) !important;
}}
div[data-baseweb="tag"] {{
    background-color: var(--sg-surface-alt) !important;
    border: 1px solid var(--sg-border-strong) !important;
    border-radius: 4px !important;
}}
div[data-baseweb="tag"] span,
div[data-baseweb="tag"] svg {{
    color: var(--sg-text) !important;
    font-family: var(--sg-font-mono) !important;
    font-size: 0.74rem !important;
}}
ul[data-baseweb="menu"] {{
    background-color: var(--sg-surface-elevated) !important;
    border: 1px solid var(--sg-border-strong) !important;
}}
ul[data-baseweb="menu"] li,
ul[data-baseweb="menu"] li * {{
    color: var(--sg-text) !important;
    background-color: transparent !important;
}}
ul[data-baseweb="menu"] li:hover,
ul[data-baseweb="menu"] li[aria-selected="true"] {{
    background-color: var(--sg-surface-alt) !important;
    color: var(--sg-text) !important;
}}

/* Tabs */
div[data-testid="stTabs"] button[role="tab"],
div[data-testid="stTabs"] button[role="tab"] * {{
    font-family: var(--sg-font-mono) !important;
    font-size: 0.76rem !important;
    letter-spacing: 0.05em !important;
    text-transform: uppercase !important;
    color: var(--sg-text-muted) !important;
}}
div[data-testid="stTabs"] button[role="tab"]:hover,
div[data-testid="stTabs"] button[role="tab"]:hover *,
div[data-testid="stTabs"] button[role="tab"][aria-selected="true"],
div[data-testid="stTabs"] button[role="tab"][aria-selected="true"] * {{
    color: var(--sg-text) !important;
}}
div[data-testid="stTabs"] button[role="tab"][aria-selected="true"] {{
    border-bottom-color: var(--sg-chartreuse) !important;
}}

/* Configuration quiet panel */
.sg-config-block {{
    background-color: var(--sg-surface);
    border: 1px solid var(--sg-border);
    border-radius: 10px;
    padding: 1rem 1.15rem;
    margin-bottom: 0.85rem;
}}
.sg-config-note {{
    font-size: 0.8rem;
    line-height: 1.45;
    color: var(--sg-text-muted);
    margin-top: 0.35rem;
}}

/* Release Gate Result Banner (Deep Forest + narrow semantic marker) */
.sg-gate-banner {{
    background-color: var(--sg-forest);
    color: var(--sg-forest-text);
    border-radius: 10px;
    padding: 1.35rem 1.5rem;
    border: 1px solid var(--sg-forest-elevated);
    border-left-width: 5px;
    margin: 0.75rem 0 1.25rem 0;
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 1.5rem;
    flex-wrap: wrap;
}}
.sg-gate-banner.passed {{ border-left-color: var(--sg-chartreuse); }}
.sg-gate-banner.failed {{ border-left-color: var(--sg-critical); }}
.sg-gate-banner.incomplete {{ border-left-color: var(--sg-warning); }}

.sg-gate-kicker {{
    font-family: var(--sg-font-mono);
    font-size: 0.7rem;
    letter-spacing: 0.1em;
    text-transform: uppercase;
    color: var(--sg-forest-muted);
    margin-bottom: 0.25rem;
}}
.sg-gate-status {{
    font-family: var(--sg-font-mono);
    font-size: 1.5rem;
    font-weight: 600;
    letter-spacing: 0.04em;
    margin-bottom: 0.3rem;
}}
.sg-gate-status.passed {{ color: var(--sg-chartreuse); }}
.sg-gate-status.failed {{ color: #EF8178; }}
.sg-gate-status.incomplete {{ color: #E0A14D; }}

.sg-gate-desc {{
    font-size: 0.92rem;
    color: var(--sg-forest-text);
    opacity: 0.92;
}}
.sg-exit-box {{
    font-family: var(--sg-font-mono);
    font-size: 0.82rem;
    padding: 0.5rem 0.85rem;
    border-radius: 6px;
    background-color: var(--sg-forest-elevated);
    color: var(--sg-forest-text);
    border: 1px solid rgba(255, 255, 255, 0.12);
    white-space: nowrap;
}}

/* Compact Summary Metrics Band */
.sg-metrics-band {{
    display: grid;
    grid-template-columns: repeat(5, minmax(0, 1fr));
    background-color: var(--sg-surface);
    border: 1px solid var(--sg-border);
    border-radius: 10px;
    margin-bottom: 1.5rem;
    overflow: hidden;
}}
.sg-metric-cell {{
    padding: 0.95rem 1.15rem;
    border-right: 1px solid var(--sg-border);
}}
.sg-metric-cell:last-child {{
    border-right: none;
}}
.sg-metric-num {{
    font-family: var(--sg-font-sans);
    font-size: 1.95rem;
    font-weight: 600;
    line-height: 1.1;
    color: var(--sg-text);
    font-variant-numeric: tabular-nums;
}}
.sg-metric-num.critical {{ color: var(--sg-critical); }}
.sg-metric-num.high {{ color: var(--sg-warning); }}
.sg-metric-label {{
    font-family: var(--sg-font-mono);
    font-size: 0.68rem;
    text-transform: uppercase;
    letter-spacing: 0.08em;
    color: var(--sg-text-muted);
    margin-top: 0.3rem;
}}

@media (max-width: 768px) {{
    .sg-metrics-band {{
        grid-template-columns: repeat(2, minmax(0, 1fr));
    }}
    .sg-metric-cell {{
        border-bottom: 1px solid var(--sg-border);
    }}
}}

/* Expandable Finding Rows */
div[data-testid="stExpander"] {{
    background-color: var(--sg-surface) !important;
    border: 1px solid var(--sg-border) !important;
    border-radius: 8px !important;
    margin-bottom: 0.5rem !important;
}}
div[data-testid="stExpander"] summary {{
    font-family: var(--sg-font-mono) !important;
    font-size: 0.82rem !important;
    color: var(--sg-text) !important;
}}
div[data-testid="stExpander"] summary:hover {{
    background-color: var(--sg-surface-alt) !important;
}}
div[data-testid="stExpanderDetails"] {{
    border-top: 1px solid var(--sg-border) !important;
    padding-top: 0.85rem !important;
}}

.sg-finding-section-title {{
    font-family: var(--sg-font-mono);
    font-size: 0.68rem;
    font-weight: 600;
    letter-spacing: 0.09em;
    text-transform: uppercase;
    color: var(--sg-text-muted);
    margin: 0.75rem 0 0.25rem 0;
}}
.sg-finding-body {{
    font-size: 0.9rem;
    line-height: 1.55;
    color: var(--sg-text);
    margin-bottom: 0.5rem;
}}
.sg-details-grid {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(170px, 1fr));
    gap: 0.65rem;
    padding: 0.65rem 0.8rem;
    background-color: var(--sg-surface-alt);
    border: 1px solid var(--sg-border);
    border-radius: 6px;
    margin-top: 0.5rem;
}}
.sg-detail-item-k {{
    font-family: var(--sg-font-mono);
    font-size: 0.65rem;
    text-transform: uppercase;
    letter-spacing: 0.07em;
    color: var(--sg-text-muted);
}}
.sg-detail-item-v {{
    font-family: var(--sg-font-mono);
    font-size: 0.78rem;
    color: var(--sg-text);
    word-break: break-all;
}}

/* Progress steps during audit */
.sg-progress-box {{
    background-color: var(--sg-surface);
    border: 1px solid var(--sg-border);
    border-radius: 8px;
    padding: 0.85rem 1rem;
    margin: 0.65rem 0;
    font-family: var(--sg-font-mono);
    font-size: 0.78rem;
}}
.sg-progress-row {{
    display: flex;
    justify-content: space-between;
    padding: 0.22rem 0;
    color: var(--sg-text-secondary);
}}
.sg-progress-row .status-done {{ color: var(--sg-success); }}
.sg-progress-row .status-active {{ color: var(--sg-text); font-weight: 600; }}
.sg-progress-row .status-wait {{ color: var(--sg-text-muted); }}

@media (prefers-reduced-motion: reduce) {{
    *, *::before, *::after {{
        transition: none !important;
        animation: none !important;
    }}
}}
</style>
"""

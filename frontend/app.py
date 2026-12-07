import base64
import html
import io
import os
from datetime import datetime
from pathlib import Path

import altair as alt
import pandas as pd
import requests
import streamlit as st
import re

# Backend address: set API_URL (e.g. http://backend:8000 in Docker Compose)
API_URL = os.getenv("API_URL", "http://127.0.0.1:8000").rstrip("/")
LOGO_PATH = "frontend/assets/ad_security_icon.png"

# =====================================================================
# Page setup + session defaults
# =====================================================================

st.set_page_config(
    page_title="AD Security Analyzer",
    page_icon=LOGO_PATH if Path(LOGO_PATH).exists() else ":material/shield:",
    layout="wide",
)

st.session_state.setdefault("authenticated", False)
st.session_state.setdefault("profile_picture", None)
st.session_state.setdefault("auth_page", "login")
st.session_state.setdefault("page", "Overview")

# Bootstrap icons (used by the login page and the dashboard)
st.markdown(
    '<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/'
    'bootstrap-icons@1.11.3/font/bootstrap-icons.min.css">',
    unsafe_allow_html=True,
)

# =====================================================================
# Authentication (screens live in auth_ui.py)
# =====================================================================

auth_query = st.query_params.get("auth")

if auth_query in ("signup", "login"):
    st.session_state.auth_page = auth_query
    st.query_params.clear()
    st.rerun()

from auth_ui import render_auth_screen  # noqa: E402

if not st.session_state.authenticated:
    render_auth_screen(API_URL)
    st.stop()

# =====================================================================
# Dashboard styling
# =====================================================================

DASHBOARD_CSS = """
<style>
@import url('https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@400;500&family=IBM+Plex+Sans:wght@400;500;600&display=swap');

:root {
    --surface: #0b1424;
    --surface-2: #0e1a2e;
    --line: rgba(148,163,184,.15);
    --text: #e6edf7;
    --muted: #8a99b0;
    --faint: #5b6b84;
    --accent: #38bdf8;
}

.stApp {
    background:
        radial-gradient(900px 520px at 88% -8%, rgba(56,189,248,.08), transparent 60%),
        radial-gradient(760px 520px at 0% 0%, rgba(37,99,235,.09), transparent 60%),
        #060b14;
}

.stApp, .stApp p, .stApp label, .stApp input, .stApp textarea,
.stApp h1, .stApp h2, .stApp h3, .stApp button p {
    font-family: 'IBM Plex Sans', sans-serif;
}

header[data-testid="stHeader"] { background: transparent; }
[data-testid="stAppDeployButton"] { display: none; }

[data-testid="stMainBlockContainer"] {
    max-width: 1560px;
    padding: 1.4rem 2.2rem 4rem 2.2rem;
}

hr { border-color: var(--line) !important; margin: 1.4rem 0 !important; }

/* ---------- sidebar ---------- */

section[data-testid="stSidebar"] {
    background: linear-gradient(180deg, #08111f 0%, #060b14 100%);
    border-right: 1px solid var(--line);
}

.sb-brand { display: flex; align-items: center; gap: 12px; padding: 4px 6px 12px 6px; }
.sb-brand img { width: 38px; height: 38px; border-radius: 9px; }
.sb-name { font-weight: 600; font-size: 15px; color: #f4f8ff; line-height: 1.2; }
.sb-tag  { font-size: 12px; color: var(--faint); }
.sb-label { font-size: 12px; color: var(--faint); margin: 20px 8px 6px 8px; }

[class*="st-key-nav_"] button {
    height: 42px;
    justify-content: flex-start;
    background: transparent;
    border: 1px solid transparent;
    border-radius: 10px;
    color: #93a2b8;
    font-weight: 500;
    box-shadow: none;
}

[class*="st-key-nav_"] button p { color: inherit; font-size: 14px; }
[class*="st-key-nav_"] button:hover {
    background: rgba(56,189,248,.06);
    border-color: var(--line);
    color: var(--text);
}

[class*="st-key-nav_"] button[kind="primary"],
[class*="st-key-nav_"] button[data-testid="stBaseButton-primary"] {
    background: linear-gradient(90deg, rgba(56,189,248,.17), rgba(56,189,248,.04));
    border-color: rgba(56,189,248,.30);
    color: #f4f8ff;
}

.st-key-run_btn button {
    height: 44px;
    border: none;
    border-radius: 10px;
    background: linear-gradient(135deg, #0ea5e9, #2563eb);
    box-shadow: 0 8px 20px rgba(14,165,233,.20);
}
.st-key-run_btn button p { color: #fff; font-weight: 600; }
.st-key-run_btn button:hover { filter: brightness(1.08); }

.st-key-logout_btn button {
    background: transparent;
    border: 1px solid var(--line);
    border-radius: 10px;
    color: #93a2b8;
}

.sb-status { display: flex; align-items: center; gap: 8px; font-size: 13px; color: #93a2b8; padding: 2px 8px; }
.dot { width: 8px; height: 8px; border-radius: 50%; display: inline-block; background: var(--c, #22c55e); }

/* ---------- header ---------- */

.page-title { font-size: 28px; font-weight: 600; letter-spacing: -.02em; color: #f4f8ff; }
.page-sub   { font-size: 14px; color: var(--muted); margin-top: 4px; }

.chip {
    display: inline-flex; align-items: center; gap: 8px;
    padding: 8px 14px; border: 1px solid var(--line); border-radius: 999px;
    background: rgba(11,20,36,.7); font-size: 13px; color: #b6c2d4;
}

div[data-testid="stPopover"] button {
    background-color: transparent !important;
    border: 1px solid var(--line) !important;
    border-radius: 12px !important;
    color: #cbd5e1 !important;
    min-height: 44px !important;
    white-space: nowrap !important;
    min-width: max-content !important;
}

/* ---------- KPI cards ---------- */

.kpi {
    position: relative;
    padding: 20px 22px 18px 22px;
    min-height: 138px;
    background: linear-gradient(160deg, var(--surface-2), var(--surface));
    border: 1px solid var(--line);
    border-radius: 14px;
    overflow: hidden;
}
.kpi::before {
    content: ""; position: absolute; left: 0; top: 18px; bottom: 18px;
    width: 3px; border-radius: 0 3px 3px 0; background: var(--accent);
}
.kpi-top { display: flex; justify-content: space-between; align-items: center;
           font-size: 13.5px; color: var(--muted); }
.kpi-top i { color: var(--accent); font-size: 17px; }
.kpi-value { font-size: 34px; font-weight: 600; letter-spacing: -.02em; color: #f4f8ff; margin-top: 10px; line-height: 1.1; }
.kpi-value small { font-size: 15px; color: var(--faint); font-weight: 500; margin-left: 4px; letter-spacing: 0; }
.kpi-sub { font-size: 12.5px; color: var(--faint); margin-top: 6px; }
.bar { height: 6px; border-radius: 6px; background: #16233a; margin-top: 12px; overflow: hidden; }
.bar > span { display: block; height: 100%; border-radius: 6px; background: var(--accent); }

/* ---------- panels ---------- */

[class*="st-key-panel_"] {
    background: linear-gradient(160deg, var(--surface-2), var(--surface));
    border: 1px solid var(--line);
    border-radius: 14px;
    padding: 20px 22px;
}
.panel-title { font-size: 16px; font-weight: 600; color: #f4f8ff; }
.panel-sub   { font-size: 13px; color: var(--muted); margin: 2px 0 12px 0; }

.legend { display: flex; flex-wrap: wrap; gap: 8px 18px; justify-content: center; font-size: 13px; color: #b6c2d4; }
.legend b { color: #f4f8ff; font-weight: 600; margin-left: 4px; }

.inv-row { display: flex; align-items: center; justify-content: space-between;
           padding: 13px 0; border-bottom: 1px solid var(--line); font-size: 14px; color: #b6c2d4; }
.inv-row:last-child { border-bottom: none; }
.inv-row i { color: var(--accent); margin-right: 10px; }
.inv-row b { color: #f4f8ff; font-size: 17px; font-weight: 600; }

.rec { display: flex; gap: 12px; padding: 12px 0; border-bottom: 1px solid var(--line);
       font-size: 14px; line-height: 1.5; color: #c7d2e3; }
.rec:last-child { border-bottom: none; }
.rec i { color: #22c55e; margin-top: 2px; }

.strip { display: flex; align-items: center; gap: 12px; padding: 13px 18px; margin: 14px 0 18px 0;
         border: 1px solid color-mix(in srgb, var(--c) 35%, transparent);
         background: color-mix(in srgb, var(--c) 9%, transparent);
         border-radius: 12px; font-size: 14px; color: #dbe4f0; }
.strip i { color: var(--c); font-size: 17px; }

/* ---------- tables ---------- */

.tbl-wrap { overflow-x: auto; border: 1px solid var(--line); border-radius: 12px; background: rgba(8,15,28,.6); }
.tbl { width: 100%; border-collapse: collapse; font-size: 13.5px; }
.tbl th { text-align: left; padding: 12px 16px; font-weight: 500; font-size: 13px; color: var(--muted);
          background: rgba(15,26,46,.9); border-bottom: 1px solid var(--line); white-space: nowrap; }
.tbl td { padding: 13px 16px; color: #d4deee; border-bottom: 1px solid rgba(148,163,184,.08); vertical-align: top; }
.tbl tr:last-child td { border-bottom: none; }
.tbl tbody tr:hover td { background: rgba(56,189,248,.04); }
.mono { font-family: 'IBM Plex Mono', monospace; font-size: 12.5px; color: #c7d2e3; }
.tbl-note { font-size: 12.5px; color: var(--faint); margin-top: 8px; }
.ok { color: #22c55e; } .muted { color: #5b6b84; }

.pill { display: inline-flex; align-items: center; gap: 6px; padding: 3px 10px; border-radius: 999px;
        font-size: 12.5px; font-weight: 500; white-space: nowrap; color: var(--c);
        background: color-mix(in srgb, var(--c) 13%, transparent);
        border: 1px solid color-mix(in srgb, var(--c) 32%, transparent); }

.tbl td .pill { white-space: normal; margin: 2px 0; line-height: 1.35; }

.cellbar { display: flex; align-items: center; gap: 10px; min-width: 110px; }
.cellbar b { width: 28px; font-weight: 600; color: #f4f8ff; }
.cellbar .bar { flex: 1; margin: 0; height: 5px; }

/* ---------- empty state / key-values ---------- */

.empty { text-align: center; padding: 42px 20px; border: 1px dashed var(--line); border-radius: 14px; background: rgba(11,20,36,.5); }
.empty i { font-size: 30px; color: var(--faint); }
.empty-title { font-size: 16px; font-weight: 600; color: var(--text); margin-top: 10px; }
.empty-text  { font-size: 13.5px; color: var(--muted); margin-top: 4px; }

.kv { display: grid; grid-template-columns: 1fr 1fr; gap: 18px 28px; margin-top: 14px; }
.kv-l { font-size: 12.5px; color: var(--faint); }
.kv-v { font-size: 14px; color: var(--text); margin-top: 3px; word-break: break-word; }

.block { padding: 12px 14px; border-radius: 8px; background: #0a1322; border-left: 3px solid var(--c, #38bdf8);
         font-size: 14px; line-height: 1.6; color: #b8c3d1; margin-bottom: 14px; }
.block-label { font-size: 12.5px; color: var(--faint); margin: 14px 0 6px 0; }

/* ---------- Streamlit widgets ---------- */

.stApp div[data-testid="stTextInputRootElement"],
.stApp div[data-baseweb="select"] > div {
    background: #0a1322;
    border-color: #1f2f48;
    border-radius: 10px;
}

.stApp .stButton > button, .stApp .stDownloadButton > button {
    border-radius: 10px;
    border: 1px solid #25364f;
    background: #0e1a2e;
    color: #e6edf7;
    font-weight: 500;
}
.stApp .stButton > button:hover, .stApp .stDownloadButton > button:hover {
    border-color: #38bdf8;
    color: #fff;
}

div[data-testid="stExpander"] {
    border: 1px solid var(--line);
    border-radius: 12px;
    background: rgba(11,20,36,.7);
    overflow: hidden;
}

div[data-testid="stDataFrame"] { border: 1px solid var(--line); border-radius: 12px; overflow: hidden; }

@media (prefers-reduced-motion: reduce) { * { transition: none !important; } }
</style>
"""

st.html(DASHBOARD_CSS)

# =====================================================================
# Data access
# =====================================================================


def auth_headers():
    token = st.session_state.get("token")
    return {"Authorization": f"Bearer {token}"} if token else {}


def session_expired():
    """The backend rejected our token: send the user back to sign in."""
    st.session_state.update(authenticated=False, token=None, page="Overview")
    st.session_state.signin_notice = "Your session expired. Sign in again."
    st.rerun()


@st.cache_data(ttl=10, show_spinner=False)
def _fetch(endpoint, token):
    # token is part of the cache key, so users never see each other's cache
    try:
        timeout = 10 if endpoint.startswith("ai/") else 5
        response = requests.get(
            f"{API_URL}/{endpoint}",
            headers={"Authorization": f"Bearer {token}"} if token else {},
            timeout=timeout,
        )
        if response.status_code == 200:
            return 200, response.json()
        return response.status_code, []
    except requests.exceptions.RequestException:
        return 0, []


def get_data(endpoint):
    status_code, data = _fetch(endpoint, st.session_state.get("token"))
    if status_code == 401:
        _fetch.clear()
        session_expired()
    return data


get_data.clear = _fetch.clear


@st.cache_data(ttl=5, show_spinner=False)
def backend_online():
    try:
        requests.get(API_URL, timeout=2)
        return True
    except requests.exceptions.RequestException:
        return False


def sync_from_ad():
    try:
        response = requests.post(f"{API_URL}/ldap/sync", headers=auth_headers(), timeout=300)
    except requests.exceptions.RequestException:
        return "Couldn't reach the backend. Check that the API is running."
    if response.status_code == 200:
        data = response.json()
        imported = data.get("imported", {})
        return (
            f"Synced {data.get('directory', {}).get('domain_name') or 'AD'}: "
            f"{imported.get('users_added', 0)} users, {imported.get('groups_added', 0)} groups, "
            f"{imported.get('computers_added', 0)} computers. "
            f"{data.get('total_findings', 0)} findings."
        )
    try:
        detail = response.json().get("detail")
    except ValueError:
        detail = response.text[:200]
    return f"AD sync failed: {detail}"


def run_analysis():
    try:
        response = requests.post(f"{API_URL}/analyze", headers=auth_headers(), timeout=30)
        return response.status_code == 200
    except requests.exceptions.RequestException:
        return False


# =====================================================================
# Helpers
# =====================================================================

SEV_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
SEV = {
    "CRITICAL": ("Critical", "#ef4444", "bi-exclamation-octagon-fill"),
    "HIGH": ("High", "#f97316", "bi-exclamation-triangle-fill"),
    "MEDIUM": ("Medium", "#eab308", "bi-exclamation-circle-fill"),
    "LOW": ("Low", "#38bdf8", "bi-info-circle-fill"),
}
TONE = {
    "ok": "#22c55e",
    "warn": "#f59e0b",
    "info": "#60a5fa",
    "muted": "#94a3b8",
    "danger": "#ef4444",
}


def esc(value):
    """HTML-escape any value (data from the API is never trusted)."""
    if value is None or (isinstance(value, float) and value != value):
        return "—"
    return html.escape(str(value))


def pill(label, color, icon=None):
    icon_html = f'<i class="bi {icon}"></i>' if icon else ""
    return f'<span class="pill" style="--c:{color}">{icon_html}{esc(label)}</span>'


def sev_pill(severity):
    key = str(severity).upper()
    label, color, icon = SEV.get(key, (esc(severity), "#94a3b8", "bi-dash-circle"))
    return pill(label, color, icon)


def tone_pill(label, tone, icon):
    return pill(label, TONE[tone], icon)


def ensure_cols(df, columns):
    """Make sure a dataframe has every column (empty API responses etc.)."""
    df = df.copy()
    for col in columns:
        if col not in df.columns:
            df[col] = None
    return df


def count_true(df, col):
    if df.empty or col not in df.columns:
        return 0
    return int(df[col].fillna(False).astype(bool).sum())


def bar_color(score):
    if score >= 80:
        return "#22c55e"
    if score >= 50:
        return "#f59e0b"
    return "#ef4444"


def render_cell(value, kind):
    if kind == "html":
        return value if isinstance(value, str) else esc(value)
    if kind == "mono":
        return f'<span class="mono">{esc(value)}</span>'
    if kind == "sev":
        return sev_pill(value)
    if kind == "bool":
        if value is None or value != value:
            return '<i class="bi bi-dash muted"></i>'
        return (
            '<i class="bi bi-check-circle-fill ok"></i>'
            if bool(value)
            else '<i class="bi bi-dash-circle muted"></i>'
        )
    if kind == "risk":
        try:
            number = float(value)
        except (TypeError, ValueError):
            return esc(value)
        width = min(number / 15 * 100, 100)
        return (
            f'<div class="cellbar"><b>{number:g}</b>'
            f'<div class="bar"><span style="width:{width}%;--accent:#38bdf8"></span></div></div>'
        )
    if kind == "score":
        try:
            number = float(value)
        except (TypeError, ValueError):
            return esc(value)
        return (
            f'<div class="cellbar"><b>{number:g}</b>'
            f'<div class="bar"><span style="width:{min(number,100)}%;'
            f'background:{bar_color(number)}"></span></div></div>'
        )
    return esc(value)


def empty_state(icon, title, text):
    st.html(
        f'<div class="empty"><i class="bi {icon}"></i>'
        f'<div class="empty-title">{esc(title)}</div>'
        f'<div class="empty-text">{esc(text)}</div></div>'
    )


def render_table(df, columns, max_rows=100, empty=("bi-inbox", "Nothing to show", "No records match.")):
    """columns: list of (key, header, kind)."""
    if df is None or df.empty:
        empty_state(*empty)
        return

    head = "".join(f"<th>{esc(h)}</th>" for _, h, _ in columns)
    body = []
    for _, row in df.head(max_rows).iterrows():
        cells = "".join(
            f"<td>{render_cell(row.get(key), kind)}</td>" for key, _, kind in columns
        )
        body.append(f"<tr>{cells}</tr>")

    note = ""
    if len(df) > max_rows:
        note = f'<div class="tbl-note">Showing the first {max_rows} of {len(df)} rows. Use the filters to narrow the list.</div>'

    st.html(
        f'<div class="tbl-wrap"><table class="tbl"><thead><tr>{head}</tr></thead>'
        f'<tbody>{"".join(body)}</tbody></table></div>{note}'
    )


def kpi_card(label, value, sub, icon, accent="#38bdf8", bar=None, suffix=""):
    bar_html = (
        f'<div class="bar"><span style="width:{max(0, min(bar, 100))}%"></span></div>'
        if bar is not None
        else ""
    )
    return (
        f'<div class="kpi" style="--accent:{accent}">'
        f'<div class="kpi-top"><span>{esc(label)}</span><i class="bi {icon}"></i></div>'
        f'<div class="kpi-value">{esc(value)}<small>{esc(suffix)}</small></div>'
        f'<div class="kpi-sub">{esc(sub)}</div>{bar_html}</div>'
    )


def kpi_row(items):
    columns = st.columns(len(items))
    for column, item in zip(columns, items):
        with column:
            st.html(kpi_card(**item))


def panel(name):
    return st.container(key=f"panel_{name}")


def panel_title(title, subtitle=""):
    sub = f'<div class="panel-sub">{esc(subtitle)}</div>' if subtitle else ""
    st.html(f'<div class="panel-title">{esc(title)}</div>{sub}')


def kv_grid(items):
    cells = "".join(
        f'<div><div class="kv-l">{esc(label)}</div><div class="kv-v">{value}</div></div>'
        for label, value in items
    )
    return f'<div class="kv">{cells}</div>'


def status_strip(color, icon, text):
    st.html(f'<div class="strip" style="--c:{color}"><i class="bi {icon}"></i><span>{text}</span></div>')


@st.cache_data(show_spinner=False)
def logo_b64():
    for candidate in (Path(LOGO_PATH), Path(__file__).parent / LOGO_PATH):
        try:
            return base64.b64encode(candidate.read_bytes()).decode()
        except OSError:
            continue
    return ""


# =====================================================================
# Load data and compute metrics
# =====================================================================

users = get_data("users")
groups = get_data("groups")
computers = get_data("computers")
findings = get_data("findings")
assets = get_data("assets")

users_df = pd.DataFrame(users)
groups_df = pd.DataFrame(groups)
computers_df = pd.DataFrame(computers)
findings_df = pd.DataFrame(findings)
assets_df = pd.DataFrame(assets)


def calculate_risk_priority(row):
    score = {"CRITICAL": 10, "HIGH": 8, "MEDIUM": 5, "LOW": 2}.get(row.get("severity"), 0)
    affected = str(row.get("affected_object", "")).lower()
    title = str(row.get("title", "")).lower()

    if "admin" in affected or "privileged" in affected:
        score += 3
    if "inactive" in title or "disabled" in title:
        score += 2
    if "stale" in title:
        score += 2
    return score


if not findings_df.empty:
    findings_df = ensure_cols(
        findings_df,
        ["severity", "title", "category", "affected_object", "description", "recommendation"],
    )
    findings_df["risk_score"] = findings_df.apply(calculate_risk_priority, axis=1)
    findings_df = findings_df.sort_values("risk_score", ascending=False).reset_index(drop=True)

sev_counts = {
    s: (int((findings_df["severity"] == s).sum()) if not findings_df.empty else 0)
    for s in SEV_ORDER
}
critical, high, medium, low = (sev_counts[s] for s in SEV_ORDER)
total_findings = len(findings_df)

risk_data = get_data("risk-score")
if not isinstance(risk_data, dict):
    risk_data = {"score": 100, "breakdown": []}
security_score = int(risk_data.get("score", 100))
score_breakdown = risk_data.get("breakdown") or []

if security_score >= 90:
    risk_status, risk_color = "Low risk", "#22c55e"
elif security_score >= 70:
    risk_status, risk_color = "Moderate risk", "#38bdf8"
elif security_score >= 40:
    risk_status, risk_color = "High risk", "#f59e0b"
else:
    risk_status, risk_color = "Critical risk", "#ef4444"

privileged_users = count_true(users_df, "privileged")
stale_computers = count_true(computers_df, "stale")


def build_recommendations():
    titles = (
        " ".join(findings_df["title"].astype(str).tolist()).lower()
        if not findings_df.empty
        else ""
    )
    recs = []
    if critical or high:
        recs.append("Prioritize remediation of high and critical security findings.")
    if "privileged" in titles:
        recs.append("Review privileged user accounts and remove unnecessary administrative access.")
    if "password" in titles and "expire" in titles:
        recs.append("Review accounts configured with passwords that never expire.")
    if "disabled" in titles:
        recs.append("Investigate disabled privileged accounts and remove unnecessary access.")
    if "stale" in titles:
        recs.append("Investigate stale computer accounts and remove or disable unused machines.")
    if "empty" in titles:
        recs.append("Review empty or unused security groups.")
    recs.append("Apply least-privilege principles across the Active Directory environment.")
    return recs


def top_risky_objects(n=6):
    if findings_df.empty:
        return pd.DataFrame(columns=["affected_object", "findings", "risk_score"])
    return (
        findings_df.groupby("affected_object", dropna=False)
        .agg(findings=("title", "count"), risk_score=("risk_score", "sum"))
        .reset_index()
        .sort_values("risk_score", ascending=False)
        .head(n)
    )


# =====================================================================
# Charts
# =====================================================================

CHART_FONT = "IBM Plex Sans"


def severity_donut():
    data = pd.DataFrame(
        {
            "Severity": [SEV[s][0] for s in SEV_ORDER],
            "Findings": [sev_counts[s] for s in SEV_ORDER],
        }
    )
    domain = [SEV[s][0] for s in SEV_ORDER]
    colors = [SEV[s][1] for s in SEV_ORDER]

    arc = (
        alt.Chart(data)
        .mark_arc(innerRadius=72, outerRadius=102, cornerRadius=3, stroke="#0b1424", strokeWidth=2)
        .encode(
            theta=alt.Theta("Findings:Q", stack=True),
            color=alt.Color("Severity:N", scale=alt.Scale(domain=domain, range=colors), legend=None),
            tooltip=["Severity:N", "Findings:Q"],
        )
    )
    total_text = (
        alt.Chart(pd.DataFrame({"t": [str(total_findings)]}))
        .mark_text(size=34, fontWeight=600, color="#f4f8ff", font=CHART_FONT)
        .encode(text="t:N")
    )
    caption = (
        alt.Chart(pd.DataFrame({"t": ["findings"]}))
        .mark_text(size=12, dy=26, color="#8a99b0", font=CHART_FONT)
        .encode(text="t:N")
    )
    chart = (
        alt.layer(arc, total_text, caption)
        .properties(height=240)
        .configure(background="transparent")
        .configure_view(stroke=None)
    )
    st.altair_chart(chart, width="stretch", theme=None)

    legend = "".join(
        f'<span><span class="dot" style="--c:{SEV[s][1]}"></span> {SEV[s][0]}<b>{sev_counts[s]}</b></span>'
        for s in SEV_ORDER
    )
    st.html(f'<div class="legend">{legend}</div>')


def risky_objects_chart(n=6):
    data = top_risky_objects(n).copy()
    data["label"] = data["affected_object"].astype(str).str.slice(0, 30)

    chart = (
        alt.Chart(data)
        .mark_bar(cornerRadiusEnd=4, height=16, color="#38bdf8")
        .encode(
            x=alt.X("risk_score:Q", title=None, axis=alt.Axis(tickMinStep=1)),
            y=alt.Y("label:N", sort=None, title=None, axis=alt.Axis(labelLimit=200)),
            tooltip=[
                alt.Tooltip("affected_object:N", title="Object"),
                alt.Tooltip("findings:Q", title="Findings"),
                alt.Tooltip("risk_score:Q", title="Risk score"),
            ],
        )
        .properties(height=max(120, 42 * len(data)))
        .configure(background="transparent")
        .configure_view(stroke=None)
        .configure_axis(
            labelColor="#8a99b0",
            labelFont=CHART_FONT,
            labelFontSize=12,
            gridColor="#16233a",
            domain=False,
            tickColor="transparent",
        )
    )
    st.altair_chart(chart, width="stretch", theme=None)


# =====================================================================
# Shared page chrome: header + sidebar
# =====================================================================

NAV = [
    ("Overview", "dashboard"),
    ("Findings", "security"),
    ("Users", "person"),
    ("Groups", "groups"),
    ("Computers", "computer"),
    ("Assets", "devices"),
    ("AI Investigation", "psychology"),
    ("Ask AI", "forum"),
    ("Reports", "description"),
]


def go_to(page):
    st.session_state.page = page


def log_out():
    st.session_state.update(authenticated=False, username="", role="", token=None, page="Overview")
    _fetch.clear()


def render_sidebar():
    with st.sidebar:
        logo = logo_b64()
        logo_html = f'<img src="data:image/png;base64,{logo}" alt="">' if logo else ""
        st.html(
            f'<div class="sb-brand">{logo_html}<div>'
            '<div class="sb-name">AD Security</div>'
            '<div class="sb-tag">Security Analyzer</div></div></div>'
        )

        st.html('<div class="sb-label">Navigation</div>')
        for name, icon in NAV:
            st.button(
                f":material/{icon}:  {name}",
                key=f"nav_{name}",
                width="stretch",
                type="primary" if st.session_state.page == name else "secondary",
                on_click=go_to,
                args=(name,),
            )

        st.html('<div class="sb-label">Operations</div>')
        if st.button(
            ":material/play_arrow:  Run security analysis",
            key="run_btn",
            width="stretch",
        ):
            with st.spinner("Running security analysis..."):
                ok = run_analysis()
            get_data.clear()
            st.session_state.flash = (
                "Analysis completed." if ok else "Couldn't reach the backend. Check that the API is running."
            )
            st.rerun()

        ldap = get_data("ldap/status")
        ldap = ldap if isinstance(ldap, dict) else {}
        if st.button(
            ":material/sync:  Sync from Active Directory",
            key="ldap_sync_btn",
            width="stretch",
            disabled=not ldap.get("configured") or st.session_state.get("role") != "Admin",
            help=("Only an Admin can sync from Active Directory."
                  if st.session_state.get("role") != "Admin" else
                  None if ldap.get("configured") else
                  "Set LDAP_SERVER, LDAP_USER and LDAP_PASSWORD in .env to connect a real AD lab."),
        ):
            with st.spinner("Reading Active Directory..."):
                st.session_state.flash = sync_from_ad()
            get_data.clear()
            st.rerun()

        directory = ldap.get("directory") or {}
        if directory.get("source"):
            source = "Live AD (LDAP)" if directory["source"] == "ldap" else "Sample data"
            synced = str(directory.get("synced_at") or "").replace("T", " ")[:16]
            st.html(
                f'<div class="sb-status"><i class="bi bi-diagram-3"></i>'
                f'{esc(directory.get("domain_name") or "unknown domain")} · {esc(source)}</div>'
                + (f'<div class="sb-status" style="color:#5b6b84">Synced {esc(synced)}</div>'
                   if directory["source"] == "ldap" else "")
            )

        st.divider()
        st.button(
            ":material/logout:  Log out",
            key="logout_btn",
            width="stretch",
            on_click=log_out,
        )

        online = backend_online()
        color = "#22c55e" if online else "#ef4444"
        text = "Backend connected" if online else "Backend offline"
        st.html(f'<div class="sb-status"><span class="dot" style="--c:{color}"></span>{text}</div>')


def render_profile():
    username = st.session_state.get("username", "User")
    role = st.session_state.get("role", "User")
    picture = st.session_state.profile_picture


    if picture is not None:
        from PIL import Image, ImageDraw, ImageOps

        try:
            image = Image.open(io.BytesIO(picture.getvalue())).convert("RGBA")
            image = ImageOps.fit(image, (64, 64), method=Image.Resampling.LANCZOS)
            mask = Image.new("L", (64, 64), 0)
            ImageDraw.Draw(mask).ellipse((0, 0, 63, 63), fill=255)
            avatar = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
            avatar.paste(image, (0, 0), mask)
            buffer = io.BytesIO()
            avatar.save(buffer, format="PNG")
            encoded = base64.b64encode(buffer.getvalue()).decode()
            st.html(
                "<style>div[data-testid='stPopover'] button {"
                f"background-image: url('data:image/png;base64,{encoded}') !important;"
                "background-repeat: no-repeat !important;"
                "background-position: 8px center !important;"
                "background-size: clamp(22px, 3vw, 30px) clamp(22px, 3vw, 30px) !important;"
                "padding-left: clamp(36px, 4vw, 50px) !important;}</style>"
            )
        except Exception:
            pass

    else:
        default_avatar = """
        <svg xmlns="http://www.w3.org/2000/svg" width="64" height="64"
            viewBox="0 0 64 64">
            <circle cx="32" cy="32" r="32" fill="#334155"/>
            <circle cx="32" cy="24" r="10" fill="#cbd5e1"/>
            <path d="M14 52c2-11 9-17 18-17s16 6 18 17"
                fill="#cbd5e1"/>
        </svg>
        """
        encoded = base64.b64encode(default_avatar.encode()).decode()

        st.html(
            "<style>div[data-testid='stPopover'] button {"
            f"background-image: url('data:image/svg+xml;base64,{encoded}') !important;"
            "background-repeat: no-repeat !important;"
            "background-position: 8px center !important;"
            "background-size: clamp(22px, 3vw, 30px) clamp(22px, 3vw, 30px) !important;"
            "padding-left: clamp(36px, 4vw, 50px) !important;}</style>"
        )

    with st.popover(username, width="content"):
        st.markdown("### Profile")
        if picture is not None:
            st.image(picture, width=100)
        else:
            st.markdown(
                """
                <div style="
                    width:100px;
                    height:100px;
                    border-radius:50%;
                    background:#475569;
                    display:flex;
                    align-items:center;
                    justify-content:center;
                    margin-bottom:10px;
                ">
                    <i class="bi bi-person-fill"
                    style="
                        font-size:55px;
                        color:#cbd5e1;
                    ">
                    </i>
                </div>
                """,
                unsafe_allow_html=True
            )
        st.markdown(f"**{username}**")
        st.caption(role)

        uploaded = st.file_uploader(
            "Change profile picture",
            type=["png", "jpg", "jpeg"],
            key="profile_picture_uploader",
        )
        if uploaded is not None and uploaded is not picture:
            st.session_state.profile_picture = uploaded
            st.rerun()


def page_header(title, subtitle):
    left, middle, right = st.columns([6, 2.3, 1.4], vertical_alignment="center")
    with left:
        stamp = datetime.now().strftime("%H:%M")
        st.html(
            f'<div class="page-title">{esc(title)}</div>'
            f'<div class="page-sub">{esc(subtitle)} · Updated {stamp}</div>'
        )
    with middle:
        online = backend_online()
        color = "#22c55e" if online else "#ef4444"
        text = "Backend connected" if online else "Backend offline"
        st.html(
            f'<div style="display:flex;justify-content:flex-end">'
            f'<span class="chip"><span class="dot" style="--c:{color}"></span>{text}</span></div>'
        )
    with right:
        render_profile()


# =====================================================================
# Pages
# =====================================================================


def overview_alert():
    if total_findings == 0:
        status_strip("#22c55e", "bi-check-circle-fill", "No security issues were detected.")
    elif critical > 0:
        status_strip("#ef4444", "bi-exclamation-octagon-fill",
                     f"<b>Immediate attention required:</b> {critical} critical finding(s) detected.")
    elif high > 0:
        status_strip("#f97316", "bi-exclamation-triangle-fill",
                     f"<b>High-severity issues detected:</b> {high} finding(s) need review.")
    else:
        status_strip("#38bdf8", "bi-info-circle-fill",
                     "The assessment found lower-severity issues that should be reviewed.")


def page_overview():
    page_header("Security overview", "Active Directory security assessment")
    overview_alert()

    kpi_row([
        dict(label="Security score", value=security_score, suffix="/100", sub=risk_status,
             icon="bi-speedometer2", accent=risk_color, bar=security_score),
        dict(label="Open findings", value=total_findings,
             sub=f"{critical} critical, {high} high", icon="bi-shield-exclamation", accent="#f97316"),
        dict(label="Privileged accounts", value=privileged_users,
             sub=f"of {len(users_df)} user accounts", icon="bi-person-lock", accent="#60a5fa"),
        dict(label="Stale computers", value=stale_computers,
             sub=f"of {len(computers_df)} computers", icon="bi-pc-display", accent="#eab308"),
    ])

    st.write("")
    col_a, col_b, col_c = st.columns([1.05, 1.25, 0.8])

    with col_a:
        with panel("severity"):
            panel_title("Findings by severity", "Distribution across the current assessment")
            if total_findings:
                severity_donut()
            else:
                empty_state("bi-shield-check", "No findings", "Run the security analysis to detect issues.")

    with col_b:
        with panel("objects"):
            panel_title("Top risky objects", "Combined risk score per affected object")
            if total_findings:
                risky_objects_chart()
            else:
                empty_state("bi-bullseye", "Nothing to rank", "Risky objects appear after an analysis.")

    with col_c:
        with panel("inventory"):
            panel_title("Environment", "Objects in the directory")
            st.html(
                '<div>'
                f'<div class="inv-row"><span><i class="bi bi-person"></i>Users</span><b>{len(users_df)}</b></div>'
                f'<div class="inv-row"><span><i class="bi bi-people"></i>Groups</span><b>{len(groups_df)}</b></div>'
                f'<div class="inv-row"><span><i class="bi bi-pc-display"></i>Computers</span><b>{len(computers_df)}</b></div>'
                f'<div class="inv-row"><span><i class="bi bi-hdd-network"></i>Assets</span><b>{len(assets_df)}</b></div>'
                '</div>'
            )

    st.write("")
    col_d, col_e = st.columns([1.8, 1])

    with col_d:
        with panel("attention"):
            panel_title("Needs attention", "Highest-risk findings right now")
            render_table(
                findings_df.head(6),
                [("severity", "Severity", "sev"), ("title", "Finding", "text"),
                 ("affected_object", "Affected object", "mono"), ("risk_score", "Risk", "risk")],
                empty=("bi-shield-check", "No findings", "Run the security analysis to detect issues."),
            )
            st.button("View all findings", key="goto_findings", on_click=go_to, args=("Findings",))

    with col_e:
        with panel("actions"):
            panel_title("Recommended actions", "Based on the findings above")
            items = "".join(
                f'<div class="rec"><i class="bi bi-check2-circle"></i><span>{esc(r)}</span></div>'
                for r in build_recommendations()[:5]
            )
            st.html(f"<div>{items}</div>")


def explain_with_ai(finding_id):
    try:
        response = requests.post(f"{API_URL}/ai/findings/{finding_id}/explain", headers=auth_headers(), timeout=300)
        if response.status_code == 200:
            st.session_state.setdefault("explanations", {})[finding_id] = response.json()
        else:
            st.session_state.flash = "Couldn't explain this finding."
    except requests.exceptions.RequestException:
        st.session_state.flash = "Couldn't reach the backend. Check that the API is running."


def render_finding_ai(item):
    finding_id = int(item["id"]) if "id" in item and item["id"] == item["id"] else None
    if finding_id is None:
        return

    response = get_data("remediation")
    playbooks: dict = response if isinstance(response, dict) else {}
    playbook = playbooks.get(str(finding_id))
    if playbook:
        playbook = dict(playbook, finding_id=finding_id)
        st.html('<div class="block-label">Remediation playbook</div>')
        render_playbook(playbook, key=f"finding_{finding_id}")

    result = st.session_state.get("explanations", {}).get(finding_id)
    if result is None:
        if st.button("Explain with AI", icon=":material/auto_awesome:", key=f"explain_{finding_id}"):
            with st.spinner("Asking the local model..."):
                explain_with_ai(finding_id)
            st.rerun()
        return

    explanation = result.get("explanation")
    if not explanation:
        st.warning(f"AI explanation unavailable: {result.get('error')}")
        return

    st.html(
        '<div class="block-label">AI explanation</div>'
        f'<div class="block" style="--c:#a78bfa">{esc(explanation.get("explanation"))}</div>'
        '<div class="block-label">Business impact</div>'
        f'<div class="block" style="--c:#f97316">{esc(explanation.get("business_impact"))}</div>'
    )
    before, after = explanation.get("before_you_change") or [], explanation.get("after_the_change") or []
    c1, c2 = st.columns(2)
    with c1:
        st.markdown("**Before you change it**")
        for line in before:
            st.markdown(f"- {line}")
    with c2:
        st.markdown("**After the change**")
        for line in after:
            st.markdown(f"- {line}")


def page_findings():
    page_header("Security findings", "Review and triage issues found in the directory")

    if findings_df.empty:
        empty_state("bi-shield-check", "No security findings",
                    "Run the security analysis from the sidebar to identify potential issues.")
        return

    def risk_label(score):
        if score >= 9:
            return "Critical risk"
        if score >= 7:
            return "High risk"
        if score >= 4:
            return "Medium risk"
        return "Low risk"

    data = findings_df.copy()
    data["risk_level"] = data["risk_score"].apply(risk_label)

    f1, f2, f3, f4 = st.columns([1, 1, 1.3, 1.7])
    with f1:
        severity = st.selectbox("Severity", ["All"] + SEV_ORDER)
    with f2:
        category = st.selectbox("Category", ["All"] + sorted(data["category"].dropna().astype(str).unique().tolist()))
    with f3:
        affected = st.selectbox("Affected object", ["All"] + sorted(data["affected_object"].dropna().astype(str).unique().tolist()))
    with f4:
        query = st.text_input("Search", placeholder="Search findings...")

    if severity != "All":
        data = data[data["severity"] == severity]
    if category != "All":
        data = data[data["category"].astype(str) == category]
    if affected != "All":
        data = data[data["affected_object"].astype(str) == affected]
    if query:
        needle = query.lower()
        data = data[data.astype(str).apply(lambda r: r.str.lower().str.contains(needle, regex=False).any(), axis=1)]

    kpi_row([
        dict(label="Findings shown", value=len(data), sub="Matching the filters", icon="bi-funnel"),
        dict(label="Total risk score", value=int(data["risk_score"].sum()) if len(data) else 0,
             sub="Combined across shown findings", icon="bi-graph-up", accent="#f97316"),
        dict(label="Highest risk score", value=int(data["risk_score"].max()) if len(data) else 0,
             sub="Single worst finding", icon="bi-lightning-charge", accent="#ef4444"),
    ])

    st.write("")
    with panel("findings_table"):
        panel_title("All findings", "Sorted by risk score")
        render_table(
            data,
            [("severity", "Severity", "sev"), ("risk_level", "Risk level", "text"),
             ("title", "Finding", "text"), ("affected_object", "Affected object", "mono"),
             ("category", "Category", "text"), ("risk_score", "Risk score", "risk")],
            empty=("bi-search", "No matching findings", "Try changing or clearing the filters."),
        )

    if data.empty:
        return

    st.write("")
    panel_title("Finding details", "Why each issue matters and how to fix it")
    for _, item in data.head(25).iterrows():
        label, color, icon = SEV.get(str(item["severity"]).upper(), ("Unknown", "#94a3b8", "bi-dash-circle"))
        with st.expander(f"{item['title']} — {item['affected_object']}"):
            st.html(
                kv_grid([
                    ("Severity", sev_pill(item["severity"])),
                    ("Risk score", esc(item["risk_score"])),
                    ("Category", esc(item["category"])),
                    ("Affected object", f'<span class="mono">{esc(item["affected_object"])}</span>'),
                ])
                + '<div class="block-label">Why this matters</div>'
                + f'<div class="block" style="--c:#38bdf8">{esc(item["description"])}</div>'
                + '<div class="block-label">Recommended action</div>'
                + f'<div class="block" style="--c:#22c55e">{esc(item["recommendation"])}</div>'
            )
            render_finding_ai(item)
    if len(data) > 25:
        st.caption(f"Showing details for the 25 highest-risk findings out of {len(data)}.")


def page_users():
    page_header("Users", "Directory accounts and their security status")

    if users_df.empty:
        empty_state("bi-person", "No users loaded", "Run the security analysis to import directory users.")
        return

    data = ensure_cols(
        users_df,
        ["username", "display_name", "enabled", "privileged", "password_never_expires", "last_logon"],
    )

    def status(row):
        enabled, privileged = bool(row["enabled"]), bool(row["privileged"])
        if not enabled and privileged:
            return "Disabled privileged"
        if row["password_never_expires"]:
            return "Password never expires"
        if privileged:
            return "Privileged account"
        return "No major finding"

    styles = {
        "Disabled privileged": ("danger", "bi-exclamation-triangle-fill"),
        "Password never expires": ("warn", "bi-key-fill"),
        "Privileged account": ("info", "bi-shield-lock-fill"),
        "No major finding": ("ok", "bi-check-circle-fill"),
    }
    data["status"] = data.apply(status, axis=1)
    data["status_html"] = data["status"].map(lambda s: tone_pill(s, *styles[str(s)]))

    total = len(data)
    enabled_n = count_true(data, "enabled")
    kpi_row([
        dict(label="Total users", value=total, sub="Directory accounts", icon="bi-people"),
        dict(label="Enabled", value=enabled_n, sub="Active accounts", icon="bi-person-check", accent="#22c55e"),
        dict(label="Disabled", value=total - enabled_n, sub="Inactive accounts", icon="bi-person-slash", accent="#94a3b8"),
        dict(label="Privileged", value=count_true(data, "privileged"), sub="Elevated accounts", icon="bi-person-lock", accent="#60a5fa"),
        dict(label="Password never expires", value=count_true(data, "password_never_expires"),
             sub="Review recommended", icon="bi-key", accent="#f59e0b"),
    ])

    st.write("")
    f1, f2 = st.columns([1, 2])
    with f1:
        chosen = st.selectbox("Status", ["All"] + list(styles.keys()), key="users_status")
    with f2:
        query = st.text_input("Search", placeholder="Search by username or display name...", key="users_search")

    if chosen != "All":
        data = data[data["status"] == chosen]
    if query:
        needle = query.lower()
        data = data[
            data["username"].astype(str).str.lower().str.contains(needle, regex=False)
            | data["display_name"].astype(str).str.lower().str.contains(needle, regex=False)
        ]

    with panel("users_table"):
        panel_title("User security status", f"{len(data)} account(s)")
        render_table(
            data,
            [("username", "Username", "mono"), ("display_name", "Display name", "text"),
             ("status_html", "Security status", "html"), ("enabled", "Enabled", "bool"),
             ("privileged", "Privileged", "bool"), ("last_logon", "Last logon", "text")],
            empty=("bi-search", "No matching users", "Try changing or clearing the filters."),
        )


def page_groups():
    page_header("Groups", "Directory groups and their membership")

    if groups_df.empty:
        empty_state("bi-people", "No groups loaded", "Run the security analysis to import directory groups.")
        return

    data = ensure_cols(groups_df, ["name", "description", "privileged", "member_count"])
    data["member_count"] = pd.to_numeric(data["member_count"], errors="coerce").fillna(0).astype(int)

    def status(row):
        if row["member_count"] == 0:
            return "Empty group"
        if row["privileged"]:
            return "Privileged group"
        return "Normal group"

    styles = {
        "Empty group": ("warn", "bi-exclamation-triangle-fill"),
        "Privileged group": ("info", "bi-shield-lock-fill"),
        "Normal group": ("ok", "bi-check-circle-fill"),
    }
    data["status"] = data.apply(status, axis=1)
    data["status_html"] = data["status"].map(lambda s: tone_pill(s, *styles[str(s)]))

    largest = data.sort_values("member_count", ascending=False).iloc[0]
    kpi_row([
        dict(label="Total groups", value=len(data), sub="Directory groups", icon="bi-people"),
        dict(label="Privileged", value=count_true(data, "privileged"), sub="Elevated groups", icon="bi-shield-lock", accent="#60a5fa"),
        dict(label="Empty groups", value=int((data["member_count"] == 0).sum()), sub="No members", icon="bi-folder2-open", accent="#f59e0b"),
        dict(label="Largest group", value=str(largest["name"])[:18], sub=f"{largest['member_count']} members", icon="bi-diagram-3", accent="#22c55e"),
    ])

    st.write("")
    chosen = st.selectbox("Status", ["All"] + list(styles.keys()), key="groups_status")
    if chosen != "All":
        data = data[data["status"] == chosen]

    with panel("groups_table"):
        panel_title("Group security status", f"{len(data)} group(s)")
        render_table(
            data,
            [("name", "Group", "mono"), ("description", "Description", "text"),
             ("status_html", "Security status", "html"), ("privileged", "Privileged", "bool"),
             ("member_count", "Members", "text")],
        )


def page_computers():
    page_header("Computers", "Domain-joined machines and their health")

    if computers_df.empty:
        empty_state("bi-pc-display", "No computers loaded", "Run the security analysis to import directory computers.")
        return

    data = ensure_cols(computers_df, ["hostname", "operating_system", "enabled", "last_logon", "stale"])

    def status(row):
        if row["stale"]:
            return "Stale computer"
        if not row["enabled"]:
            return "Disabled computer"
        return "Active computer"

    styles = {
        "Stale computer": ("warn", "bi-exclamation-triangle-fill"),
        "Disabled computer": ("muted", "bi-pc-display"),
        "Active computer": ("ok", "bi-check-circle-fill"),
    }
    data["status"] = data.apply(status, axis=1)
    data["status_html"] = data["status"].map(lambda s: tone_pill(s, *styles[str(s)]))

    kpi_row([
        dict(label="Total computers", value=len(data), sub="Directory computers", icon="bi-pc-display"),
        dict(label="Active", value=int((data["status"] == "Active computer").sum()), sub="Enabled and recent", icon="bi-check-circle", accent="#22c55e"),
        dict(label="Stale", value=int((data["status"] == "Stale computer").sum()), sub="Inactive recently", icon="bi-hourglass-split", accent="#f59e0b"),
        dict(label="Disabled", value=int((data["status"] == "Disabled computer").sum()), sub="Disabled accounts", icon="bi-slash-circle", accent="#94a3b8"),
    ])

    st.write("")
    chosen = st.selectbox("Status", ["All"] + list(styles.keys()), key="computers_status")
    if chosen != "All":
        data = data[data["status"] == chosen]

    with panel("computers_table"):
        panel_title("Computer security status", f"{len(data)} computer(s)")
        render_table(
            data,
            [("hostname", "Hostname", "mono"), ("operating_system", "Operating system", "text"),
             ("status_html", "Security status", "html"), ("enabled", "Enabled", "bool"),
             ("last_logon", "Last logon", "text"), ("stale", "Stale", "bool")],
        )


def page_assets():
    page_header("Assets", "Systems discovered and registered for monitoring")

    if st.button("Discover & register this system", icon=":material/computer:", type="secondary"):
        try:
            with st.spinner("Discovering and registering system..."):
                response = requests.post(f"{API_URL}/assets/discover/register", headers=auth_headers(), timeout=10)
            if response.status_code == 200:
                get_data.clear()
                st.session_state.flash = "System discovered and registered."
            else:
                st.session_state.flash = "System discovery failed."
        except requests.exceptions.RequestException:
            st.session_state.flash = "Couldn't reach the backend. Check that the API is running."
        st.rerun()

    st.write("")

    if assets_df.empty:
        empty_state("bi-pc-display", "No assets registered", "Discover this system to add it to the asset inventory.")
        return

    data = ensure_cols(
        assets_df,
        ["hostname", "operating_system", "platform", "ip_address", "status", "last_seen",
         "firewall_status", "security_score", "distribution", "architecture",
         "latest_hotfix", "last_update_date"],
    )
    data["security_score"] = pd.to_numeric(data["security_score"], errors="coerce").fillna(0)

    active = int((data["status"] == "Active").sum())
    healthy = int((data["security_score"] >= 80).sum())
    attention = int(((data["security_score"] >= 50) & (data["security_score"] < 80)).sum())
    at_risk = int((data["security_score"] < 50).sum())

    kpi_row([
        dict(label="Total assets", value=len(data), sub="Discovered assets", icon="bi-hdd-network"),
        dict(label="Active", value=active, sub="Currently active", icon="bi-check-circle", accent="#22c55e"),
        dict(label="Inactive", value=len(data) - active, sub="Currently inactive", icon="bi-pause-circle", accent="#94a3b8"),
        dict(label="Average score", value=round(data["security_score"].mean()), suffix="/100",
             sub="Across all assets", icon="bi-speedometer2", accent=bar_color(data["security_score"].mean()),
             bar=float(data["security_score"].mean())),
    ])

    st.write("")
    kpi_row([
        dict(label="Healthy", value=healthy, sub="Score 80 to 100", icon="bi-shield-check", accent="#22c55e"),
        dict(label="Needs attention", value=attention, sub="Score 50 to 79", icon="bi-shield-exclamation", accent="#f59e0b"),
        dict(label="High risk", value=at_risk, sub="Score below 50", icon="bi-shield-x", accent="#ef4444"),
    ])

    st.write("")
    with panel("assets_table"):
        panel_title("Asset inventory", f"{len(data)} asset(s)")
        render_table(
            data,
            [("hostname", "Hostname", "mono"), ("operating_system", "Operating system", "text"),
             ("platform", "Platform", "text"), ("ip_address", "IP address", "mono"),
             ("status", "Status", "text"), ("last_seen", "Last seen", "text"),
             ("firewall_status", "Firewall", "text"), ("security_score", "Security score", "score")],
        )

    st.write("")
    selected = st.selectbox("Select an asset to view details", data["hostname"].tolist())
    asset = data[data["hostname"] == selected].iloc[0]

    firewall = asset["firewall_status"]
    fw_tone = {"Enabled": ("ok", "bi-shield-check"), "Disabled": ("danger", "bi-shield-x")}.get(firewall, ("muted", "bi-shield"))
    st_tone = ("ok", "bi-check-circle-fill") if asset["status"] == "Active" else ("muted", "bi-x-circle-fill")
    score = int(asset["security_score"])

    d1, d2 = st.columns(2)
    with d1:
        with panel("asset_identity"):
            panel_title("Identity")
            st.html(kv_grid([
                ("Hostname", f'<span class="mono">{esc(asset["hostname"])}</span>'),
                ("IP address", f'<span class="mono">{esc(asset["ip_address"])}</span>'),
                ("Operating system", esc(asset["operating_system"])),
                ("Platform", esc(asset["platform"])),
                ("Distribution", esc(asset["distribution"])),
                ("Architecture", esc(asset["architecture"])),
            ]))
    with d2:
        with panel("asset_status"):
            panel_title("Security status")
            st.html(kv_grid([
                ("Status", tone_pill(asset["status"], *st_tone)),
                ("Firewall", tone_pill(firewall, *fw_tone)),
                ("Last seen", esc(asset["last_seen"])),
                ("Security score", render_cell(score, "score")),
                ("Latest hotfix", esc(asset["latest_hotfix"])),
                ("Last update", esc(asset["last_update_date"])),
            ]))

    st.write("")
    with panel("asset_findings"):
        panel_title("Asset security findings", "Findings that mention the selected asset")
        if findings_df.empty:
            related = findings_df
        else:
            mask = findings_df["affected_object"].astype(str).str.lower().str.contains(
                str(selected).lower(), regex=False
            )
            related = findings_df[mask]
        render_table(
            related,
            [("severity", "Severity", "sev"), ("title", "Finding", "text"),
             ("category", "Category", "text"), ("description", "Description", "text"),
             ("recommendation", "Recommendation", "text")],
            empty=("bi-shield-check", "No security findings", f"No security issues were detected for {selected}."),
        )


def page_reports():
    page_header("Reports", "Assessment summary and exports")

    kpi_row([
        dict(label="Security score", value=security_score, suffix="/100", sub=risk_status,
             icon="bi-speedometer2", accent=risk_color, bar=security_score),
        dict(label="Total findings", value=total_findings, sub="Detected issues", icon="bi-list-check"),
        dict(label="Critical and high", value=critical + high, sub="Require attention",
             icon="bi-exclamation-triangle", accent="#f97316"),
        dict(label="Stale computers", value=stale_computers, sub="Inactive endpoints",
             icon="bi-hourglass-split", accent="#eab308"),
    ])

    st.write("")
    c1, c2 = st.columns([1, 1.2])
    with c1:
        with panel("report_severity"):
            panel_title("Risk distribution", "Findings by severity")
            if total_findings:
                severity_donut()
            else:
                empty_state("bi-shield-check", "No findings", "Nothing to chart yet.")
    with c2:
        with panel("report_objects"):
            panel_title("Top risky objects", "Highest combined risk score")
            if total_findings:
                risky_objects_chart()
            else:
                empty_state("bi-bullseye", "Nothing to rank", "Risky objects appear after an analysis.")

    st.write("")
    with panel("report_score"):
        panel_title(
            "What raises your security score",
            "Each finding type counted once; more affected objects add 20% each. "
            "Score = 100 × e^(−penalty / 150), so every fix raises it.",
        )
        breakdown_df = pd.DataFrame([
            {
                "severity": row["severity"],
                "title": row["title"],
                "objects": ", ".join(row["objects"]),
                "penalty": row["penalty"],
                "gain": f"+{row['points_gained']} → {row['score_if_fixed']}",
            }
            for row in score_breakdown
        ])
        render_table(
            breakdown_df,
            [("severity", "Severity", "sev"), ("title", "Finding type", "text"),
             ("objects", "Affected objects", "mono"), ("penalty", "Penalty", "text"),
             ("gain", "Score if fixed", "text")],
            empty=("bi-shield-check", "Nothing to fix", "No findings affect the score."),
        )

    st.write("")
    with panel("report_table"):
        panel_title("Risk by object", "Findings and combined risk score")
        render_table(
            top_risky_objects(10),
            [("affected_object", "Affected object", "mono"), ("findings", "Findings", "text"),
             ("risk_score", "Risk score", "risk")],
            empty=("bi-bullseye", "No risky objects", "No risky objects available."),
        )

    st.write("")
    recs = build_recommendations()
    with panel("report_actions"):
        panel_title("Recommended actions")
        items = "".join(
            f'<div class="rec"><i class="bi bi-check2-circle"></i><span>{esc(r)}</span></div>' for r in recs
        )
        st.html(f"<div>{items}</div>")

    st.write("")
    e1, e2 = st.columns(2)
    with e1:
        with panel("export_csv"):
            panel_title("Export findings", "All findings as a CSV file")
            if findings_df.empty:
                st.caption("No findings available to export.")
            else:
                st.download_button(
                    "Download findings CSV",
                    icon=":material/download:",
                    data=findings_df.to_csv(index=False),
                    file_name="ad_security_findings.csv",
                    mime="text/csv",
                )
    with e2:
        with panel("export_report"):
            panel_title("Security assessment report", "Plain-text summary")
            numbered = "\n".join(f"{i}. {r}" for i, r in enumerate(recs, start=1))
            report_text = (
                "ACTIVE DIRECTORY SECURITY ASSESSMENT\n"
                "====================================\n\n"
                f"Security score: {security_score}/100\n"
                f"Overall risk: {risk_status}\n\n"
                "SYSTEM SUMMARY\n--------------\n"
                f"Users: {len(users_df)}\nGroups: {len(groups_df)}\nComputers: {len(computers_df)}\n\n"
                "FINDING SUMMARY\n---------------\n"
                f"Total findings: {total_findings}\n"
                f"Critical: {critical}\nHigh: {high}\nMedium: {medium}\nLow: {low}\n\n"
                "COMPUTER SECURITY\n-----------------\n"
                f"Active computers: {int((computers_df['enabled'].fillna(False).astype(bool) & ~computers_df['stale'].fillna(False).astype(bool)).sum()) if not computers_df.empty and 'enabled' in computers_df and 'stale' in computers_df else 0}\n"
                f"Stale computers: {stale_computers}\n"
                f"Disabled computers: {int((~computers_df['enabled'].fillna(False).astype(bool)).sum()) if not computers_df.empty and 'enabled' in computers_df else 0}\n\n"
                f"RECOMMENDED ACTIONS\n-------------------\n{numbered}\n\n"
                "Assessment completed successfully.\n"
            )
            st.download_button(
                "Download security report",
                icon=":material/description:",
                data=report_text,
                file_name="AD_security_assessment.txt",
                mime="text/plain",
            )


def ai_health_chip(health):
    if not isinstance(health, dict) or not health.get("online"):
        return tone_pill("Ollama offline", "danger", "bi-x-circle-fill")
    if not health.get("model_available"):
        return tone_pill(f"Model {health.get('model')} not pulled", "warn", "bi-exclamation-triangle-fill")
    return tone_pill(f"Ollama ready · {health.get('model')}", "ok", "bi-cpu-fill")


def finding_chips(ids, lookup):
    chips = []
    for finding_id in ids:
        item = lookup.get(finding_id, {})
        label = f"#{finding_id} {item.get('title', '')}".strip()
        if item.get("affected_object"):
            label += f" · {item['affected_object']}"
        color = SEV.get(str(item.get("severity", "")).upper(), ("", "#94a3b8", ""))[1]
        chips.append(pill(label, color))
    return " ".join(chips)


def render_playbook(playbook, key):
    language = "powershell" if playbook.get("shell") == "powershell" else "bash"
    st.caption(
        f"#{playbook.get('finding_id', '')} {playbook.get('finding_title', '')} "
        f"· {playbook.get('affected_object', '')}"
    )
    verify_tab, fix_tab, rollback_tab = st.tabs(["1. Verify", "2. Fix", "3. Rollback"])
    with verify_tab:
        st.code(playbook.get("verify", ""), language=language)
    with fix_tab:
        st.code(playbook.get("fix", ""), language=language)
    with rollback_tab:
        st.code(playbook.get("rollback", ""), language=language)

    mitre = playbook.get("mitre") or []
    if mitre:
        st.html(" ".join(pill(f"{m['id']} {m['name']}", "#a78bfa", "bi-diagram-2") for m in mitre))
    for note in playbook.get("notes", []):
        st.html(f'<div class="rec"><i class="bi bi-info-circle" style="color:#60a5fa"></i><span>{esc(note)}</span></div>')


def generate_ai_report():
    try:
        response = requests.post(f"{API_URL}/ai/reports", headers=auth_headers(), timeout=900)
        if response.status_code == 200:
            data = response.json()
            if data.get("status") == "success":
                return "AI report generated."
            return "Ollama was unavailable, so a report without AI analysis was saved."
        return f"Report generation failed (HTTP {response.status_code})."
    except requests.exceptions.RequestException:
        return "Couldn't reach the backend. Check that the API is running."


def page_ai_investigation():
    page_header("AI Security Investigation", "Local Llama analysis, checked against your directory data")

    health = get_data("ai/health")
    history = get_data("ai/reports")
    history = history if isinstance(history, list) else []

    top_left, top_right = st.columns([3, 1.2], vertical_alignment="center")
    with top_left:
        st.html(ai_health_chip(health))
        if isinstance(health, dict) and health.get("error"):
            st.caption(health["error"])
    with top_right:
        generate = st.button(
            "Generate new AI report",
            icon=":material/auto_awesome:",
            type="primary",
            width="stretch",
            key="ai_generate",
        )

    if generate:
        with st.spinner(
            f"Analysing {total_findings} findings with the local model. "
            "On a laptop this can take a few minutes..."
        ):
            st.session_state.flash = generate_ai_report()
        get_data.clear()
        st.session_state.pop("ai_report_choice", None)
        st.rerun()

    if not history:
        empty_state(
            "bi-stars",
            "No AI report yet",
            "Run the security analysis, then click 'Generate new AI report'.",
        )
        return

    labels = {
        f"#{r['id']} · {r['created_at'].replace('T', ' ')} · {r['status']} · score {r.get('environment_score')}": r["id"]
        for r in history
    }
    choice = st.selectbox("Report", list(labels.keys()), key="ai_report_choice")
    data = get_data(f"ai/reports/{labels[choice]}")
    if not isinstance(data, dict) or not data.get("report"):
        st.error("Unable to load this report.")
        return

    report = data["report"]
    summary = data.get("summary", {})
    guard = data.get("guardrails", {})
    meta = data.get("metadata") or {}
    lookup = {f["id"]: f for f in data.get("findings", [])}

    if data.get("status") == "success":
        tokens = f" · {meta.get('prompt_tokens')} prompt tokens" if meta.get("prompt_tokens") else ""
        status_strip(
            "#22c55e", "bi-cpu-fill",
            f"<b>AI analysis</b> by {esc(data.get('model'))} in {esc(data.get('duration_seconds'))}s{esc(tokens)}.",
        )
        if meta.get("context_warning"):
            status_strip(
                "#f59e0b", "bi-exclamation-triangle-fill",
                "The prompt filled the model's context window, so some data may have been cut. "
                "Increase OLLAMA_NUM_CTX in .env.",
            )
    else:
        status_strip(
            "#f59e0b", "bi-exclamation-triangle-fill",
            f"<b>Report built without AI.</b> {esc(data.get('error') or '')}",
        )

    kpi_row([
        dict(label="Risk score", value=summary.get("environment_score", 0), suffix="/100",
             sub=f"{summary.get('risk_level', '')} risk", icon="bi-speedometer2",
             accent=bar_color(summary.get("environment_score", 0)), bar=summary.get("environment_score", 0)),
        dict(label="Critical", value=summary.get("critical", 0), sub="Highest severity",
             icon="bi-exclamation-octagon", accent="#ef4444"),
        dict(label="High", value=summary.get("high", 0), sub="Requires attention",
             icon="bi-exclamation-triangle", accent="#f97316"),
        dict(label="Medium / Low", value=f"{summary.get('medium', 0)} / {summary.get('low', 0)}",
             sub="Review recommended", icon="bi-exclamation-circle", accent="#eab308"),
    ])

    st.write("")
    col_a, col_b = st.columns([1.6, 1])
    with col_a:
        with panel("ai_assessment"):
            panel_title("Overall assessment")
            st.html(f'<div class="block">{esc(report.get("overall_assessment") or "No assessment.")}</div>')
    with col_b:
        with panel("ai_immediate"):
            panel_title("Immediate actions")
            actions = report.get("immediate_actions") or []
            if actions:
                st.html("".join(
                    f'<div class="rec"><i class="bi bi-lightning-charge-fill" style="color:#f97316"></i><span>{esc(a)}</span></div>'
                    for a in actions
                ))
            else:
                st.caption("Start with priority 1 in the remediation plan below.")

    st.write("")
    with panel("ai_risks"):
        panel_title("Key risks", "Potential consequences of confirmed findings, not confirmed attacks")
        risks = report.get("key_risks") or []
        if risks:
            rows = pd.DataFrame([
                {
                    "severity": r["severity"],
                    "risk": r["risk"],
                    "impact": r["potential_impact"],
                    "evidence": finding_chips(r["finding_ids"], lookup),
                }
                for r in risks
            ])
            render_table(rows, [("severity", "Severity", "sev"), ("risk", "Risk", "text"),
                                ("impact", "Potential impact", "text"), ("evidence", "Evidence", "html")])
        else:
            st.caption("No key risks were reported.")

    st.write("")
    col_c, col_d = st.columns(2)
    with col_c:
        with panel("ai_links"):
            panel_title("Relationships", "Only links proven by the directory data")
            links = report.get("relationships") or []
            for link in links:
                st.html(
                    f'<div class="block">{esc(link["explanation"])}'
                    f'<div style="margin-top:8px">{finding_chips(link["finding_ids"], lookup)}</div></div>'
                )
            if not links:
                st.caption("No verified relationships.")
    with col_d:
        with panel("ai_paths"):
            panel_title("Potential attack paths", "Hypotheses checked against the data")
            paths = report.get("attack_paths") or []
            for path in paths:
                st.html(
                    f'<div class="block" style="--c:#ef4444">'
                    f'{tone_pill("Evidence-checked", "ok", "bi-patch-check-fill")} '
                    f'{esc(path["description"])}'
                    f'<div style="margin-top:8px">{finding_chips(path["finding_ids"], lookup)}</div></div>'
                )
            if not paths:
                st.caption(report.get("attack_path_note") or "No attack paths.")

    st.write("")
    panel_title("Remediation plan", "Highest severity first. Commands are verified playbooks, not AI-written.")
    for step in report.get("remediation_plan") or []:
        label, _, _ = SEV.get(step["severity"], ("Unknown", "", ""))
        title = step.get("title") or step.get("action", "")
        objects = ", ".join(step.get("objects") or [])
        badge = "AI-explained" if step.get("source") == "ai" else "No AI note"
        with st.expander(f"P{step['priority']} · {label} · {title} — {objects}  [{badge}]"):
            st.html(finding_chips(step["finding_ids"], lookup))
            st.html(f'<div class="block-label">Action</div><div class="block" style="--c:#22c55e">{esc(step.get("action"))}</div>')
            if step.get("rationale"):
                st.html(
                    '<div class="block-label">Why it matters (AI)</div>'
                    f'<div class="block" style="--c:#a78bfa">{esc(step["rationale"])}</div>'
                )
            for index, playbook in enumerate(step.get("playbooks") or []):
                render_playbook(playbook, key=f"plan_{step['priority']}_{index}")

    st.write("")
    col_e, col_f = st.columns(2)
    with col_e:
        with panel("ai_gaps"):
            panel_title("Insufficient evidence", "What this data cannot tell you")
            gaps = report.get("insufficient_evidence") or []
            st.html("".join(
                f'<div class="rec"><i class="bi bi-question-circle" style="color:#94a3b8"></i><span>{esc(g)}</span></div>'
                for g in gaps
            ) or '<div class="rec"><span>Nothing reported.</span></div>')
    with col_f:
        with panel("ai_guard"):
            panel_title("Guardrails", "What the application corrected in the AI answer")
            invented = guard.get("invented_ids_removed") or []
            plan_steps = report.get("remediation_plan") or []
            explained = sum(1 for step in plan_steps if step.get("source") == "ai")
            dropped = guard.get("items_dropped", 0) + len(guard.get("unknown_groups_removed") or [])
            st.html(
                '<div>'
                f'<div class="inv-row"><span><i class="bi bi-stars"></i>Fix groups explained by AI</span><b>{explained} / {len(plan_steps)}</b></div>'
                f'<div class="inv-row"><span><i class="bi bi-x-octagon"></i>Invented finding IDs removed</span><b>{len(invented)}</b></div>'
                f'<div class="inv-row"><span><i class="bi bi-diagram-3"></i>Unsupported links rejected</span><b>{guard.get("unsupported_links_rejected", 0)}</b></div>'
                f'<div class="inv-row"><span><i class="bi bi-signpost-split"></i>Unsupported attack paths rejected</span><b>{guard.get("unsupported_paths_rejected", 0)}</b></div>'
                f'<div class="inv-row"><span><i class="bi bi-trash3"></i>Empty or invalid AI items dropped</span><b>{dropped}</b></div>'
                '</div>'
            )
            if data.get("raw_ai_output") is not None:
                with st.expander("Raw model output"):
                    st.json(data["raw_ai_output"])
            if guard.get("schema_errors"):
                st.caption(f"Schema: {guard['schema_errors']}")


CHAT_SUGGESTIONS = [
    "What should I fix first, and why?",
    "Which accounts have administrative privileges?",
    "Why is admin01 risky?",
    "Which fixes raise the security score the most?",
]


class MarkdownEscaper:
    """
    Escape '$' (Streamlit math) and '_' (italics) outside code, so PowerShell
    like $_.Name displays correctly. Keeps state across streamed chunks.
    """

    def __init__(self):
        self.in_code = False
        self.ticks = 0

    def feed(self, text):
        out = []
        for char in str(text or ""):
            if char == "`":
                self.ticks += 1
                out.append(char)
                continue
            if self.ticks:
                # a run of 1 or 3 backticks opens/closes code
                self.in_code = not self.in_code
                self.ticks = 0
            if not self.in_code and char in "$_":
                out.append("\\" + char)
            else:
                out.append(char)
        return "".join(out)


def md_safe(text):
    return MarkdownEscaper().feed(text)


def stream_chat(messages, raw_parts):
    """Yield display-safe chunks; collect the raw answer in raw_parts."""
    escaper = MarkdownEscaper()
    try:
        with requests.post(
            f"{API_URL}/ai/chat/stream",
            json={"messages": messages},
            headers=auth_headers(),
            stream=True,
            timeout=900,
        ) as response:
            if response.status_code != 200:
                message = f"Request failed (HTTP {response.status_code}): {response.text[:200]}"
                raw_parts.append(message)
                yield md_safe(message)
                return
            response.encoding = "utf-8"
            for chunk in response.iter_content(chunk_size=None, decode_unicode=True):
                if chunk:
                    raw_parts.append(chunk)
                    yield escaper.feed(chunk)
    except requests.exceptions.RequestException:
        message = "Couldn't reach the backend. Check that the API is running."
        raw_parts.append(message)
        yield message


def chat_citations(text):
    known = {}
    if not findings_df.empty and "id" in findings_df.columns:
        for row in findings_df.to_dict("records"):
            known[int(row["id"])] = {
                "title": row["title"],
                "severity": row["severity"],
                "affected_object": row.get("affected_object"),
            }
    cited = list(dict.fromkeys(int(i) for i in re.findall(r"#(\d+)\b", text or "")))
    return {
        "cited": [i for i in cited if i in known],
        "invented": [i for i in cited if i not in known],
        "lookup": {i: known[i] for i in cited if i in known},
    }


def render_chat_extras(message, index):
    citations = message.get("citations") or {}
    lookup = {int(k): v for k, v in (citations.get("lookup") or {}).items()}
    cited = citations.get("cited") or []
    invented = citations.get("invented") or []

    if cited:
        st.html(f'<div style="margin-top:6px">{finding_chips(cited, lookup)}</div>')
    if invented:
        st.html(tone_pill(
            "Unverified reference: " + ", ".join(f"#{i}" for i in invented) + " is not a real finding",
            "warn", "bi-exclamation-triangle-fill",
        ))

    response = get_data("remediation") if cited else {}
    playbooks: dict = response if isinstance(response, dict) else {}
    with_playbook = [i for i in cited if str(i) in playbooks]
    if with_playbook:
        with st.expander("Verified commands for the cited findings"):
            for finding_id in with_playbook:
                render_playbook(dict(playbooks[str(finding_id)], finding_id=finding_id),
                                key=f"chat_{index}_{finding_id}")


def page_chat():
    page_header("Ask your directory", "Answers come only from your current findings and directory data")

    health = get_data("ai/health")
    history = st.session_state.setdefault("chat_history", [])

    top_left, top_right = st.columns([3, 1], vertical_alignment="center")
    with top_left:
        st.html(ai_health_chip(health))
    with top_right:
        if st.button("Clear chat", icon=":material/delete_sweep:", width="stretch",
                     disabled=not history, key="chat_clear"):
            st.session_state.chat_history = []
            st.rerun()

    if findings_df.empty:
        st.info("No findings yet. Run the security analysis first so the assistant has data to work with.")

    pending = st.session_state.pop("chat_pending", None)

    if not history and not pending:
        st.write("")
        st.caption("Try one of these:")
        columns = st.columns(len(CHAT_SUGGESTIONS))
        for column, suggestion in zip(columns, CHAT_SUGGESTIONS):
            with column:
                if st.button(suggestion, width="stretch", key=f"suggest_{suggestion}"):
                    st.session_state.chat_pending = suggestion
                    st.rerun()

    for index, message in enumerate(history):
        with st.chat_message(message["role"]):
            st.markdown(md_safe(message["content"]))
            if message["role"] == "assistant":
                render_chat_extras(message, index)

    question = st.chat_input("Ask about users, groups, findings or fixes...")
    question = question or pending
    if not question:
        return

    history.append({"role": "user", "content": question})
    with st.chat_message("user"):
        st.markdown(md_safe(question))

    payload = [{"role": m["role"], "content": m["content"]} for m in history]
    with st.chat_message("assistant"):
        raw_parts = []
        st.write_stream(stream_chat(payload, raw_parts))
        answer = "".join(raw_parts)
        message = {"role": "assistant", "content": answer, "citations": chat_citations(answer)}
        render_chat_extras(message, len(history))

    history.append(message)


# =====================================================================
# Render
# =====================================================================

flash = st.session_state.pop("flash", None)
if flash:
    st.toast(flash)

render_sidebar()

PAGES = {
    "Overview": page_overview,
    "Findings": page_findings,
    "Users": page_users,
    "Groups": page_groups,
    "Computers": page_computers,
    "Assets": page_assets,
    "AI Investigation": page_ai_investigation,
    "Ask AI": page_chat,
    "Reports": page_reports,
}

PAGES.get(st.session_state.page, page_overview)()
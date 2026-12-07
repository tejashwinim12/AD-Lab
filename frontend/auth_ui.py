# =====================================================================
# auth_ui.py
# Sign in + sign up screens for AD Security Analyzer.
# Keep this file AND login_bg.jpg in the same folder as app.py.
# =====================================================================

import base64
from pathlib import Path

import streamlit as st
import requests

_HERE = Path(__file__).parent


def _logo_html(path="frontend/assets/ad_security_icon.png"):
    """Inline the logo so it can sit next to the wordmark."""
    for candidate in (Path(path), _HERE / path):
        try:
            data = base64.b64encode(candidate.read_bytes()).decode()
            return (
                f'<img class="lp-logo" '
                f'src="data:image/png;base64,{data}" alt="">'
            )
        except OSError:
            continue
    return '<i class="bi bi-shield-lock-fill lp-logo-fallback"></i>'


@st.cache_data(show_spinner=False)
def _background_css():
    """Background photo as a CSS value. Falls back to plain colour."""
    for candidate in (
        _HERE / "login_bg.jpg",
        Path("login_bg.jpg"),
        Path("frontend/assets/login_bg.jpg"),
    ):
        try:
            data = base64.b64encode(candidate.read_bytes()).decode()
            return f'url("data:image/jpeg;base64,{data}")'
        except OSError:
            continue
    return "none"


LOGIN_CSS = """
<style>
@import url('https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@400;500&family=IBM+Plex+Sans:wght@400;500;600&display=swap');

/* ---------- page shell ---------- */

.stApp {
    background:
        radial-gradient(ellipse 55% 70% at 30% 50%,
            rgba(5,9,18,.80), rgba(5,9,18,0) 72%),
        linear-gradient(180deg, rgba(5,9,18,.30), rgba(5,9,18,.62)),
        __BG__ center / cover no-repeat fixed,
        #060b14;
}

header[data-testid="stHeader"] { background: transparent; }
div[data-testid="stToolbar"]   { display: none; }

/* centre the content vertically: top padding = half of the free space */
[data-testid="stMainBlockContainer"] {
    max-width: 1500px !important;
    padding: max(2rem, calc((100vh - 840px) / 2)) 2.5rem 2rem 2.5rem !important;
}

div[data-testid="stHorizontalBlock"] { align-items: center; }

/* ---------- left: brand + directory map ---------- */

.lp-brand {
    display: flex;
    align-items: center;
    gap: 12px;
    margin-bottom: 56px;
}

.lp-logo {
    width: 52px;
    height: 52px;
    border-radius: 10px;
}

.lp-logo-fallback { font-size: 28px; color: #38bdf8; }

.lp-brand-name {
    font: 600 18px 'IBM Plex Sans', sans-serif;
    color: #e6edf7;
    letter-spacing: .01em;
}

.lp-headline {
    font: 600 62px/1.08 'IBM Plex Sans', sans-serif;
    letter-spacing: -.03em;
    color: #f4f8ff;
    max-width: 700px;
    margin: 0;
    padding: 0;
}

.lp-sub {
    font: 400 19px/1.65 'IBM Plex Sans', sans-serif;
    color: #9aa9c0;
    max-width: 600px;
    margin: 22px 0 38px 0;
}

.lp-map {
    position: relative;
    max-width: 680px;
    padding: 20px 24px 16px 24px;
    overflow: hidden;
    border: 1px solid rgba(148,163,184,.18);
    border-radius: 14px;
    background: linear-gradient(180deg, rgba(10,18,32,.78), rgba(7,13,24,.80));
    -webkit-backdrop-filter: blur(8px);
            backdrop-filter: blur(8px);
}

.lp-map-bar {
    display: flex;
    align-items: center;
    gap: 8px;
    margin-bottom: 8px;
    font: 400 14px 'IBM Plex Mono', monospace;
    color: #7a8aa3;
}

.lp-map-dot {
    width: 7px;
    height: 7px;
    border-radius: 50%;
    background: #38bdf8;
}

.lp-map-img { width: 100%; height: auto; display: block; }

.lp-scan {
    position: absolute;
    left: 0;
    right: 0;
    top: 0;
    height: 1px;
    background: rgba(56,189,248,.55);
    box-shadow: 0 0 22px 7px rgba(56,189,248,.14);
    animation: lp-scan 6s linear infinite;
    pointer-events: none;
}

@keyframes lp-scan {
    0%   { top: 0;    opacity: 0; }
    10%  { opacity: 1; }
    90%  { opacity: 1; }
    100% { top: 100%; opacity: 0; }
}

.lp-points {
    display: flex;
    flex-wrap: wrap;
    gap: 10px 26px;
    margin-top: 30px;
    font: 400 16px 'IBM Plex Sans', sans-serif;
    color: #9aa9c0;
}

.lp-points i { color: #38bdf8; margin-right: 8px; }

.lp-copy {
    margin-top: 34px;
    font: 400 13.5px 'IBM Plex Sans', sans-serif;
    color: #55657d;
}

/* ---------- right: sign-in card ---------- */

div.st-key-auth_card {
    position: relative;
    max-width: 520px;
    margin-left: auto;
    padding: 50px 46px 40px 46px;
    background: rgba(9,15,27,.80);
    -webkit-backdrop-filter: blur(16px);
            backdrop-filter: blur(16px);
    border: 1px solid rgba(148,163,184,.20);
    border-radius: 18px;
    box-shadow:
        0 30px 80px rgba(0,0,0,.50),
        0 0 120px rgba(56,189,248,.08);
}

div.st-key-auth_card::before {
    content: "";
    position: absolute;
    left: 24px;
    right: 24px;
    top: 0;
    height: 1px;
    background: linear-gradient(90deg, transparent, rgba(56,189,248,.85), transparent);
}

.lp-card-title {
    font: 600 33px 'IBM Plex Sans', sans-serif;
    letter-spacing: -.02em;
    color: #f4f8ff;
}

.lp-card-sub {
    font: 400 16px/1.5 'IBM Plex Sans', sans-serif;
    color: #8a99b0;
    margin: 8px 0 28px 0;
}

div.st-key-auth_card div[data-testid="stForm"] {
    border: none !important;
    padding: 0 !important;
    background: transparent !important;
}

div.st-key-auth_card label p {
    font: 500 15px 'IBM Plex Sans', sans-serif !important;
    color: #b6c2d4 !important;
}

/* input boxes: every wrapper layer gets the dark colour */
div.st-key-auth_card div[data-testid="stTextInputRootElement"],
div.st-key-auth_card div[data-testid="stTextInputRootElement"] > div,
div.st-key-auth_card div[data-baseweb="input"],
div.st-key-auth_card div[data-baseweb="base-input"] {
    background: #070f1c !important;
    background-color: #070f1c !important;
}

div.st-key-auth_card div[data-testid="stTextInputRootElement"] {
    border: 1px solid #1f2f48 !important;
    border-radius: 12px !important;
    min-height: 58px;
    overflow: hidden;
    transition: border-color .15s ease, box-shadow .15s ease;
}

div.st-key-auth_card div[data-testid="stTextInputRootElement"]:focus-within {
    border-color: #38bdf8 !important;
    box-shadow: 0 0 0 3px rgba(56,189,248,.16) !important;
}

div.st-key-auth_card div[data-baseweb="input"],
div.st-key-auth_card div[data-baseweb="base-input"] {
    border: none !important;
    box-shadow: none !important;
}

div.st-key-auth_card input {
    font-size: 17px !important;
    color: #e6edf7 !important;
    font-family: 'IBM Plex Sans', sans-serif !important;
    background: transparent !important;
}

div.st-key-auth_card input::placeholder { color: #55657d !important; }

div.st-key-auth_card input:-webkit-autofill {
    -webkit-box-shadow: 0 0 0 1000px #070f1c inset !important;
    -webkit-text-fill-color: #e6edf7 !important;
}

div.st-key-auth_card div[data-baseweb="input"] button {
    background: transparent !important;
    color: #7a8aa3 !important;
}

div.st-key-auth_card div[data-testid="stFormSubmitButton"] > button {
    min-height: 60px;
    border: none !important;
    border-radius: 12px !important;
    background: linear-gradient(135deg, #0ea5e9, #2563eb) !important;
    box-shadow: 0 10px 24px rgba(14,165,233,.24);
    transition: transform .15s ease, filter .15s ease;
}

div.st-key-auth_card div[data-testid="stFormSubmitButton"] > button p {
    color: #fff !important;
    font: 600 17px 'IBM Plex Sans', sans-serif !important;
}

div.st-key-auth_card div[data-testid="stFormSubmitButton"] > button:hover {
    transform: translateY(-1px);
    filter: brightness(1.08);
}

div.st-key-auth_card div[data-testid="stFormSubmitButton"] > button:focus-visible {
    outline: 2px solid #bae6fd;
    outline-offset: 2px;
}

.lp-card-foot {
    text-align: center;
    margin-top: 22px;
    font: 400 15.5px 'IBM Plex Sans', sans-serif;
    color: #7a8aa3;
}

.lp-card-foot a {
    color: #7dd3fc;
    font-weight: 600;
    text-decoration: none;
    margin-left: 4px;
}

.lp-card-foot a:hover { color: #bae6fd; }

.lp-secure {
    text-align: center;
    margin-top: 16px;
    font: 400 13.5px 'IBM Plex Sans', sans-serif;
    color: #55657d;
}

/* ---------- responsive / motion ---------- */

@media (max-width: 1100px) {
    .lp-headline { font-size: 40px; }
    .lp-sub { font-size: 16px; }
    .lp-brand    { margin-bottom: 32px; }
    div.st-key-auth_card { max-width: none; margin-top: 28px; }
}

@media (prefers-reduced-motion: reduce) {
    .lp-scan { display: none; }
}
</style>
"""


def _login_css():
    return LOGIN_CSS.replace("__BG__", _background_css())


# Drawn as an image (data URI) because Streamlit strips inline <svg> tags.
MAP_SVG = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 560 215">
<style>
.ln{stroke:#2a3d5c;stroke-width:1.2;fill:none}
.nd{fill:#0d1a2e;stroke:#2a3d5c;stroke-width:1}
.root{stroke:#38bdf8}
.flag{fill:#1c1608;stroke:#f59e0b}
.ring{fill:none;stroke:#f59e0b;stroke-width:1;animation:p 2.4s ease-in-out infinite}
@keyframes p{0%,100%{opacity:.15}50%{opacity:.9}}
text{font-family:ui-monospace,Menlo,Consolas,'Courier New',monospace;text-anchor:middle}
.t{font-size:12px;font-weight:500;fill:#d4deee}
.g{font-size:11px;fill:#7c8ca6}
.a{fill:#f59e0b}
.c{fill:#38bdf8}
</style>
<path class="ln" d="M280 44V62M95 62H465M95 62V80M280 62V80M465 62V80"/>
<path class="ln" d="M95 114V150M280 114V150M465 114V150"/>
<rect class="nd root" x="205" y="8" width="150" height="36" rx="9"/>
<text class="t" x="280" y="31">corp.local</text>
<rect class="nd" x="30" y="80" width="130" height="34" rx="9"/>
<text class="t" x="95" y="101">Users</text>
<rect class="nd" x="215" y="80" width="130" height="34" rx="9"/>
<text class="t" x="280" y="101">Computers</text>
<rect class="nd" x="400" y="80" width="130" height="34" rx="9"/>
<text class="t" x="465" y="101">Groups</text>
<rect class="ring" x="27" y="147" width="136" height="40" rx="12"/>
<rect class="nd flag" x="30" y="150" width="130" height="34" rx="9"/>
<text class="t" x="95" y="171">svc-backup</text>
<text class="g a" x="95" y="205">Domain Admin</text>
<rect class="nd" x="215" y="150" width="130" height="34" rx="9"/>
<text class="t" x="280" y="171">WKS-0412</text>
<text class="g" x="280" y="205">Stale, 94 days</text>
<rect class="nd" x="400" y="150" width="130" height="34" rx="9"/>
<text class="t" x="465" y="171">Domain Admins</text>
<text class="g c" x="465" y="205">3 members</text>
</svg>"""


def _directory_map():
    svg = base64.b64encode(MAP_SVG.encode("utf-8")).decode()
    return (
        '<div class="lp-map">'
        '<div class="lp-scan"></div>'
        '<div class="lp-map-bar">'
        '<span class="lp-map-dot"></span>'
        '<span>Sample directory view</span>'
        '</div>'
        f'<img class="lp-map-img" src="data:image/svg+xml;base64,{svg}" '
        'alt="Example directory tree with one flagged service account">'
        '</div>'
    )


POINTS_HTML = (
    '<div class="lp-points">'
    '<span><i class="bi bi-person-lock"></i>Privileged accounts</span>'
    '<span><i class="bi bi-pc-display"></i>Stale computers</span>'
    '<span><i class="bi bi-shield-check"></i>Risky configurations</span>'
    '</div>'
    '<div class="lp-copy">© 2026 AD Security Analyzer</div>'
)


def render_left_panel(headline, subtext):
    """Brand, message and directory map shared by sign in and sign up."""
    st.html(
        '<div class="lp-brand">'
        + _logo_html()
        + '<div class="lp-brand-name">AD Security Analyzer</div>'
        + '</div>'
        + f'<h1 class="lp-headline">{headline}</h1>'
        + f'<p class="lp-sub">{subtext}</p>'
        + _directory_map()
        + POINTS_HTML
    )


# =====================================================================
# Public entry point
# =====================================================================

def render_auth_screen(API_URL):
    """Render the sign-up or sign-in page. Call only when logged out."""

    st.html(_login_css())

    # ================================================================
    # SIGN UP
    # ================================================================

    if st.session_state.get("auth_page", "login") == "signup":

        left, right = st.columns([1.15, 0.85], gap="large")

        with left:
            render_left_panel(
                "Set up your analyst account.",
                "Register to review privileged accounts, stale computers "
                "and risky configurations across your directory."
            )

        with right:

            with st.container(key="auth_card"):

                st.html(
                    """
                    <div class="lp-card-title">Create account</div>
                    <div class="lp-card-sub">
                        Choose a username and password to get started.
                    </div>
                    """
                )

                with st.form("signup_form", clear_on_submit=False):

                    signup_username = st.text_input(
                        "Username",
                        placeholder="Choose a username"
                    )

                    signup_password = st.text_input(
                        "Password",
                        type="password",
                        placeholder="At least 12 characters"
                    )

                    confirm_password = st.text_input(
                        "Confirm password",
                        type="password",
                        placeholder="Re-enter your password"
                    )

                    create_account = st.form_submit_button(
                        "Create account",
                        icon=":material/person_add:",
                        width="stretch"
                    )

                    if create_account:
                        signup_username = signup_username.strip()

                        if not signup_username or not signup_password or not confirm_password:
                            st.error("Fill in all fields.")
                        elif len(signup_username) < 3:
                            st.error("Username must be at least 3 characters.")
                        elif len(signup_password) < 12:
                            st.error("Password must be at least 12 characters.")
                        elif signup_password != confirm_password:
                            st.error("Passwords don't match.")
                        else:
    
                            try:

                                with st.spinner("Creating your account..."):

                                    response = requests.post(
                                        f"{API_URL}/register",
                                        json={
                                            "username": signup_username,
                                            "password": signup_password
                                        },
                                        timeout=10
                                    )

                                if response.status_code == 200:

                                    # Shown on the sign-in page after the rerun
                                    st.session_state.signup_notice = True
                                    st.session_state.auth_page = "login"
                                    st.rerun()

                                elif response.status_code == 409:

                                    st.error(
                                        "That username is taken. "
                                        "Choose another one."
                                    )

                                elif response.status_code in (400, 403):

                                    st.error(response.json().get("detail", "Couldn't create the account."))

                                else:

                                    st.error(
                                        "Couldn't create the account. "
                                        "Try again."
                                    )

                            except requests.exceptions.RequestException:

                                st.error(
                                    "Can't reach the backend. "
                                    "Check that the API is running."
                                )

                st.html(
                    """
                    <div class="lp-card-foot">
                        Already have an account?
                        <a href="?auth=login">Sign in</a>
                    </div>

                    <div class="lp-secure">
                        <i class="bi bi-lock-fill"></i>
                        &nbsp;Authorized access only
                    </div>
                    """
                )

        st.stop()


    # ================================================================
    # SIGN IN
    # ================================================================

    login_left, login_right = st.columns([1.15, 0.85], gap="large")

    with login_left:
        render_left_panel(
            "Know who holds the keys to your directory.",
            "Audit privileged accounts, stale computers and risky "
            "configurations across Active Directory from one dashboard."
        )

    with login_right:

        with st.container(key="auth_card"):

            st.html(
                """
                <div class="lp-card-title">Sign in</div>
                <div class="lp-card-sub">
                    Use your analyst credentials to open the dashboard.
                </div>
                """
            )

            notice = st.session_state.pop("signin_notice", None)
            if notice:
                st.warning(notice)

            if st.session_state.pop("signup_notice", False):
                st.success("Account created. Sign in to continue.")

            with st.form("login_form", clear_on_submit=False):

                username = st.text_input(
                    "Username",
                    placeholder="Enter your username"
                )

                password = st.text_input(
                    "Password",
                    type="password",
                    placeholder="Enter your password"
                )

                submitted = st.form_submit_button(
                    "Sign in",
                    icon=":material/login:",
                    width="stretch"
                )

                if submitted:

                    if not username or not password:

                        st.error("Enter both your username and password.")

                    else:

                        try:

                            with st.spinner("Verifying credentials..."):

                                response = requests.post(
                                    f"{API_URL}/login",
                                    json={
                                        "username": username,
                                        "password": password
                                    },
                                    timeout=10
                                )

                            if response.status_code == 200:

                                login_data = response.json()

                                st.session_state.authenticated = True
                                st.session_state.username = (
                                    login_data["username"]
                                )
                                st.session_state.role = login_data["role"]
                                st.session_state.token = login_data["access_token"]

                                st.rerun()

                            elif response.status_code == 401:

                                st.error("Invalid username or password.")

                            elif response.status_code == 429:

                                st.error(response.json().get("detail", "Too many attempts. Wait a few minutes."))

                            else:

                                st.error("Sign in failed. Try again.")

                        except requests.exceptions.RequestException:

                            st.error(
                                "Can't reach the backend. "
                                "Check that the API is running."
                            )

            st.html(
                """
                <div class="lp-card-foot">
                    No account yet?
                    <a href="?auth=signup">Create one</a>
                </div>

                <div class="lp-secure">
                    <i class="bi bi-lock-fill"></i>
                    &nbsp;Authorized access only
                </div>
                """
            )

    st.stop()
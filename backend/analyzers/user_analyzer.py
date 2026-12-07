from backend.models import User
from datetime import datetime, timedelta

def analyze_users(db):
    findings = []

    users = db.query(User).all()

    inactivity_cutoff = datetime.now().date() - timedelta(days=90)

    for user in users:

        # Password never expires
        # A disabled account (e.g. Guest) cannot log on, so skip it
        if user.password_never_expires and user.enabled:
            findings.append({
                "title": "Password Never Expires",
                "severity": "HIGH",
                "category": "User Security",
                "description": (
                    f"User '{user.username}' has password expiration disabled."
                ),
                "affected_object": user.username,
                "recommendation": (
                    "Enable password expiration unless there is a documented "
                    "business requirement."
                )
            })

        # Privileged account with password never expires
        if user.privileged and user.enabled and user.password_never_expires:
            findings.append({
                "title": "Privileged Account Password Never Expires",
                "severity": "CRITICAL",
                "category": "Privilege Management",
                "description": (
                    f"Privileged user '{user.username}' has an account "
                    "password configured to never expire."
                ),
                "affected_object": user.username,
                "recommendation": (
                    "Review the account and require password expiration "
                    "unless there is a documented security exception."
                )
            })

        # Disabled privileged account
        if not user.enabled and user.privileged:
            findings.append({
                "title": "Disabled Privileged Account",
                "severity": "HIGH",
                "category": "Account Security",
                "description": (
                    f"Disabled user '{user.username}' is marked as privileged."
                ),
                "affected_object": user.username,
                "recommendation": (
                    "Review the account and remove unnecessary privileged "
                    "access."
                )
            })

        # Privileged account
        if user.privileged and user.enabled:
            findings.append({
                "title": "Privileged User Account",
                "severity": "MEDIUM",
                "category": "Privilege Management",
                "description": (
                    f"User '{user.username}' has administrative privileges."
                ),
                "affected_object": user.username,
                "recommendation": (
                    "Verify that administrative privileges are required "
                    "and follow least-privilege principles."
                )
            })

        # Detect inactive user accounts
        if user.last_logon:
            last_logon = user.last_logon

            if isinstance(last_logon, datetime):
                last_logon_date = last_logon.date()
            elif hasattr(last_logon, "date"):
                last_logon_date = last_logon.date()
            else:
                try:
                    last_logon_date = datetime.fromisoformat(
                        str(last_logon).replace("Z", "+00:00")
                    ).date()
                except ValueError:
                    last_logon_date = None

            if last_logon_date and last_logon_date < inactivity_cutoff:
                findings.append({
                    "title": "Inactive User Account",
                    "severity": "MEDIUM",
                    "category": "Account Security",
                    "description": (
                        f"User '{user.username}' has not logged in for more than 90 days."
                    ),
                    "affected_object": user.username,
                    "recommendation": (
                        "Verify whether the account is still required. "
                        "Disable or remove inactive accounts."
                    )
                })

    return findings
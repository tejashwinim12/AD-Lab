from backend.models import Computer


def analyze_computers(db):
    findings = []

    computers = db.query(Computer).all()

    for computer in computers:

        if computer.stale:
            findings.append({
                "title": "Stale Computer Account",
                "severity": "MEDIUM",
                "category": "Computer Security",
                "description": (
                    f"Computer '{computer.hostname}' appears to be stale."
                ),
                "affected_object": computer.hostname,
                "recommendation": (
                    "Verify whether the computer is still active. "
                    "Disable or remove obsolete computer accounts."
                )
            })

        # Disabled computer account
        if not computer.enabled:
            findings.append({
                "title": "Disabled Computer Account",
                "severity": "LOW",
                "category": "Computer Security",
                "description": (
                    f"Computer '{computer.hostname}' is disabled."
                ),
                "affected_object": computer.hostname,
                "recommendation": (
                    "Verify whether the computer account is still required. "
                    "Remove or retain it according to the organization's "
                    "account lifecycle policy."
                )
            })

        # Stale and disabled computer account
        if computer.stale and not computer.enabled:
            findings.append({
                "title": "Stale Disabled Computer Account",
                "severity": "MEDIUM",
                "category": "Computer Security",
                "description": (
                    f"Computer '{computer.hostname}' is both stale and disabled."
                ),
                "affected_object": computer.hostname,
                "recommendation": (
                    "Verify whether the computer account is still required. "
                    "If obsolete, remove the account according to the "
                    "organization's account lifecycle policy."
                )
            })

    return findings
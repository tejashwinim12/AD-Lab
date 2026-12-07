from backend.models import Group


def analyze_groups(db):
    findings = []

    groups = db.query(Group).all()

    for group in groups:

        # Empty admin groups (Account Operators, Print Operators, ...) are the
        # recommended state, so only non-privileged empty groups are flagged.
        if group.member_count == 0 and not group.privileged:
            findings.append({
                "title": "Empty Security Group",
                "severity": "LOW",
                "category": "Group Security",
                "description": (
                    f"Security group '{group.name}' has no members."
                ),
                "affected_object": group.name,
                "recommendation": (
                    "Review the group and remove it if it is no longer needed."
                )
            })

    return findings
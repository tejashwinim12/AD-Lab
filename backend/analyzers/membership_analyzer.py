from backend.models import Group, Membership, User


def analyze_memberships(db):
    """Flag users who are direct members of a privileged group."""
    findings = []

    privileged_groups = {
        group.name for group in db.query(Group).filter(Group.privileged.is_(True)).all()
    }
    known_users = {user.username for user in db.query(User).all()}

    for membership in db.query(Membership).order_by(Membership.id).all():
        username = membership.username
        group_name = membership.group_name

        if username not in known_users or group_name not in privileged_groups:
            continue

        findings.append({
            "title": "User In Privileged Group",
            "severity": "HIGH",
            "category": "Privilege Management",
            "description": (
                f"User '{username}' is a member of "
                f"privileged group '{group_name}'."
            ),
            "affected_object": username,
            "recommendation": (
                "Review whether this user requires membership "
                "in the privileged group and apply least privilege."
            )
        })

    return findings

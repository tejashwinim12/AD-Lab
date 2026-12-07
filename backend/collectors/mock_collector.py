import json
from pathlib import Path

from backend.database import SessionLocal
from backend.models import User, Group, Computer


DATA_FILE = Path(__file__).resolve().parents[2] / "data" / "sample_ad_data.json"


def load_sample_data():
    """Load sample Active Directory data from JSON."""
    with open(DATA_FILE, "r", encoding="utf-8") as file:
        return json.load(file)


def import_users(db, users):
    """Import users into the database."""
    count = 0

    for user_data in users:
        existing_user = (
            db.query(User)
            .filter(User.username == user_data["username"])
            .first()
        )

        if existing_user:
            continue

        user = User(
            username=user_data["username"],
            display_name=user_data.get("display_name"),
            email=user_data.get("email"),
            enabled=user_data.get("enabled", True),
            password_never_expires=user_data.get(
                "password_never_expires", False
            ),
            privileged=user_data.get("privileged", False),
            last_logon=user_data.get("last_logon")
        )

        db.add(user)
        count += 1

    return count


def import_groups(db, groups):
    """Import groups into the database."""
    count = 0

    for group_data in groups:
        existing_group = (
            db.query(Group)
            .filter(Group.name == group_data["name"])
            .first()
        )

        if existing_group:
            continue

        group = Group(
            name=group_data["name"],
            description=group_data.get("description"),
            privileged=group_data.get("privileged", False),
            member_count=group_data.get("member_count", 0)
        )

        db.add(group)
        count += 1

    return count


def import_computers(db, computers):
    """Import computers into the database."""
    count = 0

    for computer_data in computers:
        existing_computer = (
            db.query(Computer)
            .filter(
                Computer.hostname == computer_data["hostname"]
            )
            .first()
        )

        if existing_computer:
            continue

        computer = Computer(
            hostname=computer_data["hostname"],
            operating_system=computer_data.get("operating_system"),
            enabled=computer_data.get("enabled", True),
            last_logon=computer_data.get("last_logon"),
            stale=computer_data.get("stale", False)
        )

        db.add(computer)
        count += 1

    return count


def import_ad_data():
    """Import the sample Active Directory data (adds missing objects only)."""
    from backend.collectors.directory_importer import import_snapshot

    data = load_sample_data()
    db = SessionLocal()

    try:
        return import_snapshot(db, data, source="sample", replace=False)

    except Exception:
        db.rollback()
        raise

    finally:
        db.close()

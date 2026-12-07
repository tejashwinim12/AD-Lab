"""
Write a directory snapshot (users, groups, computers, memberships) into the
database. Used by both the sample-data import and the real LDAP sync.

Snapshot format (same as data/sample_ad_data.json):
    {
      "domain": {"name", "domain_controller", "functional_level"},
      "users": [...], "groups": [...], "computers": [...],
      "memberships": [{"username", "group"}]
    }
"""

from datetime import datetime

from backend.models import Computer, DirectoryInfo, Group, Membership, User


def _user(data):
    return User(
        username=data["username"],
        display_name=data.get("display_name"),
        email=data.get("email"),
        enabled=data.get("enabled", True),
        password_never_expires=data.get("password_never_expires", False),
        privileged=data.get("privileged", False),
        last_logon=data.get("last_logon"),
    )


def _group(data):
    return Group(
        name=data["name"],
        description=data.get("description"),
        privileged=data.get("privileged", False),
        member_count=data.get("member_count", 0),
    )


def _computer(data):
    return Computer(
        hostname=data["hostname"],
        operating_system=data.get("operating_system"),
        enabled=data.get("enabled", True),
        last_logon=data.get("last_logon"),
        stale=data.get("stale", False),
    )


def import_snapshot(db, data, source, replace):
    """
    replace=True  : the snapshot becomes the whole directory (LDAP sync).
    replace=False : only add objects that are not in the database yet.
    Commits; returns counts.
    """
    if replace:
        for model in (Membership, User, Group, Computer):
            db.query(model).delete()
        db.flush()

    existing_users = {u for (u,) in db.query(User.username).all()}
    existing_groups = {g for (g,) in db.query(Group.name).all()}
    existing_computers = {c for (c,) in db.query(Computer.hostname).all()}
    existing_memberships = {
        (m.username, m.group_name) for m in db.query(Membership).all()
    }

    counts = {"users_added": 0, "groups_added": 0, "computers_added": 0, "memberships_added": 0}

    for item in data.get("users", []):
        if item.get("username") and item["username"] not in existing_users:
            db.add(_user(item))
            existing_users.add(item["username"])
            counts["users_added"] += 1

    for item in data.get("groups", []):
        if item.get("name") and item["name"] not in existing_groups:
            db.add(_group(item))
            existing_groups.add(item["name"])
            counts["groups_added"] += 1

    for item in data.get("computers", []):
        if item.get("hostname") and item["hostname"] not in existing_computers:
            db.add(_computer(item))
            existing_computers.add(item["hostname"])
            counts["computers_added"] += 1

    for item in data.get("memberships", []):
        key = (item.get("username"), item.get("group"))
        if all(key) and key not in existing_memberships:
            db.add(Membership(username=key[0], group_name=key[1]))
            existing_memberships.add(key)
            counts["memberships_added"] += 1

    domain = data.get("domain") or {}
    info = db.query(DirectoryInfo).first()
    if info is None:
        info = DirectoryInfo(id=1)
        db.add(info)
    if replace or not info.domain_name:
        info.domain_name = domain.get("name")
        info.domain_controller = domain.get("domain_controller")
        info.functional_level = domain.get("functional_level")
        info.source = source
        info.synced_at = datetime.now().isoformat(timespec="seconds")

    db.commit()
    return counts


def get_directory_info(db):
    info = db.query(DirectoryInfo).first()
    if info is None:
        return {"domain_name": None, "domain_controller": None,
                "functional_level": None, "source": None, "synced_at": None}
    return {
        "domain_name": info.domain_name,
        "domain_controller": info.domain_controller,
        "functional_level": info.functional_level,
        "source": info.source,
        "synced_at": info.synced_at,
    }

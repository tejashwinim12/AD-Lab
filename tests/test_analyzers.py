from backend.analyzers.group_analyzer import analyze_groups
from backend.analyzers.user_analyzer import analyze_users
from backend.models import Group, User


class FakeDB:
    def __init__(self, items):
        self.items = items

    def query(self, model):
        items = self.items

        class Query:
            def all(self):
                return items

        return Query()


def test_empty_privileged_group_is_not_flagged():
    groups = [
        Group(name="Print Operators", privileged=True, member_count=0),
        Group(name="Empty Security Group", privileged=False, member_count=0),
    ]

    findings = analyze_groups(FakeDB(groups))

    assert [f["affected_object"] for f in findings] == ["Empty Security Group"]


def test_disabled_account_password_never_expires_is_not_flagged():
    users = [
        User(username="Guest", enabled=False, privileged=False, password_never_expires=True),
        User(username="alice", enabled=True, privileged=False, password_never_expires=True),
    ]

    findings = analyze_users(FakeDB(users))
    flagged = [f["affected_object"] for f in findings if f["title"] == "Password Never Expires"]

    assert flagged == ["alice"]

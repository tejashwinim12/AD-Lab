from backend.models import User
from backend.analyzers.user_analyzer import analyze_users


def test_privileged_password_never_expires():
    user = User(
        username="test_admin",
        enabled=True,
        privileged=True,
        password_never_expires=True
    )

    class FakeQuery:
        def all(self):
            return [user]

    class FakeDB:
        def query(self, model):
            return FakeQuery()

    findings = analyze_users(FakeDB())

    titles = [finding["title"] for finding in findings]

    assert "Privileged Account Password Never Expires" in titles
from backend.models import Computer
from backend.analyzers.computer_analyzer import analyze_computers


def test_disabled_computer_account():
    computer = Computer(
        hostname="TEST-PC",
        enabled=False,
        stale=False
    )

    class FakeQuery:
        def all(self):
            return [computer]

    class FakeDB:
        def query(self, model):
            return FakeQuery()

    findings = analyze_computers(FakeDB())

    titles = [finding["title"] for finding in findings]

    assert "Disabled Computer Account" in titles
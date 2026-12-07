from backend.models import Computer
from backend.analyzers.computer_analyzer import analyze_computers


def test_stale_disabled_computer_account():
    computer = Computer(
        hostname="OLD-PC",
        enabled=False,
        stale=True
    )

    class FakeQuery:
        def all(self):
            return [computer]

    class FakeDB:
        def query(self, model):
            return FakeQuery()

    findings = analyze_computers(FakeDB())

    titles = [finding["title"] for finding in findings]

    assert "Stale Disabled Computer Account" in titles
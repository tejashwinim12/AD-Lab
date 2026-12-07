import re
from pathlib import Path

from backend.services.remediation_catalog import PLAYBOOKS, domain_to_dn, get_playbook

BACKEND = Path(__file__).resolve().parents[1] / "backend"


def all_finding_titles():
    titles = set()
    for path in list((BACKEND / "analyzers").glob("*.py")) + [BACKEND / "services" / "analysis_service.py"]:
        titles.update(re.findall(r'"title":\s*"([^"]+)"', path.read_text(encoding="utf-8")))
    return titles


def test_every_analyzer_finding_has_a_playbook():
    missing = all_finding_titles() - set(PLAYBOOKS)

    assert not missing, f"No remediation playbook for: {missing}"


def test_playbook_has_verify_fix_and_rollback():
    playbook = get_playbook({"title": "Inactive User Account", "affected_object": "john.doe"})

    assert "john.doe" in playbook["verify"]
    assert playbook["fix"] == "Disable-ADAccount -Identity 'john.doe'"
    assert playbook["rollback"] == "Enable-ADAccount -Identity 'john.doe'"


def test_object_names_are_quote_escaped():
    playbook = get_playbook({"title": "Inactive User Account", "affected_object": "o'brien"})

    assert "'o''brien'" in playbook["fix"]


def test_firewall_playbook_depends_on_platform():
    finding = {"title": "Firewall Disabled", "affected_object": "host1"}

    assert "Set-NetFirewallProfile" in get_playbook(finding, platform="Windows")["fix"]
    assert "ufw" in get_playbook(finding, platform="Linux")["fix"]


def test_domain_placeholder_is_filled():
    playbook = get_playbook(
        {"title": "Disabled Computer Account", "affected_object": "OLD-PC"},
        domain_name="lab.local",
    )

    assert "DC=lab,DC=local" in playbook["fix"]
    assert domain_to_dn("lab.local") == "DC=lab,DC=local"


def test_unknown_title_returns_none():
    assert get_playbook({"title": "Something New", "affected_object": "x"}) is None

from backend.services.asset_risk_service import calculate_asset_security_score


def test_disabled_firewall_reduces_score():
    score = calculate_asset_security_score([], "Disabled")

    assert score == 85

def test_combined_asset_security_penalties():
    score = calculate_asset_security_score(
        [],
        "Disabled",
        "2026-01-01",
        "2026-01-01"
    )

    assert score == 70

def test_security_score_never_goes_below_zero():
    findings = [
        {"title": "Critical 1", "severity": "CRITICAL"},
        {"title": "Critical 2", "severity": "CRITICAL"},
        {"title": "Critical 3", "severity": "CRITICAL"},
        {"title": "Critical 4", "severity": "CRITICAL"},
        {"title": "Critical 5", "severity": "CRITICAL"},
    ]

    score = calculate_asset_security_score(
        findings,
        "Disabled",
        "2026-01-01",
        "2026-01-01"
    )

    assert score == 0
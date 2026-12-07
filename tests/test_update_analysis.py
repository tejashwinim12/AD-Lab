from datetime import datetime, timedelta

from backend.services.asset_risk_service import calculate_update_penalty


def days_ago(days, fmt="%Y-%m-%d"):
    return (datetime.now() - timedelta(days=days)).strftime(fmt)


def test_recent_update_has_no_penalty():
    # Windows Get-HotFix style date, always 5 days old
    penalty = calculate_update_penalty(days_ago(5, "%A, %d %B, %Y 0:00:00"))

    assert penalty == 0


def test_update_between_30_and_90_days_has_small_penalty():
    assert calculate_update_penalty(days_ago(60)) == 5


def test_old_update_has_penalty():
    assert calculate_update_penalty(days_ago(200)) == 10

from datetime import datetime


def calculate_asset_security_score(
    findings,
    firewall_status="Enabled",
    last_update_date=None,
    last_seen=None
):
    """
    Calculate an asset security score from its findings.

    Starts at 100 and deducts points based on severity.
    """

    score = 100

    if firewall_status == "Disabled":
        score -= 15

    score -= calculate_update_penalty(last_update_date)
    score -= calculate_stale_asset_penalty(last_seen)

    for finding in findings:

        if finding.get("title") == "Stale Asset":
            continue

        severity = str(
            finding.get("severity", "")
        ).upper()

        if severity == "CRITICAL":
            score -= 20

        elif severity == "HIGH":
            score -= 10

        elif severity == "MEDIUM":
            score -= 5

        elif severity == "LOW":
            score -= 2

    return max(0, score)

def calculate_update_penalty(last_update_date):
    if not last_update_date:
        return 0

    try:
        try:
            update_date = datetime.strptime(
                last_update_date,
                "%Y-%m-%d"
            )
        except ValueError:
            update_date = datetime.strptime(
                last_update_date,
                "%A, %d %B, %Y %H:%M:%S"
            )

        days_old = (datetime.now() - update_date).days

        if days_old <= 30:
            return 0

        elif days_old <= 90:
            return 5

        else:
            return 10

    except (ValueError, TypeError):
        return 0

def calculate_stale_asset_penalty(last_seen):
    if not last_seen:
        return 0

    try:
        last_seen_date = datetime.strptime(
            last_seen,
            "%Y-%m-%d"
        )

        days_old = (datetime.now() - last_seen_date).days

        if days_old <= 30:
            return 0
        else:
            return 5

    except (ValueError, TypeError):
        return 0
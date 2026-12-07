from backend.database import SessionLocal
from backend.models import Finding, Asset

from backend.analyzers.user_analyzer import analyze_users
from backend.analyzers.group_analyzer import analyze_groups
from backend.analyzers.computer_analyzer import analyze_computers
from backend.analyzers.membership_analyzer import analyze_memberships
from backend.services.asset_risk_service import (
    calculate_update_penalty,
    calculate_stale_asset_penalty
)

def run_analysis():

    db = SessionLocal()

    try:
        # Remove previous findings
        db.query(Finding).delete()

        findings = []

        findings.extend(analyze_users(db))
        findings.extend(analyze_groups(db))
        findings.extend(analyze_computers(db))
        findings.extend(analyze_memberships(db))

        assets = db.query(Asset).all()

        for asset in assets:

            if getattr(asset, "firewall_status", "Unknown") == "Disabled":
                findings.append({
                    "title": "Firewall Disabled",
                    "severity": "HIGH",
                    "category": "Security Configuration",
                    "description": (
                        f"The host firewall on {asset.platform or 'this system'} is disabled."
                    ),
                    "affected_object": asset.hostname,
                    "recommendation": "Enable the host firewall on the affected system."
                })

        assets = db.query(Asset).all()

        for asset in assets:

            update_penalty = calculate_update_penalty(
                getattr(asset, "last_update_date", None)
            )

            if update_penalty == 10:
                findings.append({
                    "title": "Outdated System Updates",
                    "severity": "MEDIUM",
                    "category": "Patch Management",
                    "description": "The latest installed system update is more than 90 days old.",
                    "affected_object": asset.hostname,
                    "recommendation": "Install the latest available security updates."
                })

            stale_penalty = calculate_stale_asset_penalty(
                getattr(asset, "last_seen", None)
            )

            if stale_penalty == 5:
                findings.append({
                    "title": "Stale Asset",
                    "severity": "MEDIUM",
                    "category": "Asset Management",
                    "description": "The asset has not been seen for more than 30 days.",
                    "affected_object": asset.hostname,
                    "recommendation": "Verify that the asset is still active and reporting."
                })

        for finding_data in findings:
            finding = Finding(**finding_data)
            db.add(finding)

        db.commit()

        return {
            "total_findings": len(findings),
            "findings": findings
        }

    except Exception:
        db.rollback()
        raise

    finally:
        db.close()
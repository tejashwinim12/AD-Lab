"""Sync the real Active Directory into the database, then re-run the analysis."""

import json
from pathlib import Path

from backend.collectors.directory_importer import get_directory_info, import_snapshot
from backend.collectors.ldap_collector import (
    LDAPCollector,
    get_ldap_settings,
    is_configured,
)
from backend.database import SessionLocal

SNAPSHOT_FILE = Path(__file__).resolve().parents[2] / "data" / "ldap_snapshot.json"


def ldap_status():
    settings = get_ldap_settings()
    db = SessionLocal()
    try:
        info = get_directory_info(db)
    finally:
        db.close()
    return {
        "configured": is_configured(settings),
        "server": settings["server"] or None,
        "user": settings["user"] or None,
        "auth": settings["auth"],
        "directory": info,
    }


def test_ldap_connection(collector=None):
    return (collector or LDAPCollector()).test_connection()


def sync_from_ldap(collector=None, analyze=True):
    """
    Read AD, replace the directory tables with the result and re-run analysis.
    Raises LDAPCollectorError with a readable message on failure.
    """
    snapshot = (collector or LDAPCollector()).collect()

    SNAPSHOT_FILE.parent.mkdir(parents=True, exist_ok=True)
    SNAPSHOT_FILE.write_text(json.dumps(snapshot, indent=2), encoding="utf-8")

    db = SessionLocal()
    try:
        counts = import_snapshot(db, snapshot, source="ldap", replace=True)
        info = get_directory_info(db)
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()

    result = {"imported": counts, "directory": info, "total_findings": None}
    if analyze:
        from backend.services.analysis_service import run_analysis
        result["total_findings"] = run_analysis()["total_findings"]
    return result

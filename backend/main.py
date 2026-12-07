import time

from fastapi import Depends, FastAPI, HTTPException
from backend.schemas import AssetCreate
from sqlalchemy import text
from typing import cast
from backend.database import engine, Base, SessionLocal
from backend import models

from backend.collectors.mock_collector import import_ad_data
from backend.services.analysis_service import run_analysis
from backend.collectors.collector_factory import get_collector
from backend.services import ollama_client
from backend.services import ai_chat_service
from backend.services import ldap_sync_service
from backend.collectors.ldap_collector import LDAPCollectorError
from backend.collectors.directory_importer import get_directory_info
from fastapi.responses import StreamingResponse
from backend.services.risk_engine import risk_summary
from backend.services import ai_investigation_service as ai_service

from pwdlib import PasswordHash
from backend.auth import (
    _bearer as optional_bearer,
    create_token,
    require_admin,
    require_user,
    signup_allowed,
    token_hours,
    validate_password,
)
from pydantic import BaseModel
# Create database tables
Base.metadata.create_all(bind=engine)


def _seed_directory_info():
    """
    First start after the memberships table was added: load the sample
    memberships and domain info so existing installs keep working.
    Skipped once any directory data source (sample or LDAP) has been recorded.
    """
    db = SessionLocal()
    try:
        if db.query(models.DirectoryInfo).first() is not None:
            return
    finally:
        db.close()
    try:
        import_ad_data()
    except Exception as error:  # never block startup
        print(f"Sample data seed skipped: {error}")


_seed_directory_info()

class LoginRequest(BaseModel):
    username: str
    password: str

class RegisterRequest(BaseModel):
    username: str
    password: str

password_hash = PasswordHash.recommended()

app = FastAPI(
    title="AD Lab Security Analyzer",
    description="Active Directory Lab Security Analysis Tool",
    version="1.0.0"
)

# -----------------------------
# Authentication
# -----------------------------

LOGIN_WINDOW_SECONDS = 300
LOGIN_MAX_FAILURES = 5
_login_failures = {}


def _too_many_failures(username):
    now = time.time()
    recent = [t for t in _login_failures.get(username, []) if now - t < LOGIN_WINDOW_SECONDS]
    _login_failures[username] = recent
    return len(recent) >= LOGIN_MAX_FAILURES


@app.post("/login")
def login(data: LoginRequest):
    username = data.username.strip()

    if _too_many_failures(username):
        raise HTTPException(
            status_code=429,
            detail="Too many failed sign-in attempts. Wait 5 minutes and try again.",
        )

    db = SessionLocal()
    try:
        user = db.query(models.AuthUser).filter(models.AuthUser.username == username).first()

        # same message whether the user exists or not
        if (
            user is None
            or not user.enabled
            or not password_hash.verify(data.password, cast(str, user.password_hash))
        ):
            _login_failures.setdefault(username, []).append(time.time())
            raise HTTPException(status_code=401, detail="Invalid username or password")

        _login_failures.pop(username, None)
        return {
            "message": "Login successful",
            "username": user.username,
            "role": user.role,
            "access_token": create_token(user.username, user.role),
            "token_type": "bearer",
            "expires_in_hours": token_hours(),
        }
    finally:
        db.close()


@app.get("/me")
def me(user=Depends(require_user)):
    return user


@app.post("/register")
def register_user(data: RegisterRequest, credentials=Depends(optional_bearer)):
    """
    Create an Analyst account. Allowed when ALLOW_SIGNUP=true, or when the
    caller is signed in as an Admin.
    """
    if not signup_allowed():
        if credentials is None:
            raise HTTPException(
                status_code=403,
                detail="Self-registration is disabled. Ask an administrator to create your account.",
            )
        require_admin(require_user(credentials))

    username = data.username.strip()
    if len(username) < 3:
        raise HTTPException(status_code=400, detail="Username must be at least 3 characters.")
    problem = validate_password(data.password, username)
    if problem:
        raise HTTPException(status_code=400, detail=problem)

    db = SessionLocal()
    try:
        if db.query(models.AuthUser).filter(models.AuthUser.username == username).first():
            raise HTTPException(status_code=409, detail="Username already exists.")

        new_user = models.AuthUser(
            username=username,
            password_hash=password_hash.hash(data.password),
            role="Analyst",
            enabled=True,
        )
        db.add(new_user)
        db.commit()
        db.refresh(new_user)

        return {
            "message": "Account created successfully.",
            "username": new_user.username,
            "role": new_user.role,
        }
    finally:
        db.close()


# -----------------------------
# Home
# -----------------------------

@app.get("/")
def home():
    return {
        "message": "AD Lab Security Analyzer is running",
        "status": "online"
    }


# -----------------------------
# Database Test
# -----------------------------

@app.get("/db-test", dependencies=[Depends(require_user)])
def database_test():

    try:
        with engine.connect() as connection:
            connection.execute(text("SELECT 1"))

        return {
            "database": "connected",
            "status": "success"
        }

    except Exception as e:

        return {
            "database": "connection failed",
            "error": str(e)
        }


# -----------------------------
# Import AD Lab Data
# -----------------------------

@app.post("/import-data", dependencies=[Depends(require_admin)])
def import_data():

    result = import_ad_data()

    return {
        "message": "AD lab data imported successfully",
        "result": result
    }


# -----------------------------
# Run Security Analysis
# -----------------------------

@app.post("/analyze", dependencies=[Depends(require_user)])
def analyze():

    return run_analysis()


# -----------------------------
# AI (Ollama)
# -----------------------------

@app.get("/ai/health", dependencies=[Depends(require_user)])
def ai_health():
    return ollama_client.health()


@app.get("/ai/investigate", dependencies=[Depends(require_user)])
def ai_investigate():
    """Latest saved report. Does not call the model (fast)."""
    db = SessionLocal()
    try:
        return ai_service.investigate_security(db)
    finally:
        db.close()


@app.post("/ai/reports", dependencies=[Depends(require_user)])
def ai_generate_report():
    """Run a new AI investigation (slow: calls the local model)."""
    db = SessionLocal()
    try:
        return ai_service.generate_report(db)
    finally:
        db.close()


@app.get("/ai/reports", dependencies=[Depends(require_user)])
def ai_list_reports(limit: int = 20):
    db = SessionLocal()
    try:
        return ai_service.list_reports(db, limit=limit)
    finally:
        db.close()


@app.get("/ai/reports/latest", dependencies=[Depends(require_user)])
def ai_latest_report():
    db = SessionLocal()
    try:
        report = ai_service.get_latest_report(db)
        if report is None:
            raise HTTPException(status_code=404, detail="No AI report has been generated yet.")
        return report
    finally:
        db.close()


@app.get("/ai/reports/{report_id}", dependencies=[Depends(require_user)])
def ai_get_report(report_id: int):
    db = SessionLocal()
    try:
        report = ai_service.get_report(db, report_id)
        if report is None:
            raise HTTPException(status_code=404, detail="Report not found.")
        return report
    finally:
        db.close()


@app.post("/ai/findings/{finding_id}/explain", dependencies=[Depends(require_user)])
def ai_explain_finding(finding_id: int):
    db = SessionLocal()
    try:
        result = ai_service.explain_finding(db, finding_id)
        if result is None:
            raise HTTPException(status_code=404, detail="Finding not found.")
        return result
    finally:
        db.close()


# -----------------------------
# Real Active Directory (LDAP)
# -----------------------------

@app.get("/ldap/status", dependencies=[Depends(require_user)])
def ldap_status():
    """Is LDAP configured, and where does the current directory data come from."""
    return ldap_sync_service.ldap_status()


@app.post("/ldap/test", dependencies=[Depends(require_admin)])
def ldap_test():
    """Try to log in to the domain controller (reads nothing else)."""
    try:
        return ldap_sync_service.test_ldap_connection()
    except LDAPCollectorError as error:
        raise HTTPException(status_code=400, detail=str(error))


@app.post("/ldap/sync", dependencies=[Depends(require_admin)])
def ldap_sync(analyze: bool = True):
    """Read users, groups, computers and memberships from AD, then re-run analysis."""
    try:
        return ldap_sync_service.sync_from_ldap(analyze=analyze)
    except LDAPCollectorError as error:
        raise HTTPException(status_code=400, detail=str(error))


@app.get("/directory/info", dependencies=[Depends(require_user)])
def directory_info():
    db = SessionLocal()
    try:
        return get_directory_info(db)
    finally:
        db.close()


class ChatRequest(BaseModel):
    messages: list[dict]


@app.post("/ai/chat", dependencies=[Depends(require_user)])
def ai_chat(data: ChatRequest):
    """Ask a question about the directory (full answer + citation check)."""
    db = SessionLocal()
    try:
        return ai_chat_service.answer(db, data.messages)
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error))
    except ollama_client.OllamaError as error:
        raise HTTPException(status_code=503, detail=str(error))
    finally:
        db.close()


@app.post("/ai/chat/stream", dependencies=[Depends(require_user)])
def ai_chat_stream(data: ChatRequest):
    """Same as /ai/chat but streams the answer as plain text while it is written."""
    db = SessionLocal()
    try:
        generator = ai_chat_service.stream_answer(db, data.messages)
        first = next(generator, "")
    except ValueError as error:
        db.close()
        raise HTTPException(status_code=400, detail=str(error))

    def body():
        try:
            yield first
            yield from generator
        finally:
            db.close()

    return StreamingResponse(body(), media_type="text/plain; charset=utf-8")


@app.get("/remediation", dependencies=[Depends(require_user)])
def get_remediation():
    """Verified remediation playbook for every current finding, by finding id."""
    db = SessionLocal()
    try:
        return ai_service.get_remediation_playbooks(db)
    finally:
        db.close()

# -----------------------------
# Get Findings
# -----------------------------

@app.get("/findings", dependencies=[Depends(require_user)])
def get_findings():

    db = SessionLocal()

    try:

        findings = db.query(models.Finding).all()

        return [
            {
                "id": finding.id,
                "title": finding.title,
                "severity": finding.severity,
                "category": finding.category,
                "description": finding.description,
                "affected_object": finding.affected_object,
                "recommendation": finding.recommendation
            }
            for finding in findings
        ]

    finally:
        db.close()


# -----------------------------
# Environment Risk Score
# -----------------------------

@app.get("/risk-score", dependencies=[Depends(require_user)])
def get_risk_score():
    db = SessionLocal()

    try:
        findings = [
            {
                "title": finding.title,
                "severity": finding.severity,
                "affected_object": finding.affected_object,
            }
            for finding in db.query(models.Finding).all()
        ]
        return risk_summary(findings)

    finally:
        db.close()


# -----------------------------
# Get Users
# -----------------------------

@app.get("/users", dependencies=[Depends(require_user)])
def get_users():

    db = SessionLocal()

    try:

        users = db.query(models.User).all()

        return [
            {
                "id": user.id,
                "username": user.username,
                "display_name": user.display_name,
                "email": user.email,
                "enabled": user.enabled,
                "password_never_expires": user.password_never_expires,
                "privileged": user.privileged,
                "last_logon": user.last_logon
            }
            for user in users
        ]

    finally:
        db.close()


# -----------------------------
# Get Groups
# -----------------------------

@app.get("/groups", dependencies=[Depends(require_user)])
def get_groups():

    db = SessionLocal()

    try:

        groups = db.query(models.Group).all()

        return [
            {
                "id": group.id,
                "name": group.name,
                "description": group.description,
                "privileged": group.privileged,
                "member_count": group.member_count
            }
            for group in groups
        ]

    finally:
        db.close()


# -----------------------------
# Get Computers
# -----------------------------

@app.get("/computers", dependencies=[Depends(require_user)])
def get_computers():

    db = SessionLocal()

    try:

        computers = db.query(models.Computer).all()

        return [
            {
                "id": computer.id,
                "hostname": computer.hostname,
                "operating_system": computer.operating_system,
                "enabled": computer.enabled,
                "last_logon": computer.last_logon,
                "stale": computer.stale
            }
            for computer in computers
        ]

    finally:
        db.close()

# -----------------------------
# Get Assets
# -----------------------------
@app.get("/assets", dependencies=[Depends(require_user)])
def get_assets():

    db = SessionLocal()

    try:

        assets = db.query(models.Asset).all()

        from backend.services.asset_risk_service import (
            calculate_asset_security_score
        )

        results = []

        for asset in assets:

            asset_findings = (
                db.query(models.Finding)
                .filter(
                    models.Finding.affected_object.ilike(
                        f"%{asset.hostname}%"
                    )
                )
                .all()
            )

            findings_data = [
                {
                    "title": finding.title,
                    "severity": finding.severity
                }
                for finding in asset_findings
            ]

            calculated_score = calculate_asset_security_score(
                findings_data,
                getattr(asset, "firewall_status", "Unknown"),
                getattr(asset, "last_update_date", None),
                getattr(asset, "last_seen", None)
            )

            results.append(
                {
                    "id": asset.id,
                    "hostname": asset.hostname,
                    "operating_system": asset.operating_system,
                    "platform": asset.platform,
                    "distribution": getattr(asset, "distribution", None),
                    "architecture": getattr(asset, "architecture", None),
                    "ip_address": asset.ip_address,
                    "status": asset.status,
                    "last_seen": asset.last_seen,
                    "firewall_status": asset.firewall_status,
                    "latest_hotfix": asset.latest_hotfix,
                    "last_update_date": asset.last_update_date,
                    "security_score": calculated_score
                }
            )

        return results

    finally:

        db.close()

# -----------------------------
# Register Asset
# -----------------------------

@app.post("/assets", dependencies=[Depends(require_user)])
def create_asset(asset: AssetCreate):
    db = SessionLocal()

    try:
        existing_asset = (
            db.query(models.Asset)
            .filter(models.Asset.hostname == asset.hostname)
            .first()
        )

        if existing_asset:
            return {
                "message": "Asset already exists",
                "id": existing_asset.id
            }

        new_asset = models.Asset(
            hostname=asset.hostname,
            operating_system=asset.operating_system,
            platform=asset.platform,
            distribution=asset.distribution,
            architecture=asset.architecture,
            ip_address=asset.ip_address,
            status=asset.status,
            last_seen=asset.last_seen,
            firewall_status=asset.firewall_status,
            security_score=asset.security_score
        )

        db.add(new_asset)
        db.commit()
        db.refresh(new_asset)

        return {
            "message": "Asset registered successfully",
            "id": new_asset.id
        }

    finally:
        db.close()

# -----------------------------
# Discover Current System
# -----------------------------

@app.post("/assets/discover", dependencies=[Depends(require_user)])
def discover_system():
    collected_data = get_collector().collect()

    return {
        "message": "System information collected successfully",
        "system": collected_data["system"],
        "firewall": collected_data["firewall"],
        "updates": collected_data["updates"]
    }

# -----------------------------
# Discover and Register System
# -----------------------------
@app.post("/assets/discover/register", dependencies=[Depends(require_user)])
def discover_and_register_system():

    collected_data = get_collector().collect()

    system_info = collected_data["system"]
    firewall_info = collected_data["firewall"]
    update_info = collected_data["updates"]

    db = SessionLocal()

    try:

        existing_asset = (
            db.query(models.Asset)
            .filter(
                models.Asset.hostname == system_info["hostname"]
            )
            .first()
        )

        if existing_asset:

            setattr(
                existing_asset,
                "operating_system",
                system_info["operating_system"]
            )

            setattr(
                existing_asset,
                "platform",
                system_info["platform"]
            )

            setattr(
                existing_asset,
                "distribution",
                system_info.get("distribution")
            )

            setattr(
                existing_asset,
                "architecture",
                system_info.get("architecture")
            )
            
            setattr(
                existing_asset,
                "ip_address",
                system_info["ip_address"]
            )

            setattr(
                existing_asset,
                "status",
                "Active"
            )

            setattr(
                existing_asset,
                "last_seen",
                __import__("datetime").datetime.now().strftime("%Y-%m-%d")
            )

            setattr(
                existing_asset,
                "firewall_status",
                firewall_info["status"]
            )

            setattr(
                existing_asset,
                "latest_hotfix",
                update_info["hotfix_id"]
            )

            setattr(
                existing_asset,
                "last_update_date",
                update_info["installed_on"]
            )

            db.commit()
            db.refresh(existing_asset)

            return {
                "message": "Existing asset updated",
                "id": existing_asset.id,
                "hostname": existing_asset.hostname
            }

        new_asset = models.Asset(
            hostname=system_info["hostname"],
            operating_system=system_info["operating_system"],
            platform=system_info["platform"],
            distribution=system_info.get("distribution"),
            architecture=system_info.get("architecture"),
            ip_address=system_info["ip_address"],
            status="Active",
            firewall_status=firewall_info["status"],
            latest_hotfix=update_info["hotfix_id"],
            last_update_date=update_info["installed_on"],
            security_score=100
        )

        db.add(new_asset)
        db.commit()
        db.refresh(new_asset)

        return {
            "message": "System discovered and registered",
            "id": new_asset.id,
            "hostname": new_asset.hostname
        }

    finally:

        db.close()
import pytest
from fastapi.testclient import TestClient
from pwdlib import PasswordHash

from backend import main
from backend.auth import create_token, decode_token, validate_password
from backend.database import Base, SessionLocal, engine
from backend.models import AuthUser

pytestmark = pytest.mark.real_auth

ADMIN_PW = "Correct-Horse-42!"
ANALYST_PW = "Analyst-Pass-2026"


@pytest.fixture()
def client(monkeypatch):
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    hasher = PasswordHash.recommended()
    db = SessionLocal()
    db.add(AuthUser(username="admin", password_hash=hasher.hash(ADMIN_PW), role="Admin", enabled=True))
    db.add(AuthUser(username="analyst", password_hash=hasher.hash(ANALYST_PW), role="Analyst", enabled=True))
    db.commit()
    db.close()
    monkeypatch.delenv("ALLOW_SIGNUP", raising=False)
    main._login_failures.clear()
    return TestClient(main.app)


def login(client, username, password):
    return client.post("/login", json={"username": username, "password": password})


def bearer(token):
    return {"Authorization": f"Bearer {token}"}


def test_endpoints_reject_requests_without_a_token(client):
    for path in ["/users", "/findings", "/risk-score", "/ai/reports", "/ldap/status", "/db-test"]:
        assert client.get(path).status_code == 401, path
    assert client.post("/ldap/sync").status_code == 401
    assert client.post("/ai/chat", json={"messages": []}).status_code == 401


def test_home_page_stays_public(client):
    assert client.get("/").status_code == 200


def test_login_returns_a_working_token(client):
    data = login(client, "admin", ADMIN_PW).json()

    assert data["token_type"] == "bearer"
    assert client.get("/users", headers=bearer(data["access_token"])).status_code == 200
    assert client.get("/me", headers=bearer(data["access_token"])).json() == {"username": "admin", "role": "Admin"}


def test_wrong_password_and_unknown_user_look_the_same(client):
    wrong = login(client, "admin", "nope")
    unknown = login(client, "ghost", "nope")

    assert wrong.status_code == unknown.status_code == 401
    assert wrong.json() == unknown.json()


def test_tampered_token_is_rejected(client):
    token = login(client, "analyst", ANALYST_PW).json()["access_token"]
    body, signature = token.split(".")
    forged = create_token("analyst", "Admin").split(".")[0] + "." + signature

    assert client.get("/users", headers=bearer(forged)).status_code == 401
    assert client.get("/users", headers=bearer(token + "x")).status_code == 401


def test_expired_token_is_rejected():
    token = create_token("admin", "Admin", now=1_000_000)

    assert decode_token(token, now=1_000_000 + 9 * 3600) is None
    assert decode_token(token, now=1_000_000 + 60)["sub"] == "admin"


def test_disabling_an_account_revokes_its_token_immediately(client):
    token = login(client, "analyst", ANALYST_PW).json()["access_token"]
    db = SessionLocal()
    db.query(AuthUser).filter(AuthUser.username == "analyst").update({"enabled": False})
    db.commit()
    db.close()

    assert client.get("/users", headers=bearer(token)).status_code == 401


def test_analyst_cannot_run_admin_actions(client):
    token = login(client, "analyst", ANALYST_PW).json()["access_token"]

    assert client.post("/ldap/sync", headers=bearer(token)).status_code == 403
    assert client.post("/import-data", headers=bearer(token)).status_code == 403
    assert client.get("/findings", headers=bearer(token)).status_code == 200


def test_self_signup_is_disabled_by_default(client):
    response = client.post("/register", json={"username": "newbie", "password": "Long-Enough-Pass1"})

    assert response.status_code == 403


def test_admin_can_create_accounts(client):
    token = login(client, "admin", ADMIN_PW).json()["access_token"]

    response = client.post("/register", headers=bearer(token),
                           json={"username": "newbie", "password": "Long-Enough-Pass1"})

    assert response.status_code == 200
    assert response.json()["role"] == "Analyst"


def test_analyst_cannot_create_accounts(client):
    token = login(client, "analyst", ANALYST_PW).json()["access_token"]

    response = client.post("/register", headers=bearer(token),
                           json={"username": "newbie", "password": "Long-Enough-Pass1"})

    assert response.status_code == 403


def test_signup_can_be_enabled_and_enforces_password_rules(client, monkeypatch):
    monkeypatch.setenv("ALLOW_SIGNUP", "true")

    weak = client.post("/register", json={"username": "newbie", "password": "short"})
    ok = client.post("/register", json={"username": "newbie", "password": "Long-Enough-Pass1"})

    assert weak.status_code == 400
    assert ok.status_code == 200


def test_repeated_failures_lock_the_account_for_a_while(client):
    for _ in range(5):
        assert login(client, "admin", "wrong").status_code == 401

    assert login(client, "admin", ADMIN_PW).status_code == 429


def test_password_rules():
    assert validate_password("admin123")
    assert validate_password("short")
    assert validate_password("admin-is-my-name-2026", "admin")
    assert validate_password("Correct-Horse-42!", "admin") is None


def test_create_admin_script_creates_and_resets(client, monkeypatch, capsys):
    from backend import create_admin

    answers = iter(["Fresh-Admin-Pass-1", "Fresh-Admin-Pass-1", "admin123", "Reset-Pass-2026!", "Reset-Pass-2026!"])
    monkeypatch.setattr(create_admin.getpass, "getpass", lambda prompt="": next(answers))

    create_admin.main(["--username", "boss"])
    create_admin.main(["--reset-password", "boss"])
    output = capsys.readouterr().out

    assert "Admin account 'boss' created." in output
    assert "too common" in output or "at least" in output   # admin123 refused
    assert "Fresh-Admin-Pass-1" not in output and "Reset-Pass-2026!" not in output
    assert login(client, "boss", "Reset-Pass-2026!").status_code == 200

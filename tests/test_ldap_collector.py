from datetime import datetime, timedelta, timezone

import ldap3
import pytest

from backend.collectors.ldap_collector import (
    LDAPCollector,
    LDAPCollectorError,
    build_snapshot,
    dn_to_domain,
    filetime_to_datetime,
    parse_computer,
    parse_user,
)

NOW = datetime(2026, 11, 29, tzinfo=timezone.utc)


def filetime(moment):
    epoch = datetime(1601, 1, 1, tzinfo=timezone.utc)
    return str(int((moment - epoch).total_seconds() * 10_000_000))


# ---------------------------------------------------------------------
# Parsers
# ---------------------------------------------------------------------

def test_filetime_conversion():
    moment = datetime(2026, 8, 18, 12, 0, tzinfo=timezone.utc)

    assert filetime_to_datetime(filetime(moment)) == moment
    assert filetime_to_datetime("0") is None
    assert filetime_to_datetime("9223372036854775807") is None


def test_parse_user_reads_uac_flags():
    user = parse_user({
        "sAMAccountName": ["old.user"],
        "userAccountControl": ["66050"],  # 0x10202: disabled + normal + don't expire
        "adminCount": ["1"],
        "lastLogonTimestamp": [filetime(datetime(2025, 1, 10, tzinfo=timezone.utc))],
    })

    assert user["enabled"] is False
    assert user["password_never_expires"] is True
    assert user["privileged"] is True
    assert user["last_logon"] == "2025-01-10"


def test_parse_computer_marks_stale_and_never_logged_on():
    old = parse_computer({"name": ["PC02"], "userAccountControl": ["4096"],
                          "lastLogonTimestamp": [filetime(NOW - timedelta(days=200))]}, 90, NOW)
    fresh = parse_computer({"name": ["PC01"], "userAccountControl": ["4096"],
                            "lastLogonTimestamp": [filetime(NOW - timedelta(days=3))]}, 90, NOW)
    never = parse_computer({"name": ["NEW-PC"], "userAccountControl": ["4096"]}, 90, NOW)

    assert old["stale"] is True and fresh["stale"] is False and never["stale"] is True


def test_dn_to_domain():
    assert dn_to_domain("CN=Users,DC=lab,DC=local") == "lab.local"


def test_snapshot_resolves_memberships_and_skips_noise():
    users = [
        {"sAMAccountName": "admin01", "userAccountControl": "66048",
         "distinguishedName": "CN=Lab Admin,CN=Users,DC=lab,DC=local"},
        {"sAMAccountName": "john.doe", "userAccountControl": "512",
         "distinguishedName": "CN=John Doe,OU=Staff,DC=lab,DC=local"},
        {"sAMAccountName": "krbtgt", "userAccountControl": "514", "adminCount": "1",
         "distinguishedName": "CN=krbtgt,CN=Users,DC=lab,DC=local"},
    ]
    groups = [
        {"sAMAccountName": "Domain Admins", "isCriticalSystemObject": "TRUE",
         "member": ["CN=Lab Admin,CN=Users,DC=lab,DC=local"]},
        {"sAMAccountName": "IT Team", "member": ["cn=john doe,ou=staff,dc=lab,dc=local"]},
        {"sAMAccountName": "Remote Desktop Users", "isCriticalSystemObject": "TRUE", "member": []},
        {"sAMAccountName": "Empty Security Group", "member": []},
    ]

    snapshot = build_snapshot(users, groups, [], domain={"name": "lab.local"}, stale_days=90, now=NOW)

    names = [u["username"] for u in snapshot["users"]]
    group_names = [g["name"] for g in snapshot["groups"]]
    admin = next(u for u in snapshot["users"] if u["username"] == "admin01")

    assert "krbtgt" not in names                       # built-in noise skipped
    assert "Remote Desktop Users" not in group_names   # empty built-in group skipped
    assert "Empty Security Group" in group_names       # real empty group kept
    assert {"username": "admin01", "group": "Domain Admins"} in snapshot["memberships"]
    assert {"username": "john.doe", "group": "IT Team"} in snapshot["memberships"]  # DN case-insensitive
    assert admin["privileged"] is True                 # via Domain Admins membership
    assert "dn" not in admin


# ---------------------------------------------------------------------
# Full collector against ldap3's in-memory mock server
# ---------------------------------------------------------------------

BASE = "DC=lab,DC=local"


def mock_connection():
    server = ldap3.Server("mock-dc", get_info=ldap3.OFFLINE_AD_2012_R2)
    connection = ldap3.Connection(
        server, user="CN=reader,CN=Users," + BASE, password="pw",
        client_strategy=ldap3.MOCK_SYNC,
    )
    connection.strategy.add_entry("CN=reader,CN=Users," + BASE, {"userPassword": "pw", "sAMAccountName": "reader"})
    connection.strategy.add_entry(f"CN=Lab Admin,CN=Users,{BASE}", {
        "objectClass": ["top", "person", "organizationalPerson", "user"],
        "objectCategory": "person", "sAMAccountName": "admin01", "displayName": "Lab Administrator",
        "userAccountControl": 66048, "adminCount": 1,
        "lastLogonTimestamp": int(filetime(NOW - timedelta(days=100))),
        "distinguishedName": f"CN=Lab Admin,CN=Users,{BASE}",
    })
    connection.strategy.add_entry(f"CN=Domain Admins,CN=Users,{BASE}", {
        "objectClass": ["top", "group"], "sAMAccountName": "Domain Admins", "cn": "Domain Admins",
        "member": [f"CN=Lab Admin,CN=Users,{BASE}"], "isCriticalSystemObject": "TRUE",
    })
    connection.strategy.add_entry(f"CN=PC02,OU=Computers,{BASE}", {
        "objectClass": ["top", "computer"], "name": "PC02", "operatingSystem": "Windows 10",
        "userAccountControl": 4096, "lastLogonTimestamp": int(filetime(NOW - timedelta(days=400))),
    })
    connection.bind()
    return connection


def test_collector_against_mock_directory():
    settings = {"base_dn": BASE, "stale_days": 90}
    collector = LDAPCollector(settings=settings, connection=mock_connection())

    snapshot = collector.collect()

    assert snapshot["domain"]["name"] == "lab.local"
    admin = next(u for u in snapshot["users"] if u["username"] == "admin01")
    assert admin["password_never_expires"] is True and admin["privileged"] is True
    assert {"username": "admin01", "group": "Domain Admins"} in snapshot["memberships"]
    assert snapshot["computers"][0]["hostname"] == "PC02"
    assert snapshot["computers"][0]["stale"] is True


def test_unconfigured_collector_gives_readable_error():
    collector = LDAPCollector(settings={"server": "", "user": "", "password": ""})

    with pytest.raises(LDAPCollectorError, match="not configured"):
        collector.connect()


def test_unreachable_server_gives_readable_error():
    settings = {"server": "ldap://127.0.0.1:1", "user": "LAB\\x", "password": "x",
                "auth": "SIMPLE", "base_dn": BASE, "stale_days": 90, "timeout": 2, "use_ssl": False}

    with pytest.raises(LDAPCollectorError, match="Cannot reach"):
        LDAPCollector(settings=settings).connect()


# ---------------------------------------------------------------------
# Sync: AD -> database -> analysis
# ---------------------------------------------------------------------

def test_sync_replaces_sample_data_and_runs_analysis(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient

    from backend.database import Base, engine
    from backend.main import app
    from backend.services import ldap_sync_service

    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    client = TestClient(app)
    client.post("/import-data")  # sample data first

    monkeypatch.setattr(ldap_sync_service, "SNAPSHOT_FILE", tmp_path / "snap.json")
    monkeypatch.setattr(
        ldap_sync_service, "LDAPCollector",
        lambda: LDAPCollector(settings={"base_dn": BASE, "stale_days": 90}, connection=mock_connection()),
    )

    result = client.post("/ldap/sync").json()

    users = [u["username"] for u in client.get("/users").json()]
    titles = {(f["title"], f["affected_object"]) for f in client.get("/findings").json()}

    assert users == ["admin01"]                      # sample users replaced
    assert result["directory"]["source"] == "ldap"
    assert ("User In Privileged Group", "admin01") in titles
    assert ("Privileged Account Password Never Expires", "admin01") in titles
    assert ("Stale Computer Account", "PC02") in titles
    assert (tmp_path / "snap.json").exists()


def test_sync_error_is_400_with_message(monkeypatch):
    from fastapi.testclient import TestClient

    from backend.main import app
    from backend.services import ldap_sync_service

    class Broken:
        def collect(self):
            raise LDAPCollectorError("Login rejected.")

    monkeypatch.setattr(ldap_sync_service, "LDAPCollector", lambda: Broken())

    response = TestClient(app).post("/ldap/sync")

    assert response.status_code == 400
    assert response.json()["detail"] == "Login rejected."


# ---------------------------------------------------------------------
# Noise from built-in objects (seen on a real Server 2022 domain)
# ---------------------------------------------------------------------

def test_primary_group_members_are_counted():
    users = [{"sAMAccountName": "john", "userAccountControl": "512", "primaryGroupID": "513",
              "distinguishedName": "CN=john,DC=lab,DC=local"}]
    computers = [{"name": "DC01", "userAccountControl": "532480", "primaryGroupID": "516",
                  "lastLogonTimestamp": filetime(NOW)}]
    groups = [
        {"sAMAccountName": "Domain Controllers", "isCriticalSystemObject": "TRUE", "adminCount": "1", "member": []},
        {"sAMAccountName": "Domain Users", "isCriticalSystemObject": "TRUE", "member": []},
    ]

    snapshot = build_snapshot(users, groups, computers, domain={}, stale_days=90, now=NOW)
    counts = {g["name"]: g["member_count"] for g in snapshot["groups"]}

    assert counts["Domain Controllers"] == 1
    assert counts["Domain Users"] == 1
    assert "primary_group_id" not in snapshot["users"][0]
    assert "primary_group_id" not in snapshot["computers"][0]


def test_default_empty_groups_are_skipped():
    groups = [{"sAMAccountName": "DnsUpdateProxy", "member": []},
              {"sAMAccountName": "Empty Security Group", "member": []}]

    snapshot = build_snapshot([], groups, [], domain={}, stale_days=90, now=NOW)

    assert [g["name"] for g in snapshot["groups"]] == ["Empty Security Group"]

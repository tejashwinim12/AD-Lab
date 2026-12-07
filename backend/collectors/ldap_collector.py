"""
Read a real Active Directory over LDAP (read-only).

Settings (.env):
    LDAP_SERVER       ldap://192.168.56.10  or  ldaps://dc01.lab.local
    LDAP_USER         LAB\\svc-reader      (NTLM)   or  svc-reader@lab.local (SIMPLE)
    LDAP_PASSWORD     ...
    LDAP_AUTH         NTLM (default) or SIMPLE
    LDAP_BASE_DN      optional, e.g. DC=lab,DC=local (read from the DC if empty)
    LDAP_STALE_DAYS   optional, default 90
    LDAP_TIMEOUT      optional, default 10 seconds

Any normal domain user can read everything collected here; use a dedicated,
non-privileged account. Nothing is ever written to AD.

The result has the same shape as data/sample_ad_data.json.
"""

import os
from datetime import datetime, timedelta, timezone

from dotenv import load_dotenv

from backend.collectors.base_collector import BaseCollector

load_dotenv()

# userAccountControl flags
UAC_ACCOUNTDISABLE = 0x0002
UAC_DONT_EXPIRE_PASSWORD = 0x10000

# Well-known privileged groups (direct membership is flagged)
PRIVILEGED_GROUPS = {
    "Domain Admins",
    "Enterprise Admins",
    "Schema Admins",
    "Administrators",
    "Account Operators",
    "Backup Operators",
    "Server Operators",
    "Print Operators",
    "DnsAdmins",
    "Group Policy Creator Owners",
    "Enterprise Key Admins",
    "Key Admins",
}

# A user's or computer's primary group is NOT listed in the group's "member"
# attribute; AD stores it as primaryGroupID (the group's RID) on the member.
PRIMARY_GROUP_NAMES = {
    513: "Domain Users",
    514: "Domain Guests",
    515: "Domain Computers",
    516: "Domain Controllers",
    521: "Read-only Domain Controllers",
}

# Default groups AD creates that are normally empty but are not marked
# isCriticalSystemObject; treated like built-in groups.
DEFAULT_GROUPS = {
    "DnsUpdateProxy",
    "Cloneable Domain Controllers",
    "Protected Users",
    "RAS and IAS Servers",
    "Cert Publishers",
    "Allowed RODC Password Replication Group",
    "Enterprise Read-only Domain Controllers",
}

# Built-in accounts that would only create noise
SKIP_USERS = {"krbtgt"}

FUNCTIONAL_LEVELS = {
    "0": "Windows 2000",
    "2": "Windows Server 2003",
    "3": "Windows Server 2008",
    "4": "Windows Server 2008 R2",
    "5": "Windows Server 2012",
    "6": "Windows Server 2012 R2",
    "7": "Windows Server 2016 or later",
    "10": "Windows Server 2025",
}

USER_ATTRIBUTES = [
    "sAMAccountName", "displayName", "mail", "userAccountControl",
    "lastLogonTimestamp", "adminCount", "distinguishedName", "primaryGroupID",
]
GROUP_ATTRIBUTES = [
    "sAMAccountName", "cn", "description", "member", "adminCount",
    "isCriticalSystemObject", "distinguishedName",
]
COMPUTER_ATTRIBUTES = [
    "name", "dNSHostName", "operatingSystem", "userAccountControl",
    "lastLogonTimestamp", "primaryGroupID",
]


class LDAPCollectorError(RuntimeError):
    """A readable error for the UI."""


def get_ldap_settings():
    server = os.getenv("LDAP_SERVER", "").strip()
    return {
        "server": server,
        "user": os.getenv("LDAP_USER", "").strip(),
        "password": os.getenv("LDAP_PASSWORD", ""),
        "auth": os.getenv("LDAP_AUTH", "NTLM").strip().upper(),
        "base_dn": os.getenv("LDAP_BASE_DN", "").strip(),
        "stale_days": int(os.getenv("LDAP_STALE_DAYS", "90")),
        "timeout": int(os.getenv("LDAP_TIMEOUT", "10")),
        "use_ssl": server.lower().startswith("ldaps://"),
    }


def is_configured(settings=None):
    settings = settings or get_ldap_settings()
    return bool(settings["server"] and settings["user"] and settings["password"])


# =====================================================================
# Value helpers (work with ldap3 formatted or raw values)
# =====================================================================


def first(attributes, key, default=None):
    value = attributes.get(key)
    if isinstance(value, (list, tuple)):
        value = value[0] if value else None
    if isinstance(value, bytes):
        value = value.decode("utf-8", errors="replace")
    if value in (None, "", []):
        return default
    return value


def as_list(attributes, key):
    value = attributes.get(key)
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return [v.decode() if isinstance(v, bytes) else str(v) for v in value]
    return [value.decode() if isinstance(value, bytes) else str(value)]


def as_int(value, default=0):
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def as_bool(value):
    return str(value).strip().upper() in ("TRUE", "1")


def filetime_to_datetime(value):
    """AD timestamp (100-ns intervals since 1601) or datetime -> aware datetime."""
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    ticks = as_int(value, 0)
    if ticks <= 0 or ticks >= 0x7FFFFFFFFFFFFFFF:
        return None  # "never"
    return datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=ticks // 10)


def to_date_string(value):
    moment = filetime_to_datetime(value)
    return moment.strftime("%Y-%m-%d") if moment else None


def dn_to_domain(dn):
    parts = [p.split("=", 1)[1] for p in str(dn or "").split(",") if p.strip().upper().startswith("DC=")]
    return ".".join(parts) or None


# =====================================================================
# Parsers: one LDAP entry -> snapshot dict
# =====================================================================


def parse_user(attributes):
    uac = as_int(first(attributes, "userAccountControl"), 0)
    return {
        "username": first(attributes, "sAMAccountName"),
        "display_name": first(attributes, "displayName"),
        "email": first(attributes, "mail"),
        "enabled": not bool(uac & UAC_ACCOUNTDISABLE),
        "password_never_expires": bool(uac & UAC_DONT_EXPIRE_PASSWORD),
        # adminCount=1 is set by AD on members (also nested) of protected groups
        "privileged": as_int(first(attributes, "adminCount"), 0) == 1,
        "last_logon": to_date_string(first(attributes, "lastLogonTimestamp")),
        "dn": first(attributes, "distinguishedName"),
        "primary_group_id": as_int(first(attributes, "primaryGroupID"), 0),
    }


def parse_group(attributes):
    name = first(attributes, "sAMAccountName") or first(attributes, "cn")
    members = as_list(attributes, "member")
    return {
        "name": name,
        "description": first(attributes, "description"),
        "privileged": name in PRIVILEGED_GROUPS or as_int(first(attributes, "adminCount"), 0) == 1,
        "member_count": len(members),
        "members": members,
        "system": as_bool(first(attributes, "isCriticalSystemObject")) or name in DEFAULT_GROUPS,
    }


def parse_computer(attributes, stale_days, now=None):
    now = now or datetime.now(timezone.utc)
    uac = as_int(first(attributes, "userAccountControl"), 0)
    last_logon = filetime_to_datetime(first(attributes, "lastLogonTimestamp"))
    hostname = first(attributes, "name") or str(first(attributes, "dNSHostName", "")).split(".")[0]
    return {
        "hostname": hostname,
        "operating_system": first(attributes, "operatingSystem"),
        "enabled": not bool(uac & UAC_ACCOUNTDISABLE),
        "last_logon": last_logon.strftime("%Y-%m-%d") if last_logon else None,
        # never logged on counts as stale too
        "stale": last_logon is None or (now - last_logon).days > stale_days,
        "primary_group_id": as_int(first(attributes, "primaryGroupID"), 0),
    }


def build_snapshot(user_entries, group_entries, computer_entries, domain, stale_days, now=None):
    """Turn raw attribute dicts into the snapshot format."""
    users = [parse_user(a) for a in user_entries]
    users = [u for u in users if u["username"] and u["username"].lower() not in SKIP_USERS]
    user_by_dn = {str(u["dn"]).lower(): u["username"] for u in users if u.get("dn")}

    computers = [parse_computer(a, stale_days, now) for a in computer_entries]
    computers = [c for c in computers if c["hostname"]]

    primary_counts = {}
    for item in users + computers:
        name = PRIMARY_GROUP_NAMES.get(item.pop("primary_group_id", 0))
        if name:
            primary_counts[name] = primary_counts.get(name, 0) + 1

    groups, memberships = [], []
    for attributes in group_entries:
        group = parse_group(attributes)
        if not group["name"]:
            continue
        group["member_count"] += primary_counts.get(group["name"], 0)
        # skip empty built-in groups (e.g. Print Operators): they can't be removed
        if group["system"] and not group["privileged"] and group["member_count"] == 0:
            continue
        for member_dn in group["members"]:
            username = user_by_dn.get(member_dn.lower())
            if username:
                memberships.append({"username": username, "group": group["name"]})
        groups.append({k: v for k, v in group.items() if k not in ("members", "system")})

    privileged_groups = {g["name"] for g in groups if g["privileged"]}
    privileged_members = {m["username"] for m in memberships if m["group"] in privileged_groups}
    for user in users:
        user["privileged"] = user["privileged"] or user["username"] in privileged_members
        user.pop("dn", None)

    return {
        "domain": domain,
        "users": users,
        "groups": groups,
        "computers": computers,
        "memberships": memberships,
    }


# =====================================================================
# Collector
# =====================================================================


class LDAPCollector(BaseCollector):

    def __init__(self, settings=None, connection=None):
        self.settings = settings or get_ldap_settings()
        self._connection = connection

    def connect(self):
        if self._connection is not None:
            return self._connection

        if not is_configured(self.settings):
            raise LDAPCollectorError(
                "LDAP is not configured. Set LDAP_SERVER, LDAP_USER and LDAP_PASSWORD in .env."
            )

        import ldap3
        from ldap3.core import exceptions as ldap_errors

        s = self.settings
        server = ldap3.Server(
            s["server"], use_ssl=s["use_ssl"], get_info=ldap3.DSA, connect_timeout=s["timeout"]
        )
        authentication = ldap3.NTLM if s["auth"] == "NTLM" else ldap3.SIMPLE

        try:
            self._connection = ldap3.Connection(
                server,
                user=s["user"],
                password=s["password"],
                authentication=authentication,
                auto_bind=True,
                receive_timeout=s["timeout"] * 3,
                read_only=True,
            )
        except ldap_errors.LDAPSocketOpenError as error:
            raise LDAPCollectorError(
                f"Cannot reach {s['server']}. Check the IP address, that the DC VM is running, "
                "and that your laptop can ping it (VM network adapter)."
            ) from error
        except ldap_errors.LDAPBindError as error:
            text = str(error)
            if "strongerAuthRequired" in text:
                raise LDAPCollectorError(
                    "The DC requires LDAP signing. Use ldaps:// (the DC needs a certificate), "
                    "or in a lab set the GPO 'Domain controller: LDAP server signing requirements' to None."
                ) from error
            raise LDAPCollectorError(
                "Login rejected. Check LDAP_USER and LDAP_PASSWORD "
                "(NTLM needs the form DOMAIN\\username)."
            ) from error
        except ValueError as error:
            if "md4" in str(error).lower():
                raise LDAPCollectorError(
                    "NTLM needs MD4, which your Python lacks. Run: pip install pycryptodome"
                ) from error
            raise
        except ldap_errors.LDAPException as error:
            raise LDAPCollectorError(f"LDAP error: {error}") from error

        return self._connection

    def base_dn(self, connection):
        if self.settings.get("base_dn"):
            return self.settings["base_dn"]
        info = getattr(connection.server, "info", None)
        contexts = getattr(info, "other", {}).get("defaultNamingContext") if info else None
        if contexts:
            return contexts[0]
        raise LDAPCollectorError("Could not read the domain's base DN. Set LDAP_BASE_DN in .env.")

    def domain_info(self, connection, base_dn):
        info = getattr(connection.server, "info", None)
        other = getattr(info, "other", {}) if info else {}
        level = (other.get("domainFunctionality") or [None])[0]
        dc = (other.get("dnsHostName") or [None])[0]
        return {
            "name": dn_to_domain(base_dn),
            "domain_controller": dc,
            "functional_level": FUNCTIONAL_LEVELS.get(str(level), str(level) if level else None),
        }

    def search(self, connection, base_dn, search_filter, attributes):
        entries = connection.extend.standard.paged_search(
            search_base=base_dn,
            search_filter=search_filter,
            attributes=attributes,
            paged_size=500,
            generator=False,
        )
        return [
            dict(entry.get("attributes") or {})
            for entry in entries
            if entry.get("type") == "searchResEntry"
        ]

    def collect(self):
        connection = self.connect()
        try:
            base_dn = self.base_dn(connection)
            users = self.search(connection, base_dn, "(&(objectCategory=person)(objectClass=user))", USER_ATTRIBUTES)
            groups = self.search(connection, base_dn, "(objectClass=group)", GROUP_ATTRIBUTES)
            computers = self.search(connection, base_dn, "(objectClass=computer)", COMPUTER_ATTRIBUTES)
            return build_snapshot(
                users, groups, computers,
                domain=self.domain_info(connection, base_dn),
                stale_days=self.settings["stale_days"],
            )
        finally:
            if self._connection is not None and self._connection.bound:
                self._connection.unbind()
            self._connection = None

    def test_connection(self):
        connection = self.connect()
        try:
            base_dn = self.base_dn(connection)
            return {"ok": True, "base_dn": base_dn, **self.domain_info(connection, base_dn)}
        finally:
            connection.unbind()
            self._connection = None

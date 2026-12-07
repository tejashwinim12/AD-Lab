from sqlalchemy import Column, Integer, String, Boolean, Text, Float, UniqueConstraint
from backend.database import Base


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(100), nullable=False, unique=True)
    display_name = Column(String(150))
    email = Column(String(150))
    enabled = Column(Boolean, default=True)
    password_never_expires = Column(Boolean, default=False)
    privileged = Column(Boolean, default=False)
    last_logon = Column(String(100))


class Group(Base):
    __tablename__ = "groups"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(150), nullable=False, unique=True)
    description = Column(Text)
    privileged = Column(Boolean, default=False)
    member_count = Column(Integer, default=0)


class Computer(Base):
    __tablename__ = "computers"

    id = Column(Integer, primary_key=True, index=True)
    hostname = Column(String(150), nullable=False, unique=True)
    operating_system = Column(String(150))
    enabled = Column(Boolean, default=True)
    last_logon = Column(String(100))
    stale = Column(Boolean, default=False)

class Asset(Base):
    __tablename__ = "assets"

    id = Column(Integer, primary_key=True, index=True)
    hostname = Column(String(150), nullable=False, unique=True)
    operating_system = Column(String(150))
    platform = Column(String(50))
    distribution = Column(String(150))
    architecture = Column(String(50))
    ip_address = Column(String(100))
    status = Column(String(50), default="Active")
    last_seen = Column(String(100))
    firewall_status = Column(String(50), default="Unknown")
    latest_hotfix = Column(String(50))
    last_update_date = Column(String(100))
    security_score = Column(Integer, default=100)

class Finding(Base):
    __tablename__ = "findings"

    id = Column(Integer, primary_key=True, index=True)
    title = Column(String(200), nullable=False)
    severity = Column(String(50), nullable=False)
    category = Column(String(100))
    description = Column(Text)
    affected_object = Column(String(200))
    recommendation = Column(Text)

class AuthUser(Base):
    __tablename__ = "auth_users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(100), nullable=False, unique=True)
    password_hash = Column(String(255), nullable=False)
    role = Column(String(50), default="Admin")
    enabled = Column(Boolean, default=True)


class Membership(Base):
    """Direct user -> group membership."""
    __tablename__ = "memberships"
    __table_args__ = (UniqueConstraint("username", "group_name", name="uq_membership"),)

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(100), nullable=False, index=True)
    group_name = Column(String(150), nullable=False, index=True)


class DirectoryInfo(Base):
    """Where the directory data came from (one row)."""
    __tablename__ = "directory_info"

    id = Column(Integer, primary_key=True)
    domain_name = Column(String(150))
    domain_controller = Column(String(150))
    functional_level = Column(String(100))
    source = Column(String(20))          # "sample" or "ldap"
    synced_at = Column(String(40))


class AIReport(Base):
    __tablename__ = "ai_reports"

    id = Column(Integer, primary_key=True, index=True)
    created_at = Column(String(40), nullable=False)
    model = Column(String(100))
    status = Column(String(30))
    duration_seconds = Column(Float)
    payload_json = Column(Text, nullable=False)
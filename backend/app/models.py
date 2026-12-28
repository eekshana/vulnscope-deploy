from datetime import datetime, timezone
from sqlalchemy import String, Integer, Float, DateTime, ForeignKey, Text, Boolean, JSON
from sqlalchemy.orm import Mapped, mapped_column, relationship
from .database import Base
def now(): return datetime.now(timezone.utc)
class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(primary_key=True)
    email: Mapped[str] = mapped_column(String(255), unique=True, index=True)
    name: Mapped[str] = mapped_column(String(120))
    password_hash: Mapped[str] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(30), default="Analyst")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
class Application(Base):
    __tablename__ = "applications"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(120), unique=True, index=True)
    description: Mapped[str] = mapped_column(Text, default="")
    repository_url: Mapped[str] = mapped_column(String(500), default="")
    owner: Mapped[str] = mapped_column(String(120), default="")
    technology: Mapped[str] = mapped_column(String(250), default="")
    criticality: Mapped[int] = mapped_column(Integer, default=70)
    exposure: Mapped[int] = mapped_column(Integer, default=50)
    environment: Mapped[str] = mapped_column(String(30), default="Production")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
class Finding(Base):
    __tablename__ = "findings"
    id: Mapped[int] = mapped_column(primary_key=True)
    key: Mapped[str] = mapped_column(String(80), unique=True, index=True)
    title: Mapped[str] = mapped_column(String(300))
    description: Mapped[str] = mapped_column(Text, default="")
    application_id: Mapped[int] = mapped_column(ForeignKey("applications.id", ondelete="CASCADE"), index=True)
    cve: Mapped[str] = mapped_column(String(40), default="")
    package: Mapped[str] = mapped_column(String(200), default="")
    installed_version: Mapped[str] = mapped_column(String(80), default="")
    fixed_version: Mapped[str] = mapped_column(String(80), default="")
    cvss: Mapped[float] = mapped_column(Float, default=0)
    exploit_score: Mapped[float] = mapped_column(Float, default=0)
    source: Mapped[str] = mapped_column(String(80), default="Manual")
    status: Mapped[str] = mapped_column(String(30), default="Open")
    assignee: Mapped[str] = mapped_column(String(120), default="")
    discovered_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    due_date: Mapped[str] = mapped_column(String(20), default="")
    application: Mapped[Application] = relationship()
class AuditLog(Base):
    __tablename__ = "audit_logs"
    id: Mapped[int] = mapped_column(primary_key=True)
    user_email: Mapped[str] = mapped_column(String(255))
    action: Mapped[str] = mapped_column(String(100), index=True)
    entity: Mapped[str] = mapped_column(String(100), default="")
    detail: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)

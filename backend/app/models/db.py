"""SQLite 数据表模型。"""
from datetime import datetime, timezone
from typing import Optional

from sqlmodel import Field, SQLModel


def now_utc() -> datetime:
    return datetime.now(timezone.utc)


class Skill(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    name: str
    description: str = ""
    source_url: str = ""
    commit_sha: str = ""
    content_hash: str = ""
    skill_md_hash: str = ""
    file_hashes_json: str = "{}"
    content_changed: bool = False
    local_path: str
    risk_level: str = "unknown"
    status: str = "active"  # active / draft / approved
    audit_json: str = "{}"
    created_at: datetime = Field(default_factory=now_utc)
    updated_at: datetime = Field(default_factory=now_utc)


class Installation(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    skill_id: int = Field(index=True)
    provider: str
    scope: str
    path: str
    installed_at: datetime = Field(default_factory=now_utc)

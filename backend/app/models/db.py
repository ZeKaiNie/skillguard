"""SQLite 数据表模型。"""
from datetime import datetime, timezone
from typing import Optional

from sqlmodel import Field, SQLModel


def now_utc() -> datetime:
    return datetime.now(timezone.utc)


class Skill(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    parent_skill_id: Optional[int] = Field(default=None, index=True)
    import_group_id: str = ""
    relative_path: str = ""
    depth: int = 0
    legacy_flattened: bool = False
    name: str
    description: str = ""
    source_url: str = ""
    commit_sha: str = ""
    content_hash: str = ""
    skill_md_hash: str = ""
    file_hashes_json: str = "{}"
    node_content_hash: str = ""
    node_skill_md_hash: str = ""
    node_file_hashes_json: str = "{}"
    tree_content_hash: str = ""
    tree_file_hashes_json: str = "{}"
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
    group_id: Optional[int] = Field(default=None, index=True)
    inherited: bool = False
    provider: str
    scope: str
    path: str
    installed_at: datetime = Field(default_factory=now_utc)


class InstallationGroup(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    root_skill_id: int = Field(index=True)
    provider: str
    scope: str
    target_root: str
    installed_at: datetime = Field(default_factory=now_utc)


class FindingBaseline(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    skill_id: int = Field(index=True)
    finding_fingerprint: str = Field(index=True)
    content_hash: str
    content_fingerprint_json: str = "{}"
    category: str = ""
    severity: str = ""
    message: str = ""
    file_path: str = ""
    evidence: str = ""
    approved_at: datetime = Field(default_factory=now_utc)
    revoked_at: Optional[datetime] = None

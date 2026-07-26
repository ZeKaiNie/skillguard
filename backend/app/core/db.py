"""SQLite 数据库初始化与会话。"""
from pathlib import Path

from sqlmodel import Session, SQLModel, create_engine

from ..models import db as _models  # noqa: F401

DB_PATH = Path.home() / ".skillguard" / "skillguard.db"
DB_PATH.parent.mkdir(parents=True, exist_ok=True)
engine = create_engine(f"sqlite:///{DB_PATH}", connect_args={"check_same_thread": False})


def init_db() -> None:
    SQLModel.metadata.create_all(engine)
    # SQLite 的 create_all 不会给已有数据库增加新列，启动时做轻量兼容迁移。
    with engine.connect() as connection:
        columns = {
            row[1]
            for row in connection.exec_driver_sql("PRAGMA table_info(skill)").fetchall()
        }
        added_tree_columns = False
        for name, definition in (
            ("parent_skill_id", "INTEGER"),
            ("import_group_id", "TEXT DEFAULT ''"),
            ("relative_path", "TEXT DEFAULT ''"),
            ("depth", "INTEGER DEFAULT 0"),
            ("legacy_flattened", "BOOLEAN DEFAULT 0"),
            ("skill_md_hash", "TEXT DEFAULT ''"),
            ("file_hashes_json", "TEXT DEFAULT '{}'"),
            ("content_changed", "BOOLEAN DEFAULT 0"),
            ("node_content_hash", "TEXT DEFAULT ''"),
            ("node_skill_md_hash", "TEXT DEFAULT ''"),
            ("node_file_hashes_json", "TEXT DEFAULT '{}'"),
            ("tree_content_hash", "TEXT DEFAULT ''"),
            ("tree_file_hashes_json", "TEXT DEFAULT '{}'"),
        ):
            if name not in columns:
                connection.exec_driver_sql(f"ALTER TABLE skill ADD COLUMN {name} {definition}")
                if name in {
                    "parent_skill_id",
                    "import_group_id",
                    "relative_path",
                    "depth",
                    "legacy_flattened",
                    "node_content_hash",
                    "node_skill_md_hash",
                    "node_file_hashes_json",
                    "tree_content_hash",
                    "tree_file_hashes_json",
                }:
                    added_tree_columns = True
        if added_tree_columns:
            # 迁移前的记录没有导入批次和树关系，明确标记为 legacy，
            # 不根据名称或路径猜测父子关系。
            connection.exec_driver_sql(
                "UPDATE skill SET legacy_flattened = 1 WHERE COALESCE(legacy_flattened, 0) = 0"
            )
        connection.commit()
        installation_columns = {
            row[1]
            for row in connection.exec_driver_sql("PRAGMA table_info(installation)").fetchall()
        }
        for name, definition in (
            ("group_id", "INTEGER"),
            ("inherited", "BOOLEAN DEFAULT 0"),
        ):
            if name not in installation_columns:
                connection.exec_driver_sql(
                    f"ALTER TABLE installation ADD COLUMN {name} {definition}"
                )
        connection.commit()


def get_session():
    with Session(engine) as session:
        yield session


# 确保直接使用 SQLModel Session 的桌面/测试入口也能完成轻量迁移；
# FastAPI lifespan 会再次调用 init_db，操作保持幂等。
init_db()

"""SQLite 数据库初始化与会话。"""
from pathlib import Path

from sqlmodel import Session, SQLModel, create_engine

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
        for name, definition in (
            ("skill_md_hash", "TEXT DEFAULT ''"),
            ("file_hashes_json", "TEXT DEFAULT '{}'"),
            ("content_changed", "BOOLEAN DEFAULT 0"),
        ):
            if name not in columns:
                connection.exec_driver_sql(f"ALTER TABLE skill ADD COLUMN {name} {definition}")
        connection.commit()


def get_session():
    with Session(engine) as session:
        yield session

"""SkillGuard 配置：所有设置保存在用户目录，不写入项目数据库。"""
import json
from pathlib import Path

from pydantic import BaseModel

CONFIG_DIR = Path.home() / ".skillguard"
LIBRARY_DIR = CONFIG_DIR / "library"
CONFIG_FILE = CONFIG_DIR / "config.json"


class LLMSettings(BaseModel):
    base_url: str = "https://api.deepseek.com/v1"
    api_key: str = ""
    model: str = "deepseek-v4-pro"
    judge_consensus: int = 2


def load_settings() -> LLMSettings:
    """读取本地配置；文件不存在时返回安全的默认值。"""
    if not CONFIG_FILE.exists():
        return LLMSettings()
    try:
        return LLMSettings.model_validate(json.loads(CONFIG_FILE.read_text()))
    except (OSError, ValueError):
        return LLMSettings()


def save_settings(settings: LLMSettings) -> LLMSettings:
    """保存配置并限制权限，避免 API key 被同机其他用户读取。"""
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    CONFIG_FILE.write_text(json.dumps(settings.model_dump(), indent=2))
    CONFIG_FILE.chmod(0o600)
    return settings


def ensure_library() -> Path:
    LIBRARY_DIR.mkdir(parents=True, exist_ok=True)
    return LIBRARY_DIR

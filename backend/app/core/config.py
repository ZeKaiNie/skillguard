"""SkillGuard 配置：所有设置保存在用户目录，不写入项目数据库。"""
import json
import logging
from pathlib import Path

from pydantic import BaseModel, ValidationError

CONFIG_DIR = Path.home() / ".skillguard"
LIBRARY_DIR = CONFIG_DIR / "library"
CONFIG_FILE = CONFIG_DIR / "config.json"
logger = logging.getLogger(__name__)


class LLMSettings(BaseModel):
    base_url: str = "https://api.deepseek.com"
    api_key: str = ""
    model: str = "deepseek-v4-pro"
    judge_base_url: str = ""
    judge_api_key: str = ""
    judge_model: str = ""
    judge_consensus: int = 2
    enable_thinking: bool | None = None

    def for_judge(self) -> "LLMSettings":
        """返回行为裁判配置；未单独配置时沿用审计模型配置。"""
        return self.model_copy(
            update={
                "base_url": self.judge_base_url or self.base_url,
                "api_key": self.judge_api_key or self.api_key,
                "model": self.judge_model or self.model,
            }
        )


def load_settings() -> LLMSettings:
    """读取本地配置；失败时返回安全默认值并记录原因。"""
    try:
        exists = CONFIG_FILE.exists()
    except PermissionError:
        logger.exception("无权限检查 LLM 配置文件: %s", CONFIG_FILE)
        return LLMSettings()
    except OSError:
        logger.exception("读取 LLM 配置文件状态失败: %s", CONFIG_FILE)
        return LLMSettings()
    if not exists:
        logger.info("LLM 配置文件不存在，使用默认设置: %s", CONFIG_FILE)
        return LLMSettings()
    try:
        return LLMSettings.model_validate(json.loads(CONFIG_FILE.read_text()))
    except PermissionError:
        logger.exception("无权限读取 LLM 配置文件: %s", CONFIG_FILE)
    except json.JSONDecodeError:
        logger.exception("LLM 配置文件不是有效 JSON: %s", CONFIG_FILE)
    except ValidationError:
        logger.exception("LLM 配置文件格式不符合要求: %s", CONFIG_FILE)
    except OSError:
        logger.exception("读取 LLM 配置文件失败: %s", CONFIG_FILE)
    except ValueError:
        logger.exception("LLM 配置文件值无效: %s", CONFIG_FILE)
    return LLMSettings()


def log_settings_diagnostic() -> None:
    """记录配置位置和是否配置 key，不记录 key 内容。"""
    settings = load_settings()
    logger.info(
        "LLM 配置诊断: path=%s, configured=%s",
        CONFIG_FILE,
        bool(settings.api_key),
    )


def save_settings(settings: LLMSettings) -> LLMSettings:
    """保存配置并限制权限，避免 API key 被同机其他用户读取。"""
    try:
        CONFIG_DIR.mkdir(parents=True, exist_ok=True)
        CONFIG_FILE.write_text(json.dumps(settings.model_dump(), indent=2))
        CONFIG_FILE.chmod(0o600)
    except PermissionError:
        logger.exception("无权限写入 LLM 配置文件: %s", CONFIG_FILE)
        raise
    except OSError:
        logger.exception("写入 LLM 配置文件失败: %s", CONFIG_FILE)
        raise
    return settings


def ensure_library() -> Path:
    LIBRARY_DIR.mkdir(parents=True, exist_ok=True)
    return LIBRARY_DIR

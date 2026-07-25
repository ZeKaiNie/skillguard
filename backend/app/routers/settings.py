"""LLM 设置 API，返回时永远不回显完整 key。"""
from fastapi import APIRouter

from ..core.config import LLMSettings, load_settings, save_settings

router = APIRouter(prefix="/api/settings", tags=["settings"])


def masked(value: str) -> str:
    return (value[:4] + "..." + value[-4:]) if len(value) > 8 else ("***" if value else "")


@router.get("")
def get_settings():
    value = load_settings()
    return {
        "base_url": value.base_url,
        "model": value.model,
        "api_key": masked(value.api_key),
        "judge_consensus": value.judge_consensus,
    }


@router.put("")
def put_settings(body: LLMSettings):
    current = load_settings()
    if "judge_consensus" not in body.model_fields_set:
        body.judge_consensus = current.judge_consensus
    # api_key 为空或仍是打码值时，表示用户没有修改密钥，保留原值。
    if not body.api_key or "..." in body.api_key or body.api_key == "***":
        body.api_key = current.api_key
    saved = save_settings(body)
    return {
        "base_url": saved.base_url,
        "model": saved.model,
        "api_key": masked(saved.api_key),
        "judge_consensus": saved.judge_consensus,
    }

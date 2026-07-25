"""LLM 设置 API，返回时永远不回显完整 key。"""
import logging

import httpx
from fastapi import APIRouter
from pydantic import BaseModel

from ..core.config import LLMSettings, load_settings, save_settings
from ..services.llm import test_connection

router = APIRouter(prefix="/api/settings", tags=["settings"])
logger = logging.getLogger(__name__)


def masked(value: str) -> str:
    return (value[:4] + "..." + value[-4:]) if len(value) > 8 else ("***" if value else "")


class SettingsUpdate(BaseModel):
    base_url: str
    model: str
    judge_consensus: int | None = None
    api_key: str | None = None


class ConnectionTestResponse(BaseModel):
    ok: bool
    message: str
    error_type: str | None = None
    http_status: int | None = None


def _http_error_message(response: httpx.Response, api_key: str) -> str:
    message = ""
    try:
        payload = response.json()
        error = payload.get("error", payload) if isinstance(payload, dict) else {}
        if isinstance(error, dict):
            message = str(error.get("message", ""))
    except ValueError:
        pass
    if api_key and api_key in message:
        message = message.replace(api_key, "[redacted]")
    suffix = f": {message[:240]}" if message else ""
    return f"LLM 返回 HTTP {response.status_code}{suffix}"


def _settings_from_update(body: SettingsUpdate) -> LLMSettings:
    current = load_settings()
    api_key = body.api_key
    if api_key is None or api_key == "***" or api_key == masked(current.api_key):
        api_key = current.api_key
    judge_consensus = (
        current.judge_consensus if body.judge_consensus is None else body.judge_consensus
    )
    return LLMSettings(
        base_url=body.base_url,
        model=body.model,
        api_key=api_key,
        judge_consensus=judge_consensus,
    )


@router.get("")
def get_settings():
    value = load_settings()
    return {
        "base_url": value.base_url,
        "model": value.model,
        "api_key": masked(value.api_key),
        "api_key_configured": bool(value.api_key),
        "judge_consensus": value.judge_consensus,
    }


@router.put("")
def put_settings(body: SettingsUpdate):
    save_settings(_settings_from_update(body))
    saved = load_settings()
    return {
        "base_url": saved.base_url,
        "model": saved.model,
        "api_key": masked(saved.api_key),
        "api_key_configured": bool(saved.api_key),
        "judge_consensus": saved.judge_consensus,
    }


@router.post("/test-connection", response_model=ConnectionTestResponse)
async def test_llm_connection(body: SettingsUpdate) -> ConnectionTestResponse:
    settings = _settings_from_update(body)
    if not settings.api_key:
        return ConnectionTestResponse(
            ok=False,
            error_type="configuration",
            message="未配置 LLM API key",
        )
    try:
        await test_connection(settings)
    except httpx.TimeoutException:
        return ConnectionTestResponse(
            ok=False,
            error_type="timeout",
            message="LLM 请求超时",
        )
    except httpx.HTTPStatusError as exc:
        return ConnectionTestResponse(
            ok=False,
            error_type="http",
            http_status=exc.response.status_code,
            message=_http_error_message(exc.response, settings.api_key),
        )
    except httpx.ConnectError:
        return ConnectionTestResponse(
            ok=False,
            error_type="connection",
            message="无法连接 LLM 服务，请检查 URL、DNS 和网络",
        )
    except (httpx.RequestError, ValueError) as exc:
        return ConnectionTestResponse(
            ok=False,
            error_type="request",
            message=f"LLM 请求失败: {type(exc).__name__}",
        )
    except Exception:
        logger.exception("LLM 连接测试失败")
        return ConnectionTestResponse(
            ok=False,
            error_type="unknown",
            message="LLM 连接测试失败，请查看 sidecar.log",
        )
    return ConnectionTestResponse(ok=True, message="LLM 连接成功")

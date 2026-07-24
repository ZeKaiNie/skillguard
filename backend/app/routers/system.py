"""系统运行状态 API。"""
from fastapi import APIRouter

from ..audit.dynamic.sandbox import is_docker_available
from ..core.config import load_settings

router = APIRouter(prefix="/api/system", tags=["system"])


@router.get("/status")
def system_status() -> dict[str, bool]:
    """返回桌面端需要展示的本地依赖状态。"""
    return {
        "docker_available": is_docker_available(),
        "llm_configured": bool(load_settings().api_key),
    }

"""Agent provider 目录发现 API。"""
from fastapi import APIRouter

from ..services.providers import discover_providers

router = APIRouter(prefix="/api/providers", tags=["providers"])


@router.get("")
def get_providers():
    return discover_providers()

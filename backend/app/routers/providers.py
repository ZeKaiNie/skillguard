"""Agent provider 目录发现 API。"""
import os
from pathlib import Path

from fastapi import APIRouter, Depends
from sqlmodel import Session, select

from ..core.db import get_session
from ..models.db import Installation
from ..services.providers import discover_providers

router = APIRouter(prefix="/api/providers", tags=["providers"])


@router.get("")
def get_providers(session: Session = Depends(get_session)):
    installations = session.exec(select(Installation)).all()
    installations_by_provider: dict[str, list[Installation]] = {}
    for installation in installations:
        installations_by_provider.setdefault(installation.provider, []).append(installation)

    def path_identity(path: str) -> str:
        try:
            return os.path.normcase(str(Path(path).expanduser().resolve(strict=False)))
        except OSError:
            return os.path.normcase(path)

    providers = discover_providers()
    for provider in providers:
        provider_installations = installations_by_provider.get(provider["provider"], [])
        installed_by_path = {
            path_identity(item.path): item
            for item in provider_installations
        }
        for node in provider["discovery_nodes"]:
            installation = installed_by_path.get(path_identity(node["path"]))
            node["installed"] = installation is not None
            node["skill_id"] = installation.skill_id if installation else None
            node["state"] = (
                "installed"
                if installation
                else "unmanaged"
            )
    return providers

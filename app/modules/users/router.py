"""Administrative user and access-decision endpoints."""

from __future__ import annotations

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends

from app.core.config import Settings, get_settings
from app.core.container import get_user_admin_service as build_user_admin_service
from app.core.dependencies import ActiveUserDep
from app.modules.users.schemas import (
    AccessDecisionRecord,
    DashboardModuleRecord,
    AdminRoleRecord,
    AdminUserRecord,
    SetUserRolesRequest,
    SetRoleModulesRequest,
    SetUserModulesRequest,
)
from app.modules.users.service import UserAdminService

router = APIRouter(prefix="/admin", tags=["admin"])


def get_user_admin_service(
    settings: Annotated[Settings, Depends(get_settings)],
) -> UserAdminService:
    return build_user_admin_service(settings)


UserAdminServiceDep = Annotated[UserAdminService, Depends(get_user_admin_service)]


@router.get("/users", response_model=list[AdminUserRecord])
async def list_users(
    current_user: ActiveUserDep,
    service: UserAdminServiceDep,
) -> list[AdminUserRecord]:
    return service.list_users(current_user)


@router.get("/access-decisions", response_model=list[AccessDecisionRecord])
async def list_access_decisions(
    current_user: ActiveUserDep,
    service: UserAdminServiceDep,
) -> list[AccessDecisionRecord]:
    return service.list_access_decisions(current_user)


@router.get("/roles", response_model=list[AdminRoleRecord])
async def list_roles(
    current_user: ActiveUserDep,
    service: UserAdminServiceDep,
) -> list[AdminRoleRecord]:
    return service.list_roles(current_user)


@router.get("/modules", response_model=list[DashboardModuleRecord])
async def list_dashboard_modules(
    current_user: ActiveUserDep,
    service: UserAdminServiceDep,
) -> list[DashboardModuleRecord]:
    return service.list_dashboard_modules(current_user)


@router.put("/roles/{role_name}/modules", response_model=dict[str, str])
async def set_role_modules(
    role_name: str,
    payload: SetRoleModulesRequest,
    current_user: ActiveUserDep,
    service: UserAdminServiceDep,
) -> dict[str, str]:
    service.set_role_modules(current_user, role_name, payload)
    return {"message": "Permisos de módulos actualizados correctamente."}


@router.put("/users/{user_id}/roles", response_model=dict[str, str])
async def set_user_roles(
    user_id: UUID,
    payload: SetUserRolesRequest,
    current_user: ActiveUserDep,
    service: UserAdminServiceDep,
) -> dict[str, str]:
    service.set_user_roles(current_user, str(user_id), payload)
    return {"message": "Permisos actualizados correctamente."}


@router.put("/users/{user_id}/modules", response_model=dict[str, str])
async def set_user_modules(
    user_id: UUID,
    payload: SetUserModulesRequest,
    current_user: ActiveUserDep,
    service: UserAdminServiceDep,
) -> dict[str, str]:
    service.set_user_modules(current_user, str(user_id), payload)
    return {"message": "Permisos personalizados actualizados correctamente."}

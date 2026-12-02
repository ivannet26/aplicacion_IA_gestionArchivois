"""Endpoints de autenticación e identidad de usuario (Fase 2).

- ``GET /auth/me``             Devuelve el perfil y estado real en DB (permite ``pending_approval`` y ``active``;
                               rechaza ``suspended`` y ``rejected`` con 403).
- ``GET /auth/verify-active``  Verifica que el usuario tenga ``status == 'active'`` para acceder a módulos operativos.
"""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends

from app.core.dependencies import ActiveUserDep, CurrentUserDep, get_auth_service
from app.modules.auth.schemas.loginSchemas import (
    ActiveSessionResponse,
    CurrentUserResponse,
    ProfileAvatarUpdateRequest,
)
from app.modules.auth.service import AuthService

router = APIRouter(prefix="/auth", tags=["auth"])


@router.get(
    "/me",
    response_model=CurrentUserResponse,
    summary="Obtener perfil y estado actual del usuario autenticado",
)
async def get_me(current_user: CurrentUserDep) -> CurrentUserResponse:
    return current_user


@router.patch(
    "/me/avatar",
    response_model=CurrentUserResponse,
    summary="Guardar o quitar la imagen del perfil autenticado",
)
async def update_my_avatar(
    body: ProfileAvatarUpdateRequest,
    current_user: CurrentUserDep,
    service: Annotated[AuthService, Depends(get_auth_service)],
) -> CurrentUserResponse:
    return service.update_current_user_avatar(current_user, body.avatar_url)


@router.get(
    "/verify-active",
    response_model=ActiveSessionResponse,
    summary="Verificar que el usuario esté aprobado y activo en GM",
)
async def verify_active_session(active_user: ActiveUserDep) -> ActiveSessionResponse:
    return ActiveSessionResponse(authenticated=True, user=active_user)


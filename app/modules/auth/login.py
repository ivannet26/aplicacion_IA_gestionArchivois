"""Endpoints de autenticación e identidad de usuario (Fase 2).

- ``GET /auth/me``             Devuelve el perfil y estado real en DB (permite ``pending_approval`` y ``active``;
                               rechaza ``suspended`` y ``rejected`` con 403).
- ``GET /auth/verify-active``  Verifica que el usuario tenga ``status == 'active'`` para acceder a módulos operativos.
"""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, status

from app.core.config import Settings, get_settings
from app.core.dependencies import ActiveUserDep, CurrentUserDep, get_auth_service
from app.core.exceptions import AppError
from app.modules.auth.schemas.loginSchemas import (
    ActiveSessionResponse,
    AuthSessionResponse,
    CurrentUserResponse,
    LoginRequest,
    LogoutRequest,
    ProfileAvatarUpdateRequest,
    RecoverPasswordRequest,
    RefreshTokenRequest,
    RegisterRequest,
)
from app.modules.auth.service import AuthService

router = APIRouter(prefix="/auth", tags=["auth"])


@router.post(
    "/register",
    response_model=AuthSessionResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Registrar una nueva cuenta corporativa en autenticación local",
)
async def register(
    body: RegisterRequest,
    service: Annotated[AuthService, Depends(get_auth_service)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> AuthSessionResponse:
    return service.register_local_user(body, settings=settings)


@router.post(
    "/login",
    response_model=AuthSessionResponse,
    summary="Iniciar sesión con correo y contraseña en autenticación local",
)
async def login(
    body: LoginRequest,
    service: Annotated[AuthService, Depends(get_auth_service)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> AuthSessionResponse:
    return service.login_local_user(body, settings=settings)


@router.post(
    "/refresh",
    response_model=AuthSessionResponse,
    summary="Renovar access token usando refresh token activo",
)
async def refresh_session(
    body: RefreshTokenRequest,
    service: Annotated[AuthService, Depends(get_auth_service)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> AuthSessionResponse:
    return service.refresh_local_session(body.refresh_token, settings=settings)


@router.post(
    "/logout",
    summary="Cerrar sesión revocando el refresh token activo",
)
async def logout(
    body: LogoutRequest,
    service: Annotated[AuthService, Depends(get_auth_service)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> dict[str, bool]:
    service.logout_local_session(body.refresh_token, settings=settings)
    return {"revoked": True}


@router.post(
    "/recover",
    summary="Recuperación de contraseña administrada localmente",
)
async def recover_password(_body: RecoverPasswordRequest) -> None:
    raise AppError(
        "El restablecimiento automático por correo no está configurado en modo SQL local. "
        "Solicita al administrador de GM Ingenieros el cambio de contraseña.",
        code="password_recovery_admin_managed",
        status_code=status.HTTP_501_NOT_IMPLEMENTED,
    )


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


"""Dependencias transversales de autenticación y autorización para FastAPI."""

from __future__ import annotations

from typing import Annotated

from fastapi import Depends
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.core.config import Settings, get_settings
from app.core.container import get_auth_repository as build_auth_repository
from app.core.exceptions import UnauthorizedError
from app.core.security import TokenVerifierPort, VerifiedTokenClaims, get_jwt_verifier
from app.modules.auth.ports import AuthRepositoryPort
from app.modules.auth.schemas.loginSchemas import CurrentUserResponse
from app.modules.auth.service import AuthService

_bearer_scheme = HTTPBearer(auto_error=False)


def get_auth_repository(
    settings: Annotated[Settings, Depends(get_settings)],
) -> AuthRepositoryPort:
    return build_auth_repository(settings)


def get_auth_service(
    repo: Annotated[AuthRepositoryPort, Depends(get_auth_repository)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> AuthService:
    return AuthService(repo, settings=settings)


async def get_verified_claims(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer_scheme)],
    verifier: Annotated[TokenVerifierPort, Depends(get_jwt_verifier)],
) -> VerifiedTokenClaims:
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise UnauthorizedError(
            "Se requiere un token Bearer de sesión en la cabecera Authorization",
            code="missing_token",
        )
    return await verifier.verify_access_token(credentials.credentials)


async def get_current_user(
    claims: Annotated[VerifiedTokenClaims, Depends(get_verified_claims)],
    service: Annotated[AuthService, Depends(get_auth_service)],
) -> CurrentUserResponse:
    """Devuelve el usuario autenticado (activo o pendiente); bloquea suspendidos/rechazados."""
    return service.resolve_current_user(claims, require_active=False)


async def get_active_user(
    claims: Annotated[VerifiedTokenClaims, Depends(get_verified_claims)],
    service: Annotated[AuthService, Depends(get_auth_service)],
) -> CurrentUserResponse:
    """Exige además que el perfil tenga ``status == 'active'`` en la base de datos."""
    return service.resolve_current_user(claims, require_active=True)


CurrentUserDep = Annotated[CurrentUserResponse, Depends(get_current_user)]
ActiveUserDep = Annotated[CurrentUserResponse, Depends(get_active_user)]

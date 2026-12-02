"""Lógica de negocio de autenticación y estado de perfil (Fase 2).

Reglas de seguridad (Guía Maestra §2.3 y §7.1):
- El estado del perfil y los roles se obtienen SIEMPRE de PostgreSQL
  (``public.profiles`` y ``public.user_roles``), nunca de ``user_metadata``.
- Usuarios con ``status == 'suspended'`` o ``status == 'rejected'`` quedan
  bloqueados inmediatamente aunque conserven un JWT válido.
- Usuarios con ``status == 'pending_approval'`` pueden consultar su propio
  estado (``GET /auth/me``) y enviar solicitud de ingreso (Fase 3), pero no
  pueden acceder a módulos operativos (que exigen ``require_active_user``).
"""

from __future__ import annotations

from app.core.exceptions import ForbiddenError, NotFoundError, ServiceUnavailableError
from app.core.security import VerifiedTokenClaims
from app.modules.auth.ports import AuthRepositoryPort
from app.modules.auth.schemas.loginSchemas import CurrentUserResponse, ProfileStatus

_PLACEHOLDER_NAMES = {"", "usuario sin nombre"}


class AuthService:
    def __init__(self, repository: AuthRepositoryPort | None = None) -> None:
        if repository is None:
            from app.core.container import get_auth_repository

            repository = get_auth_repository()
        self._repo: AuthRepositoryPort = repository

    def update_current_user_avatar(
        self, current_user: CurrentUserResponse, avatar_url: str | None
    ) -> CurrentUserResponse:
        updated = self._repo.update_profile_avatar(current_user.id, avatar_url)
        if updated is None:
            raise ServiceUnavailableError(
                "No se pudo actualizar la imagen del perfil.",
                code="profile_avatar_update_failed",
            )
        return current_user.model_copy(update={"avatar_url": updated.get("avatar_url")})

    def resolve_current_user(
        self,
        claims: VerifiedTokenClaims,
        *,
        require_active: bool = False,
    ) -> CurrentUserResponse:
        profile = self._repo.get_profile_by_id(claims.user_id)
        if profile is None:
            raise NotFoundError(
                "No existe un perfil registrado para esta cuenta en GM Ingenieros.",
                code="profile_not_found",
            )

        # Si el trigger creó el perfil con 'Usuario sin nombre' (caso Google OAuth
        # cuando solo envía user_metadata.name), sincronizamos el nombre real.
        current_name = str(profile.get("full_name") or "").strip()
        if current_name.lower() in _PLACEHOLDER_NAMES and claims.full_name_hint:
            updated = self._repo.update_profile_full_name(claims.user_id, claims.full_name_hint)
            if updated is not None:
                profile = updated

        raw_status = str(profile.get("status") or "")
        try:
            status_enum = ProfileStatus(raw_status)
        except ValueError:
            raise ForbiddenError(
                "El estado del perfil de usuario no es válido.",
                code="invalid_profile_status",
            ) from None

        if status_enum is ProfileStatus.SUSPENDED:
            raise ForbiddenError(
                "Tu cuenta ha sido suspendida. Contacta al administrador de GM Ingenieros.",
                code="account_suspended",
            )

        if status_enum is ProfileStatus.REJECTED:
            raise ForbiddenError(
                "Tu solicitud de ingreso a GM Ingenieros fue rechazada.",
                code="account_rejected",
            )

        if require_active and status_enum is not ProfileStatus.ACTIVE:
            raise ForbiddenError(
                "Tu cuenta aún está pendiente de aprobación por un administrador.",
                code="account_pending_approval",
            )

        roles = self._repo.get_user_role_names(claims.user_id)
        modules = self._repo.get_user_module_keys(claims.user_id, roles)

        return CurrentUserResponse(
            id=claims.user_id,
            email=claims.email,
            full_name=str(profile.get("full_name") or "Usuario"),
            avatar_url=profile.get("avatar_url"),
            status=status_enum,
            roles=roles,
            modules=modules,
            approved_by=profile.get("approved_by"),
            approved_at=profile.get("approved_at"),
            created_at=profile["created_at"],
            updated_at=profile["updated_at"],
        )

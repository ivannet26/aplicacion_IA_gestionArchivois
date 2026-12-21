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

from datetime import timedelta
from uuid import UUID

from app.core.config import Settings, get_settings
from app.core.exceptions import (
    ForbiddenError,
    NotFoundError,
    ServiceUnavailableError,
    UnauthorizedError,
)
from app.core.security import (
    LocalJwtTokenVerifier,
    VerifiedTokenClaims,
    generate_refresh_token,
    hash_password,
    hash_refresh_token,
    verify_password,
)
from app.db.models import utc_now
from app.modules.auth.ports import AuthRepositoryPort
from app.modules.auth.schemas.loginSchemas import (
    AuthSessionResponse,
    AuthTokenUser,
    CurrentUserResponse,
    LoginRequest,
    ProfileStatus,
    RegisterRequest,
)
from app.modules.auth.sql_repository import SqlAuthRepository

_PLACEHOLDER_NAMES = {"", "usuario sin nombre"}


class AuthService:
    def __init__(
        self,
        repository: AuthRepositoryPort | None = None,
        *,
        settings: Settings | None = None,
    ) -> None:
        if repository is None:
            from app.core.container import get_auth_repository

            repository = get_auth_repository(settings)
        self._repo: AuthRepositoryPort = repository
        self._settings = settings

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

    def _require_local_auth_context(
        self, settings: Settings | None = None
    ) -> tuple[SqlAuthRepository, LocalJwtTokenVerifier, Settings]:
        cfg = settings or self._settings or get_settings()
        if cfg.auth_provider != "local":
            raise ServiceUnavailableError(
                "Los endpoints de autenticación local solo están habilitados con AUTH_PROVIDER=local.",
                code="local_auth_disabled",
            )
        if not isinstance(self._repo, SqlAuthRepository):
            raise ServiceUnavailableError(
                "La autenticación local requiere DB_PROVIDER=sql con SqlAuthRepository.",
                code="sql_repository_required",
            )
        return self._repo, LocalJwtTokenVerifier(cfg), cfg

    def _issue_local_session(
        self,
        repo: SqlAuthRepository,
        verifier: LocalJwtTokenVerifier,
        cfg: Settings,
        *,
        user_id: UUID,
        email: str,
        full_name: str,
        profile_response: CurrentUserResponse,
    ) -> AuthSessionResponse:
        access_token, expires_at = verifier.create_access_token(
            user_id=user_id,
            email=email,
            full_name=full_name,
        )
        raw_refresh = generate_refresh_token()
        refresh_hash = hash_refresh_token(raw_refresh)
        refresh_ttl = timedelta(days=max(1, int(cfg.jwt_refresh_token_days)))
        repo.store_refresh_token(
            user_id=str(user_id),
            token_hash=refresh_hash,
            expires_at=utc_now() + refresh_ttl,
        )
        return AuthSessionResponse(
            access_token=access_token,
            refresh_token=raw_refresh,
            expires_at=expires_at,
            user=AuthTokenUser(id=user_id, email=email),
            profile=profile_response,
        )

    def register_local_user(
        self,
        payload: RegisterRequest,
        *,
        settings: Settings | None = None,
    ) -> AuthSessionResponse:
        repo, verifier, cfg = self._require_local_auth_context(settings)
        created = repo.create_user_with_profile(
            email=payload.email,
            password_hash=hash_password(payload.password),
            full_name=payload.full_name,
            status=ProfileStatus.PENDING_APPROVAL.value,
        )
        user_row = created["user"]
        user_uuid = UUID(str(user_row["id"]))
        claims = VerifiedTokenClaims(
            user_id=user_uuid,
            email=user_row["email"],
            full_name_hint=payload.full_name,
            session_id=None,
            raw_claims={},
        )
        profile_response = self.resolve_current_user(claims, require_active=False)
        return self._issue_local_session(
            repo,
            verifier,
            cfg,
            user_id=user_uuid,
            email=user_row["email"],
            full_name=profile_response.full_name,
            profile_response=profile_response,
        )

    def login_local_user(
        self,
        payload: LoginRequest,
        *,
        settings: Settings | None = None,
    ) -> AuthSessionResponse:
        repo, verifier, cfg = self._require_local_auth_context(settings)
        user_row = repo.get_user_by_email(payload.email)
        stored_hash = user_row.get("password_hash") if user_row else None
        if user_row is None or not stored_hash or not verify_password(payload.password, stored_hash):
            raise UnauthorizedError(
                "Correo electrónico o contraseña incorrectos.",
                code="invalid_credentials",
            )

        user_uuid = UUID(str(user_row["id"]))
        claims = VerifiedTokenClaims(
            user_id=user_uuid,
            email=user_row["email"],
            full_name_hint=None,
            session_id=None,
            raw_claims={},
        )
        profile_response = self.resolve_current_user(claims, require_active=False)
        return self._issue_local_session(
            repo,
            verifier,
            cfg,
            user_id=user_uuid,
            email=user_row["email"],
            full_name=profile_response.full_name,
            profile_response=profile_response,
        )

    def refresh_local_session(
        self,
        raw_refresh_token: str,
        *,
        settings: Settings | None = None,
    ) -> AuthSessionResponse:
        repo, verifier, cfg = self._require_local_auth_context(settings)
        token_hash = hash_refresh_token(raw_refresh_token)
        token_row = repo.get_active_refresh_token(token_hash)
        if token_row is None:
            raise UnauthorizedError(
                "Tu sesión ha expirado. Inicia sesión nuevamente.",
                code="refresh_token_invalid",
            )

        user_row = repo.get_user_by_id(token_row["user_id"])
        if user_row is None:
            repo.revoke_refresh_token(token_hash)
            raise UnauthorizedError(
                "La cuenta asociada a esta sesión ya no existe.",
                code="refresh_token_invalid",
            )

        user_uuid = UUID(str(user_row["id"]))
        claims = VerifiedTokenClaims(
            user_id=user_uuid,
            email=user_row["email"],
            full_name_hint=None,
            session_id=None,
            raw_claims={},
        )
        profile_response = self.resolve_current_user(claims, require_active=False)
        repo.revoke_refresh_token(token_hash)
        return self._issue_local_session(
            repo,
            verifier,
            cfg,
            user_id=user_uuid,
            email=user_row["email"],
            full_name=profile_response.full_name,
            profile_response=profile_response,
        )

    def logout_local_session(
        self,
        raw_refresh_token: str | None,
        *,
        settings: Settings | None = None,
    ) -> None:
        if not raw_refresh_token or not raw_refresh_token.strip():
            return
        repo, _, _ = self._require_local_auth_context(settings)
        repo.revoke_refresh_token(hash_refresh_token(raw_refresh_token.strip()))

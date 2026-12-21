"""Adaptador SQLAlchemy de acceso a datos para identidad local, perfiles, roles y permisos."""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import select, update
from sqlalchemy.orm import Session, sessionmaker

from app.core.exceptions import AppError, ConflictError, ServiceUnavailableError
from app.core.logging import get_logger
from app.db.models import (
    ProfileModel,
    RefreshTokenModel,
    RoleModel,
    RoleModulePermissionModel,
    UserModel,
    UserModulePermissionModel,
    UserRoleModel,
    ensure_utc,
    utc_now,
)
from app.db.sql_engine import get_session_factory, session_scope
from app.modules.auth.permissions import DASHBOARD_MODULES, REQUIRED_MODULES

logger = get_logger("auth.sql_repo")


def compute_effective_module_keys(
    session: Session,
    user_id: str,
    role_names: list[str],
) -> list[str]:
    """Calcula los módulos efectivos respetando rol base, overrides individuales y obligatorios."""
    if "super_admin" in role_names:
        return list(DASHBOARD_MODULES)

    role_ids = list(
        session.scalars(
            select(UserRoleModel.role_id).where(UserRoleModel.user_id == user_id)
        ).all()
    )
    modules: set[str] = set(REQUIRED_MODULES)
    if role_ids:
        role_modules = session.scalars(
            select(RoleModulePermissionModel.module_key).where(
                RoleModulePermissionModel.role_id.in_(role_ids)
            )
        ).all()
        modules.update(str(m) for m in role_modules if m)

    overrides = session.scalars(
        select(UserModulePermissionModel).where(UserModulePermissionModel.user_id == user_id)
    ).all()
    for override in overrides:
        if override.granted:
            modules.add(override.module_key)
        else:
            modules.discard(override.module_key)

    modules.update(REQUIRED_MODULES)
    return [module for module in DASHBOARD_MODULES if module in modules]


def _serialize_profile(profile: ProfileModel) -> dict[str, Any]:
    return {
        "id": profile.id,
        "full_name": profile.full_name,
        "avatar_url": profile.avatar_url,
        "status": profile.status,
        "approved_by": profile.approved_by,
        "approved_at": ensure_utc(profile.approved_at),
        "created_at": ensure_utc(profile.created_at),
        "updated_at": ensure_utc(profile.updated_at),
    }


def _serialize_user(user: UserModel) -> dict[str, Any]:
    return {
        "id": user.id,
        "email": user.email,
        "password_hash": user.password_hash,
        "auth_provider": user.auth_provider,
        "external_subject": user.external_subject,
        "is_email_verified": user.is_email_verified,
        "created_at": ensure_utc(user.created_at),
        "updated_at": ensure_utc(user.updated_at),
    }


class SqlAuthRepository:
    """Implementación SQL portable de ``AuthRepositoryPort`` e identidad local."""

    def __init__(self, session_factory: sessionmaker[Session] | None = None) -> None:
        self._session_factory = session_factory

    def _scope(self):
        factory = self._session_factory or get_session_factory()
        return session_scope(session_factory=factory)

    def get_profile_by_id(self, user_id: UUID) -> dict[str, Any] | None:
        try:
            with self._scope() as session:
                profile = session.get(ProfileModel, str(user_id))
                return _serialize_profile(profile) if profile is not None else None
        except AppError:
            raise
        except Exception as exc:
            logger.error("Error SQL consultando profiles: %s: %s", type(exc).__name__, exc)
            raise ServiceUnavailableError(
                f"No se pudo consultar el perfil en SQL ({type(exc).__name__}).",
                code="database_error",
            ) from exc

    def update_profile_full_name(self, user_id: UUID, full_name: str) -> dict[str, Any] | None:
        try:
            with self._scope() as session:
                profile = session.get(ProfileModel, str(user_id))
                if profile is None:
                    return None
                profile.full_name = full_name.strip() or profile.full_name
                profile.updated_at = utc_now()
                session.flush()
                return _serialize_profile(profile)
        except Exception as exc:
            logger.warning(
                "No se pudo actualizar full_name en SQL para %s (%s): %s",
                user_id,
                type(exc).__name__,
                exc,
            )
            return None

    def update_profile_avatar(self, user_id: UUID, avatar_url: str | None) -> dict[str, Any] | None:
        try:
            with self._scope() as session:
                profile = session.get(ProfileModel, str(user_id))
                if profile is None:
                    return None
                profile.avatar_url = avatar_url
                profile.updated_at = utc_now()
                session.flush()
                return _serialize_profile(profile)
        except AppError:
            raise
        except Exception as exc:
            logger.error("No se pudo guardar la imagen de perfil en SQL: %s: %s", type(exc).__name__, exc)
            raise ServiceUnavailableError(
                f"No se pudo guardar la imagen de perfil en SQL ({type(exc).__name__}).",
                code="profile_avatar_update_failed",
            ) from exc

    def get_user_role_names(self, user_id: UUID) -> list[str]:
        try:
            with self._scope() as session:
                names = session.scalars(
                    select(RoleModel.name)
                    .join(UserRoleModel, UserRoleModel.role_id == RoleModel.id)
                    .where(UserRoleModel.user_id == str(user_id))
                ).all()
                return sorted({str(name) for name in names if name})
        except AppError:
            raise
        except Exception as exc:
            logger.error("Error SQL consultando user_roles: %s: %s", type(exc).__name__, exc)
            raise ServiceUnavailableError(
                f"No se pudieron consultar los roles del usuario en SQL ({type(exc).__name__}).",
                code="database_error",
            ) from exc

    def get_user_module_keys(self, user_id: UUID, role_names: list[str]) -> list[str]:
        try:
            with self._scope() as session:
                return compute_effective_module_keys(session, str(user_id), role_names)
        except AppError:
            raise
        except Exception as exc:
            logger.error("Error SQL consultando permisos por módulo: %s: %s", type(exc).__name__, exc)
            raise ServiceUnavailableError(
                f"No se pudieron consultar los permisos de módulos en SQL ({type(exc).__name__}).",
                code="module_permissions_unavailable",
            ) from exc

    # --- Operaciones de identidad y sesión local (Fase 3) ---

    def get_user_by_email(self, email: str) -> dict[str, Any] | None:
        normalized = email.strip().lower()
        if not normalized:
            return None
        try:
            with self._scope() as session:
                user = session.scalar(select(UserModel).where(UserModel.email == normalized))
                return _serialize_user(user) if user is not None else None
        except AppError:
            raise
        except Exception as exc:
            logger.error("Error SQL consultando usuario por correo: %s: %s", type(exc).__name__, exc)
            raise ServiceUnavailableError(
                f"No se pudo consultar la cuenta en SQL ({type(exc).__name__}).",
                code="database_error",
            ) from exc

    def get_user_by_id(self, user_id: UUID | str) -> dict[str, Any] | None:
        try:
            with self._scope() as session:
                user = session.get(UserModel, str(user_id))
                return _serialize_user(user) if user is not None else None
        except AppError:
            raise
        except Exception as exc:
            logger.error("Error SQL consultando usuario por ID: %s: %s", type(exc).__name__, exc)
            raise ServiceUnavailableError(
                f"No se pudo consultar el usuario en SQL ({type(exc).__name__}).",
                code="database_error",
            ) from exc

    def create_user_with_profile(
        self,
        *,
        email: str,
        password_hash: str,
        full_name: str,
        status: str = "pending_approval",
    ) -> dict[str, Any]:
        normalized_email = email.strip().lower()
        now = utc_now()
        try:
            with self._scope() as session:
                existing = session.scalar(
                    select(UserModel.id).where(UserModel.email == normalized_email)
                )
                if existing is not None:
                    raise ConflictError(
                        "Ya existe una cuenta registrada con este correo electrónico.",
                        code="email_already_registered",
                    )

                user_id = str(uuid4())
                user = UserModel(
                    id=user_id,
                    email=normalized_email,
                    password_hash=password_hash,
                    auth_provider="local",
                    is_email_verified=True,
                    created_at=now,
                    updated_at=now,
                )
                profile = ProfileModel(
                    id=user_id,
                    full_name=full_name.strip() or "Usuario",
                    status=status,
                    created_at=now,
                    updated_at=now,
                )
                session.add(user)
                session.flush()
                session.add(profile)
                session.flush()
                return {
                    "user": _serialize_user(user),
                    "profile": _serialize_profile(profile),
                }
        except AppError:
            raise
        except Exception as exc:
            logger.error("Error SQL creando usuario y perfil: %s: %s", type(exc).__name__, exc)
            raise ServiceUnavailableError(
                f"No se pudo registrar la cuenta en SQL ({type(exc).__name__}).",
                code="database_error",
            ) from exc

    def store_refresh_token(
        self,
        *,
        user_id: str,
        token_hash: str,
        expires_at: datetime,
    ) -> None:
        try:
            with self._scope() as session:
                session.add(
                    RefreshTokenModel(
                        id=str(uuid4()),
                        user_id=user_id,
                        token_hash=token_hash,
                        expires_at=ensure_utc(expires_at) or utc_now(),
                        created_at=utc_now(),
                    )
                )
        except AppError:
            raise
        except Exception as exc:
            logger.error("Error SQL guardando refresh token: %s: %s", type(exc).__name__, exc)
            raise ServiceUnavailableError(
                f"No se pudo persistir la sesión en SQL ({type(exc).__name__}).",
                code="database_error",
            ) from exc

    def get_active_refresh_token(self, token_hash: str) -> dict[str, Any] | None:
        now = utc_now()
        try:
            with self._scope() as session:
                row = session.scalar(
                    select(RefreshTokenModel).where(RefreshTokenModel.token_hash == token_hash)
                )
                if row is None or row.revoked_at is not None:
                    return None
                expires_at = ensure_utc(row.expires_at)
                if expires_at is None or expires_at <= now:
                    return None
                return {
                    "id": row.id,
                    "user_id": row.user_id,
                    "token_hash": row.token_hash,
                    "expires_at": expires_at,
                    "created_at": ensure_utc(row.created_at),
                }
        except AppError:
            raise
        except Exception as exc:
            logger.error("Error SQL validando refresh token: %s: %s", type(exc).__name__, exc)
            raise ServiceUnavailableError(
                f"No se pudo validar el token de refresco en SQL ({type(exc).__name__}).",
                code="database_error",
            ) from exc

    def revoke_refresh_token(self, token_hash: str) -> bool:
        try:
            with self._scope() as session:
                row = session.scalar(
                    select(RefreshTokenModel).where(RefreshTokenModel.token_hash == token_hash)
                )
                if row is None or row.revoked_at is not None:
                    return False
                row.revoked_at = utc_now()
                return True
        except AppError:
            raise
        except Exception as exc:
            logger.error("Error SQL revocando refresh token: %s: %s", type(exc).__name__, exc)
            raise ServiceUnavailableError(
                f"No se pudo cerrar la sesión en SQL ({type(exc).__name__}).",
                code="database_error",
            ) from exc

    def revoke_all_user_refresh_tokens(self, user_id: str) -> int:
        try:
            with self._scope() as session:
                result = session.execute(
                    update(RefreshTokenModel)
                    .where(
                        RefreshTokenModel.user_id == user_id,
                        RefreshTokenModel.revoked_at.is_(None),
                    )
                    .values(revoked_at=utc_now())
                )
                return int(result.rowcount or 0)
        except AppError:
            raise
        except Exception as exc:
            logger.error("Error SQL revocando tokens de usuario: %s: %s", type(exc).__name__, exc)
            raise ServiceUnavailableError(
                f"No se pudieron revocar las sesiones del usuario en SQL ({type(exc).__name__}).",
                code="database_error",
            ) from exc

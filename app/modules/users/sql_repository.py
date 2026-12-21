"""Adaptador SQLAlchemy portable para administración de usuarios, roles y auditoría."""

from __future__ import annotations

from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.orm import Session, aliased, sessionmaker

from app.core.exceptions import AppError, ForbiddenError, NotFoundError, ServiceUnavailableError
from app.core.logging import get_logger
from app.db.models import (
    AccessRequestModel,
    ModulePermissionModel,
    ProfileModel,
    RoleModel,
    RoleModulePermissionModel,
    UserModel,
    UserModulePermissionModel,
    UserRoleModel,
    ensure_utc,
    utc_now,
)
from app.db.seed import MODULE_LABELS
from app.db.sql_engine import get_session_factory, session_scope
from app.modules.auth.permissions import DASHBOARD_MODULES, REQUIRED_MODULES
from app.modules.auth.sql_repository import compute_effective_module_keys

logger = get_logger("users.sql_repository")


def _ensure_active_super_admin(session: Session, reviewer_id: str) -> None:
    reviewer = session.get(ProfileModel, reviewer_id)
    if reviewer is None or reviewer.status != "active":
        raise ForbiddenError(
            "Se requiere una cuenta super_admin activa.",
            code="active_super_admin_required",
        )
    has_super_admin = session.scalar(
        select(RoleModel.id)
        .join(UserRoleModel, UserRoleModel.role_id == RoleModel.id)
        .where(UserRoleModel.user_id == reviewer_id, RoleModel.name == "super_admin")
    )
    if has_super_admin is None:
        raise ForbiddenError(
            "Solo un superadministrador activo puede realizar esta operación.",
            code="admin_required",
        )


class SqlUserAdminRepository:
    """Implementación SQLAlchemy de ``UserAdminRepositoryPort``."""

    def __init__(self, session_factory: sessionmaker[Session] | None = None) -> None:
        self._session_factory = session_factory

    def _scope(self):
        factory = self._session_factory or get_session_factory()
        return session_scope(session_factory=factory)

    def list_users(self) -> list[dict[str, Any]]:
        try:
            with self._scope() as session:
                stmt = (
                    select(
                        ProfileModel.id,
                        ProfileModel.full_name,
                        UserModel.email,
                        ProfileModel.avatar_url,
                        ProfileModel.status,
                        ProfileModel.created_at,
                    )
                    .outerjoin(UserModel, UserModel.id == ProfileModel.id)
                    .where(ProfileModel.status != "pending_approval")
                    .order_by(ProfileModel.created_at.desc())
                    .limit(500)
                )
                profile_rows = session.execute(stmt).all()
                if not profile_rows:
                    return []

                user_ids = [str(row.id) for row in profile_rows]
                role_rows = session.execute(
                    select(UserRoleModel.user_id, RoleModel.name)
                    .join(RoleModel, RoleModel.id == UserRoleModel.role_id)
                    .where(UserRoleModel.user_id.in_(user_ids))
                ).all()
                roles_by_user: dict[str, list[str]] = {}
                for uid, role_name in role_rows:
                    roles_by_user.setdefault(str(uid), []).append(str(role_name))

                result: list[dict[str, Any]] = []
                for row in profile_rows:
                    uid = str(row.id)
                    user_roles = sorted(set(roles_by_user.get(uid, [])))
                    module_keys = sorted(compute_effective_module_keys(session, uid, user_roles))
                    result.append(
                        {
                            "id": uid,
                            "full_name": row.full_name or "Usuario",
                            "email": row.email,
                            "avatar_url": row.avatar_url,
                            "status": row.status,
                            "roles": user_roles,
                            "module_keys": module_keys,
                            "created_at": ensure_utc(row.created_at),
                        }
                    )
                return result
        except AppError:
            raise
        except Exception as exc:
            logger.error("Error SQL listando usuarios: %s: %s", type(exc).__name__, exc)
            raise ServiceUnavailableError(
                f"No se pudieron cargar los usuarios desde SQL ({type(exc).__name__}).",
                code="database_error",
            ) from exc

    def list_roles(self) -> list[dict[str, Any]]:
        try:
            with self._scope() as session:
                roles = session.scalars(
                    select(RoleModel)
                    .where(RoleModel.name != "super_admin")
                    .order_by(RoleModel.name.asc())
                ).all()
                role_ids = [role.id for role in roles]
                modules_by_role: dict[str, set[str]] = {}
                if role_ids:
                    perms = session.scalars(
                        select(RoleModulePermissionModel).where(
                            RoleModulePermissionModel.role_id.in_(role_ids)
                        )
                    ).all()
                    for perm in perms:
                        modules_by_role.setdefault(perm.role_id, set()).add(perm.module_key)

                return [
                    {
                        "name": role.name,
                        "module_keys": sorted(modules_by_role.get(role.id, set())),
                    }
                    for role in roles
                ]
        except AppError:
            raise
        except Exception as exc:
            logger.error("Error SQL listando roles: %s: %s", type(exc).__name__, exc)
            raise ServiceUnavailableError(
                f"No se pudo cargar el catálogo de permisos en SQL ({type(exc).__name__}).",
                code="database_error",
            ) from exc

    def list_dashboard_modules(self) -> list[dict[str, Any]]:
        return [
            {"key": key, "label": MODULE_LABELS.get(key, key.capitalize())}
            for key in DASHBOARD_MODULES
        ]

    def set_role_modules(self, role_name: str, reviewer_id: str, module_keys: list[str]) -> None:
        if role_name == "super_admin":
            raise ForbiddenError(
                "Los permisos del rol super_admin no se pueden modificar.",
                code="protected_role",
            )
        normalized_modules = sorted(set(module_keys).union(REQUIRED_MODULES))
        if len(normalized_modules) > 20:
            raise AppError("Demasiados módulos seleccionados.", code="too_many_modules", status_code=422)

        try:
            with self._scope() as session:
                _ensure_active_super_admin(session, reviewer_id)

                role = session.scalar(select(RoleModel).where(RoleModel.name == role_name))
                if role is None:
                    raise ServiceUnavailableError(
                        "No se encontró el rol que se desea configurar.",
                        code="role_not_found",
                    )

                catalog_keys = set(
                    session.scalars(select(ModulePermissionModel.module_key)).all()
                )
                if any(key not in catalog_keys for key in normalized_modules):
                    raise ServiceUnavailableError(
                        "Uno o más módulos ya no están disponibles.",
                        code="module_not_found",
                    )

                session.execute(
                    delete(RoleModulePermissionModel).where(
                        RoleModulePermissionModel.role_id == role.id
                    )
                )
                now = utc_now()
                for key in normalized_modules:
                    session.add(
                        RoleModulePermissionModel(
                            role_id=role.id,
                            module_key=key,
                            assigned_by=reviewer_id,
                            created_at=now,
                        )
                    )
        except AppError:
            raise
        except Exception as exc:
            logger.error("Error SQL actualizando permisos de rol %s: %s: %s", role_name, type(exc).__name__, exc)
            raise ServiceUnavailableError(
                f"No se pudieron guardar los permisos del rol en SQL ({type(exc).__name__}).",
                code="module_permission_update_failed",
            ) from exc

    def set_user_roles(self, user_id: str, reviewer_id: str, role_names: list[str]) -> None:
        if len(role_names) > 50 or "super_admin" in role_names:
            raise AppError("Asignación de roles inválida.", code="invalid_role_assignment", status_code=422)

        requested_names = sorted({name.strip() for name in role_names if name.strip()})
        try:
            with self._scope() as session:
                _ensure_active_super_admin(session, reviewer_id)

                target = session.get(ProfileModel, user_id)
                if target is None:
                    raise NotFoundError(
                        "No se encontró el usuario que se desea actualizar.",
                        code="user_not_found",
                    )

                roles = (
                    list(session.scalars(select(RoleModel).where(RoleModel.name.in_(requested_names))).all())
                    if requested_names
                    else []
                )
                roles_by_name = {role.name: role for role in roles}
                if len(roles_by_name) != len(requested_names):
                    raise ServiceUnavailableError(
                        "Uno o más roles solicitados no existen.",
                        code="role_not_found",
                    )

                super_admin_role = session.scalar(
                    select(RoleModel).where(RoleModel.name == "super_admin")
                )
                current_links = session.scalars(
                    select(UserRoleModel).where(UserRoleModel.user_id == user_id)
                ).all()
                target_role_ids = {role.id for role in roles}

                for link in current_links:
                    if super_admin_role is not None and link.role_id == super_admin_role.id:
                        continue
                    if link.role_id not in target_role_ids:
                        session.delete(link)

                existing_ids = {link.role_id for link in current_links}
                now = utc_now()
                for role in roles:
                    if role.id not in existing_ids:
                        session.add(
                            UserRoleModel(
                                user_id=user_id,
                                role_id=role.id,
                                assigned_by=reviewer_id,
                                created_at=now,
                            )
                        )
        except AppError:
            raise
        except Exception as exc:
            logger.error("Error SQL actualizando roles de %s: %s: %s", user_id, type(exc).__name__, exc)
            raise ServiceUnavailableError(
                f"No se pudieron guardar los permisos del usuario en SQL ({type(exc).__name__}).",
                code="role_update_failed",
            ) from exc

    def set_user_modules(self, user_id: str, reviewer_id: str, module_keys: list[str]) -> None:
        normalized_requested = sorted(set(module_keys).union(REQUIRED_MODULES))
        if len(normalized_requested) > 20:
            raise AppError("Demasiados módulos seleccionados.", code="too_many_modules", status_code=422)

        try:
            with self._scope() as session:
                _ensure_active_super_admin(session, reviewer_id)

                target = session.get(ProfileModel, user_id)
                if target is None:
                    raise NotFoundError(
                        "No se encontró el usuario que se desea actualizar.",
                        code="user_not_found",
                    )

                target_roles = list(
                    session.scalars(
                        select(RoleModel.name)
                        .join(UserRoleModel, UserRoleModel.role_id == RoleModel.id)
                        .where(UserRoleModel.user_id == user_id)
                    ).all()
                )
                if "super_admin" in target_roles:
                    raise ForbiddenError(
                        "No se pueden personalizar los módulos de una cuenta super_admin.",
                        code="protected_user",
                    )

                catalog_keys = list(
                    session.scalars(select(ModulePermissionModel.module_key)).all()
                )
                catalog_set = set(catalog_keys)
                if any(key not in catalog_set for key in normalized_requested):
                    raise ServiceUnavailableError(
                        "Uno o más módulos ya no están disponibles.",
                        code="module_not_found",
                    )

                role_ids = list(
                    session.scalars(
                        select(UserRoleModel.role_id).where(UserRoleModel.user_id == user_id)
                    ).all()
                )
                role_inherited: set[str] = set()
                if role_ids:
                    role_inherited = set(
                        session.scalars(
                            select(RoleModulePermissionModel.module_key).where(
                                RoleModulePermissionModel.role_id.in_(role_ids)
                            )
                        ).all()
                    )

                session.execute(
                    delete(UserModulePermissionModel).where(
                        UserModulePermissionModel.user_id == user_id
                    )
                )

                requested_set = set(normalized_requested)
                now = utc_now()
                for key in sorted(catalog_set):
                    want_granted = key in requested_set
                    inherited_has = key in role_inherited
                    if want_granted != inherited_has:
                        session.add(
                            UserModulePermissionModel(
                                user_id=user_id,
                                module_key=key,
                                granted=want_granted,
                                assigned_by=reviewer_id,
                                created_at=now,
                            )
                        )
        except AppError:
            raise
        except Exception as exc:
            logger.error("Error SQL actualizando overrides de %s: %s: %s", user_id, type(exc).__name__, exc)
            raise ServiceUnavailableError(
                f"No se pudieron guardar los permisos individuales en SQL ({type(exc).__name__}).",
                code="user_module_permission_update_failed",
            ) from exc

    def list_access_decisions(self) -> list[dict[str, Any]]:
        try:
            with self._scope() as session:
                requester_profile = aliased(ProfileModel)
                reviewer_profile = aliased(ProfileModel)
                stmt = (
                    select(
                        AccessRequestModel.id,
                        AccessRequestModel.user_id,
                        requester_profile.full_name,
                        UserModel.email,
                        AccessRequestModel.message,
                        AccessRequestModel.status,
                        AccessRequestModel.created_at,
                        AccessRequestModel.reviewed_by,
                        reviewer_profile.full_name.label("reviewer_name"),
                        AccessRequestModel.reviewed_at,
                        AccessRequestModel.rejection_reason,
                    )
                    .outerjoin(requester_profile, requester_profile.id == AccessRequestModel.user_id)
                    .outerjoin(UserModel, UserModel.id == AccessRequestModel.user_id)
                    .outerjoin(reviewer_profile, reviewer_profile.id == AccessRequestModel.reviewed_by)
                    .where(AccessRequestModel.status.in_(("approved", "rejected")))
                    .order_by(AccessRequestModel.reviewed_at.desc())
                    .limit(500)
                )
                rows = session.execute(stmt).all()
                return [
                    {
                        "id_request": str(row.id),
                        "user_id": str(row.user_id),
                        "full_name": row.full_name or "Usuario",
                        "email": row.email,
                        "message": row.message or "",
                        "status": row.status,
                        "created_at": ensure_utc(row.created_at),
                        "reviewed_by": str(row.reviewed_by) if row.reviewed_by else None,
                        "reviewer_name": row.reviewer_name,
                        "reviewed_at": ensure_utc(row.reviewed_at),
                        "rejection_reason": row.rejection_reason,
                    }
                    for row in rows
                ]
        except AppError:
            raise
        except Exception as exc:
            logger.error("Error SQL listando historial de decisiones: %s: %s", type(exc).__name__, exc)
            raise ServiceUnavailableError(
                f"No se pudo cargar el historial de decisiones en SQL ({type(exc).__name__}).",
                code="database_error",
            ) from exc

"""Authorization and business rules for the administrative user views."""

from __future__ import annotations

from app.core.exceptions import ForbiddenError
from app.modules.auth.schemas.loginSchemas import CurrentUserResponse
from app.modules.users.ports import UserAdminRepositoryPort
from app.modules.users.schemas import (
    AccessDecisionRecord,
    DashboardModuleRecord,
    AdminRoleRecord,
    AdminUserRecord,
    SetRoleModulesRequest,
    SetUserModulesRequest,
    SetUserRolesRequest,
)


class UserAdminService:
    def __init__(self, repository: UserAdminRepositoryPort | None = None) -> None:
        if repository is None:
            from app.core.container import get_user_admin_repository

            repository = get_user_admin_repository()
        self._repository: UserAdminRepositoryPort = repository

    @staticmethod
    def _ensure_super_admin(user: CurrentUserResponse) -> None:
        if "super_admin" not in user.roles:
            raise ForbiddenError(
                "Solo un superadministrador puede consultar la administración y auditoría.",
                code="admin_required",
            )

    def list_users(self, current_user: CurrentUserResponse) -> list[AdminUserRecord]:
        self._ensure_module_access(current_user, "historial")
        return [AdminUserRecord.model_validate(row) for row in self._repository.list_users()]

    def list_access_decisions(self, current_user: CurrentUserResponse) -> list[AccessDecisionRecord]:
        self._ensure_module_access(current_user, "historial")
        return [
            AccessDecisionRecord.model_validate(row)
            for row in self._repository.list_access_decisions()
        ]

    def list_roles(self, current_user: CurrentUserResponse) -> list[AdminRoleRecord]:
        self._ensure_super_admin(current_user)
        return [AdminRoleRecord.model_validate(row) for row in self._repository.list_roles()]

    def list_dashboard_modules(self, current_user: CurrentUserResponse) -> list[DashboardModuleRecord]:
        self._ensure_super_admin(current_user)
        return [
            DashboardModuleRecord.model_validate(row)
            for row in self._repository.list_dashboard_modules()
        ]

    def set_role_modules(
        self,
        current_user: CurrentUserResponse,
        role_name: str,
        payload: SetRoleModulesRequest,
    ) -> None:
        self._ensure_super_admin(current_user)
        self._repository.set_role_modules(role_name, str(current_user.id), payload.module_keys)

    def set_user_roles(
        self,
        current_user: CurrentUserResponse,
        user_id: str,
        payload: SetUserRolesRequest,
    ) -> None:
        self._ensure_super_admin(current_user)
        self._repository.set_user_roles(user_id, str(current_user.id), payload.role_names)

    def set_user_modules(
        self,
        current_user: CurrentUserResponse,
        user_id: str,
        payload: SetUserModulesRequest,
    ) -> None:
        self._ensure_super_admin(current_user)
        self._repository.set_user_modules(user_id, str(current_user.id), payload.module_keys)

    @staticmethod
    def _ensure_module_access(user: CurrentUserResponse, module_key: str) -> None:
        if "super_admin" not in user.roles and module_key not in user.modules:
            raise ForbiddenError(
                "Tu rol no tiene permiso para consultar este módulo.",
                code="module_access_denied",
            )

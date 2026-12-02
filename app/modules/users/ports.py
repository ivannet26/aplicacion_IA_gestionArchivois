"""Puertos de dominio (contratos) para administración de usuarios, roles y auditoría."""

from __future__ import annotations

from typing import Any, Protocol, runtime_checkable


@runtime_checkable
class UserAdminRepositoryPort(Protocol):
    """Contrato de persistencia para gestión administrativa de usuarios y permisos."""

    def list_users(self) -> list[dict[str, Any]]: ...

    def list_roles(self) -> list[dict[str, Any]]: ...

    def list_dashboard_modules(self) -> list[dict[str, Any]]: ...

    def set_role_modules(self, role_name: str, reviewer_id: str, module_keys: list[str]) -> None: ...

    def set_user_roles(self, user_id: str, reviewer_id: str, role_names: list[str]) -> None: ...

    def set_user_modules(self, user_id: str, reviewer_id: str, module_keys: list[str]) -> None: ...

    def list_access_decisions(self) -> list[dict[str, Any]]: ...

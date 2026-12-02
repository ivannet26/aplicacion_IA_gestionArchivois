"""Puertos de dominio (contratos) para el módulo de autenticación y perfil."""

from __future__ import annotations

from typing import Any, Protocol, runtime_checkable
from uuid import UUID


@runtime_checkable
class AuthRepositoryPort(Protocol):
    """Contrato de persistencia de perfiles, roles y permisos por módulo."""

    def get_profile_by_id(self, user_id: UUID) -> dict[str, Any] | None: ...

    def update_profile_full_name(self, user_id: UUID, full_name: str) -> dict[str, Any] | None: ...

    def update_profile_avatar(self, user_id: UUID, avatar_url: str | None) -> dict[str, Any] | None: ...

    def get_user_role_names(self, user_id: UUID) -> list[str]: ...

    def get_user_module_keys(self, user_id: UUID, role_names: list[str]) -> list[str]: ...

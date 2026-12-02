"""Adaptador Supabase de acceso a datos para perfiles, roles y permisos."""

from __future__ import annotations

from typing import Any
from uuid import UUID

from supabase import Client

from app.core.exceptions import ServiceUnavailableError
from app.core.logging import get_logger
from app.db.conexion import get_supabase_admin
from app.modules.auth.permissions import DASHBOARD_MODULES, REQUIRED_MODULES

logger = get_logger("auth.repo")


class SupabaseAuthRepository:
    """Implementación de ``AuthRepositoryPort`` respaldada por Supabase PostgREST."""

    def __init__(self, client: Client | None = None) -> None:
        self._client = client or get_supabase_admin()

    def get_profile_by_id(self, user_id: UUID) -> dict[str, Any] | None:
        try:
            response = (
                self._client.table("profiles")
                .select("id, full_name, avatar_url, status, approved_by, approved_at, created_at, updated_at")
                .eq("id", str(user_id))
                .maybe_single()
                .execute()
            )
        except Exception as exc:
            logger.error("Error consultando public.profiles: %s", type(exc).__name__)
            raise ServiceUnavailableError(
                "No se pudo consultar el perfil del usuario en la base de datos",
                code="database_error",
            ) from None

        if response is None or not getattr(response, "data", None):
            return None
        data = response.data
        return data if isinstance(data, dict) else None

    def update_profile_full_name(self, user_id: UUID, full_name: str) -> dict[str, Any] | None:
        try:
            response = (
                self._client.table("profiles")
                .update({"full_name": full_name})
                .eq("id", str(user_id))
                .execute()
            )
        except Exception as exc:
            logger.warning("No se pudo actualizar full_name de %s: %s", user_id, type(exc).__name__)
            return None

        rows = getattr(response, "data", None) or []
        return rows[0] if rows else None

    def update_profile_avatar(self, user_id: UUID, avatar_url: str | None) -> dict[str, Any] | None:
        try:
            response = (
                self._client.table("profiles")
                .update({"avatar_url": avatar_url})
                .eq("id", str(user_id))
                .execute()
            )
        except Exception as exc:
            logger.error("No se pudo guardar la imagen de perfil: %s", type(exc).__name__)
            raise ServiceUnavailableError(
                "No se pudo guardar la imagen de perfil.",
                code="profile_avatar_update_failed",
            ) from None

        rows = getattr(response, "data", None) or []
        return rows[0] if rows else None

    def get_user_role_names(self, user_id: UUID) -> list[str]:
        try:
            response = (
                self._client.table("user_roles")
                .select("roles(name)")
                .eq("user_id", str(user_id))
                .execute()
            )
        except Exception as exc:
            logger.error("Error consultando public.user_roles: %s", type(exc).__name__)
            raise ServiceUnavailableError(
                "No se pudieron consultar los roles del usuario",
                code="database_error",
            ) from None

        rows = getattr(response, "data", None) or []
        role_names: list[str] = []
        for row in rows:
            if not isinstance(row, dict):
                continue
            role_obj = row.get("roles")
            if isinstance(role_obj, dict) and isinstance(role_obj.get("name"), str):
                role_names.append(role_obj["name"])
            elif isinstance(role_obj, list):
                for item in role_obj:
                    if isinstance(item, dict) and isinstance(item.get("name"), str):
                        role_names.append(item["name"])
        return sorted(set(role_names))

    def get_user_module_keys(self, user_id: UUID, role_names: list[str]) -> list[str]:
        if "super_admin" in role_names:
            return list(DASHBOARD_MODULES)
        try:
            assignments = (
                self._client.table("user_roles")
                .select("role_id")
                .eq("user_id", str(user_id))
                .execute()
            ).data or []
            role_ids = [str(row["role_id"]) for row in assignments if row.get("role_id")]
            permissions = []
            if role_ids:
                permissions = (
                    self._client.table("role_module_permissions")
                    .select("module_key")
                    .in_("role_id", role_ids)
                    .execute()
                ).data or []
            overrides = (
                self._client.table("user_module_permissions")
                .select("module_key, granted")
                .eq("user_id", str(user_id))
                .execute()
            ).data or []
        except Exception as exc:
            logger.error("Error consultando permisos por módulo: %s", type(exc).__name__)
            raise ServiceUnavailableError(
                "No se pudieron consultar los permisos de módulos del usuario.",
                code="module_permissions_unavailable",
            ) from None

        modules = {str(row["module_key"]) for row in permissions if row.get("module_key")}
        modules.update(REQUIRED_MODULES)
        for row in overrides:
            module_key = str(row.get("module_key") or "")
            if not module_key:
                continue
            if row.get("granted") is True:
                modules.add(module_key)
            else:
                modules.discard(module_key)
        modules.update(REQUIRED_MODULES)
        return [module for module in DASHBOARD_MODULES if module in modules]


AuthRepository = SupabaseAuthRepository

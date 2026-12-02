"""Adaptador Supabase para administración de usuarios, roles y auditoría de acceso."""

from __future__ import annotations

from typing import Any

from supabase import Client

from app.core.exceptions import ForbiddenError, ServiceUnavailableError
from app.core.logging import get_logger
from app.db.conexion import get_supabase_admin
from app.modules.auth.permissions import DASHBOARD_MODULES

logger = get_logger("users.admin.repository")


class SupabaseUserAdminRepository:
    """Implementación de ``UserAdminRepositoryPort`` respaldada por Supabase."""

    def __init__(self, client: Client | None = None) -> None:
        self._client = client or get_supabase_admin()


    def list_users(self) -> list[dict[str, Any]]:
        """Obtiene el directorio ya unido en SQL para evitar múltiples viajes a Supabase."""
        try:
            # La función SQL limita perfiles y resuelve roles, excepciones y
            # correos en una sola llamada, en vez de recorrer Auth por páginas.
            rows = self._client.rpc("admin_list_users").execute().data or []
        except Exception as exc:
            logger.error("No se pudieron consultar usuarios/roles: %s", type(exc).__name__)
            raise ServiceUnavailableError(
                "No se pudieron cargar los usuarios desde la base de datos.",
                code="database_error",
            ) from None
        return [
            {
                **row,
                "id": str(row["id"]),
                "full_name": row.get("full_name") or "Usuario",
                "roles": sorted(row.get("roles") or []),
                "module_keys": sorted(row.get("module_keys") or []),
            }
            for row in rows
        ]

    def list_roles(self) -> list[dict[str, Any]]:
        try:
            rows = self._client.table("roles").select("id,name").order("name").execute().data or []
            permissions = (
                self._client.table("role_module_permissions")
                .select("role_id,module_key")
                .execute()
                .data
                or []
            )
        except Exception as exc:
            logger.error("No se pudo consultar el catálogo de roles: %s", type(exc).__name__)
            raise ServiceUnavailableError(
                "No se pudo cargar el catálogo de permisos.",
                code="database_error",
            ) from None
        modules_by_role: dict[str, set[str]] = {}
        for item in permissions:
            modules_by_role.setdefault(str(item["role_id"]), set()).add(str(item["module_key"]))
        return [
            {
                "name": str(row["name"]),
                "module_keys": sorted(modules_by_role.get(str(row["id"]), set())),
            }
            for row in rows
            if isinstance(row.get("name"), str) and row["name"] != "super_admin"
        ]

    def list_dashboard_modules(self) -> list[dict[str, Any]]:
        labels = {
            "inicio": "Inicio",
            "proyectos": "Mis proyectos",
            "documentos": "Documentos",
            "workspace": "Workspace local",
            "solicitudes": "Solicitudes de acceso",
            "asistente": "Capri",
            "herramientas": "Herramientas",
            "historial": "Historial y auditoría",
            "configuracion": "Configuración",
            "perfil": "Perfil personal",
        }
        return [{"key": key, "label": labels[key]} for key in DASHBOARD_MODULES]

    def set_role_modules(self, role_name: str, reviewer_id: str, module_keys: list[str]) -> None:
        try:
            self._client.rpc(
                "admin_set_role_modules",
                {
                    "p_role_name": role_name,
                    "p_reviewer_id": reviewer_id,
                    "p_module_keys": module_keys,
                },
            ).execute()
        except Exception as exc:
            message = str(exc).lower()
            logger.warning("No se pudieron actualizar permisos del rol: %s", type(exc).__name__)
            if "role not found" in message:
                raise ServiceUnavailableError(
                    "No se encontró el rol que se desea configurar.",
                    code="role_not_found",
                ) from None
            if "unknown module" in message:
                raise ServiceUnavailableError(
                    "Uno o más módulos ya no están disponibles.",
                    code="module_not_found",
                ) from None
            if "super_admin role is immutable" in message:
                raise ForbiddenError(
                    "Los permisos del rol super_admin no se pueden modificar.",
                    code="protected_role",
                ) from None
            raise ServiceUnavailableError(
                "No se pudieron guardar los permisos del rol.",
                code="module_permission_update_failed",
            ) from None

    def set_user_roles(
        self, user_id: str, reviewer_id: str, role_names: list[str]
    ) -> None:
        try:
            self._client.rpc(
                "admin_set_user_roles",
                {
                    "p_target_user_id": user_id,
                    "p_reviewer_id": reviewer_id,
                    "p_role_names": role_names,
                },
            ).execute()
        except Exception as exc:
            message = str(exc).lower()
            logger.warning("No se pudieron actualizar roles de usuario: %s", type(exc).__name__)
            if "unknown role" in message:
                raise ServiceUnavailableError(
                    "Uno o más permisos ya no están disponibles.",
                    code="role_not_found",
                ) from None
            if "target user not found" in message:
                raise ServiceUnavailableError(
                    "No se encontró el usuario que se desea actualizar.",
                    code="user_not_found",
                ) from None
            raise ServiceUnavailableError(
                "No se pudieron guardar los permisos del usuario.",
                code="role_update_failed",
            ) from None

    def set_user_modules(self, user_id: str, reviewer_id: str, module_keys: list[str]) -> None:
        try:
            self._client.rpc(
                "admin_set_user_modules",
                {
                    "p_target_user_id": user_id,
                    "p_reviewer_id": reviewer_id,
                    "p_module_keys": module_keys,
                },
            ).execute()
        except Exception as exc:
            message = str(exc).lower()
            logger.warning("No se pudieron actualizar permisos individuales: %s", type(exc).__name__)
            if "target user not found" in message:
                raise ServiceUnavailableError(
                    "No se encontró el usuario que se desea actualizar.",
                    code="user_not_found",
                ) from None
            if "cannot override super_admin" in message:
                raise ForbiddenError(
                    "No se pueden personalizar los módulos de una cuenta super_admin.",
                    code="protected_user",
                ) from None
            raise ServiceUnavailableError(
                "No se pudieron guardar los permisos individuales.",
                code="user_module_permission_update_failed",
            ) from None

    def list_access_decisions(self) -> list[dict[str, Any]]:
        """Obtiene el historial unido en SQL sin escanear perfiles ni Auth completos."""
        try:
            rows = self._client.rpc("admin_list_access_decisions").execute().data or []
        except Exception as exc:
            logger.error("No se pudo consultar el historial de acceso: %s", type(exc).__name__)
            raise ServiceUnavailableError(
                "No se pudo cargar el historial de decisiones de acceso.",
                code="database_error",
            ) from None
        return [
            {
                **row,
                "id_request": str(row["id_request"]),
                "user_id": str(row["user_id"]),
                "reviewed_by": str(row["reviewed_by"]) if row.get("reviewed_by") else None,
            }
            for row in rows
        ]


UserAdminRepository = SupabaseUserAdminRepository

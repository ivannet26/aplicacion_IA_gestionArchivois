
"""Adaptador Supabase para gestión de solicitudes de acceso al sistema."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any
from uuid import UUID

from supabase import Client

from app.core.exceptions import ConflictError, NotFoundError, ServiceUnavailableError
from app.core.logging import get_logger
from app.db.conexion import get_supabase_admin
from app.modules.access.schemas.accessSchemas import AccessRequest, InsertRequest

logger = get_logger("access.repository")


class SupabaseAccessRepository:
    """Implementación de ``AccessRepositoryPort`` respaldada por Supabase."""

    def __init__(
        self,
        client: Client | None = None,
        *,
        email_resolver: Callable[[list[str]], dict[str, str]] | None = None,
    ) -> None:
        self._client = client or get_supabase_admin()
        self._email_resolver = email_resolver

    def save_access_request(self,id_request:str, access_request: AccessRequest) -> dict[str, Any] | None:
        try:
            # id_request representa el id de la solicitud a guardar.
            data_i = InsertRequest(
                user_id=id_request,
                message=access_request.message
            ).model_dump(mode="json")
            response = (
                self._client.table("access_requests").insert(data_i).execute()
            )
        except Exception as exc:
            logger.error("Error guardando solicitud de acceso: %s", type(exc).__name__)
            raise ServiceUnavailableError(
                "Nose pudo guardar la solicitud de acceso en la base de datos :v",
                code="database_error",
            ) from None;

        if response is None or not getattr(response,"data", None):
            return None
        data = response.data;
        return data if isinstance(data, list) else None;


    def have_a_requests(self,id_berraco:str): 
        # se necesita usar el user_id :v
        # VERIFICA QUE LA TABLA TENGA ESOS PARAMETROS PARA COMPARAR
        try:
            response = self._client.table('access_requests').select().eq("user_id",id_berraco).execute()
            return response.data if response.data else None
        except Exception as exc:
            logger.error("ERROR al verificar si tiene una solicitud ya realizada: %s", type(exc).__name__)
            raise ServiceUnavailableError(
                "Nose pudo consultar con la base de datos.",
                code="database_error"
            ) from None

    def _resolve_user_emails(self, user_ids: list[str]) -> dict[str, str]:
        """Resuelve correos por lote vía SQL y solo consulta Auth para faltantes."""
        unique_ids = list(dict.fromkeys(uid for uid in user_ids if uid))
        if not unique_ids:
            return {}
        if self._email_resolver is not None:
            return self._email_resolver(unique_ids)

        emails_by_id: dict[str, str] = {}
        try:
            rows = self._client.rpc("admin_list_users").execute().data or []
            for row in rows:
                if isinstance(row, dict) and row.get("id") and row.get("email"):
                    emails_by_id[str(row["id"])] = str(row["email"])
        except Exception as exc:
            logger.debug("Resolución por lote vía admin_list_users omitida: %s", type(exc).__name__)

        for uid in unique_ids:
            if uid in emails_by_id:
                continue
            auth_user = self._client.auth.admin.get_user_by_id(uid).user
            emails_by_id[uid] = (auth_user.email or "") if auth_user else ""
        return emails_by_id

    def _resolve_profile_names(self, user_ids: list[str]) -> dict[str, str]:
        unique_ids = list(dict.fromkeys(uid for uid in user_ids if uid))
        if not unique_ids:
            return {}
        rows = (
            self._client.table("profiles")
            .select("id, full_name")
            .in_("id", unique_ids)
            .execute()
            .data
            or []
        )
        return {
            str(row["id"]): str(row.get("full_name") or "Usuario")
            for row in rows
            if isinstance(row, dict) and row.get("id")
        }

    def list_access_request(self) -> list[dict[str, Any]]:
        """Lista pendientes y repara perfiles pendientes que no tienen solicitud asociada."""
        try:
            # Algunos perfiles antiguos quedaron en pending_approval sin que se
            # insertara su fila en access_requests. Materializarlos aquí permite
            # que se revisen por el flujo normal (y que la decisión quede auditada).
            pending_profiles_response = (
                self._client.table("profiles")
                .select("id")
                .eq("status", "pending_approval")
                .execute()
            )
            pending_profiles = getattr(pending_profiles_response, "data", None) or []
            existing_response = (
                self._client.table("access_requests")
                .select("user_id")
                .execute()
            )
            existing_user_ids = {
                str(row["user_id"])
                for row in (getattr(existing_response, "data", None) or [])
                if row.get("user_id")
            }
            orphaned_profiles = [
                str(profile["id"])
                for profile in pending_profiles
                if str(profile["id"]) not in existing_user_ids
            ]
            if orphaned_profiles:
                self._client.table("access_requests").insert(
                    [
                        {
                            "user_id": user_id,
                            "message": "Solicitud pendiente de revisión (perfil existente sin solicitud registrada).",
                            "status": "pending",
                        }
                        for user_id in orphaned_profiles
                    ]
                ).execute()

            response = (
                self._client.table("access_requests")
                .select("id, user_id, message, created_at")
                .eq("status", "pending")
                .order("created_at")
                .execute()
            )
            requests = getattr(response, "data", None) or []
            if not requests:
                return []

            request_user_ids = [str(req["user_id"]) for req in requests if req.get("user_id")]
            names_by_id = self._resolve_profile_names(request_user_ids)
            emails_by_id = self._resolve_user_emails(request_user_ids)

            pending_requests: list[dict[str, Any]] = []
            for request in requests:
                user_id = str(request["user_id"])
                pending_requests.append(
                    {
                        "id_request": str(request["id"]),
                        "user_id": user_id,
                        "full_name": names_by_id.get(user_id, "Usuario"),
                        "emailxd": emails_by_id.get(user_id, ""),
                        "message": request.get("message") or "",
                        "created": request.get("created_at"),
                    }
                )
            return pending_requests
        except Exception as exc:
            logger.error("Error consultando solicitudes pendientes: %s", type(exc).__name__)
            raise ServiceUnavailableError(
                "No se pudieron consultar las solicitudes pendientes.",
                code="database_error"
            ) from None

        

    def approve_access_request(self, request_id: UUID, reviewer_id: UUID) -> dict[str, Any]:
        """Aprueba atómicamente una solicitud y concede el rol inicial viewer."""
        try:
            response = self._client.rpc(
                "admin_approve_access_request",
                {
                    "p_request_id": str(request_id),
                    "p_reviewer_id": str(reviewer_id),
                },
            ).execute()
        except Exception as exc:
            # Errores de negocio de la función se identifican por su mensaje;
            # los detalles SQL no se devuelven al cliente.
            message = str(exc).lower()
            logger.warning("No se pudo aprobar solicitud: %s", type(exc).__name__)
            if "not found" in message or "no existe" in message:
                raise NotFoundError("La solicitud ya no existe.", code="access_request_not_found") from None
            if "not pending" in message or "no está pendiente" in message:
                raise ConflictError("La solicitud ya fue revisada.", code="access_request_not_pending") from None
            if "viewer role missing" in message or "rol viewer" in message:
                raise ServiceUnavailableError(
                    "No está configurado el rol inicial viewer en Supabase.",
                    code="initial_role_not_configured",
                ) from None
            raise ServiceUnavailableError(
                "No se pudo aprobar la solicitud en la base de datos.",
                code="database_error",
            ) from None

        data = response.data
        if isinstance(data, list) and data:
            data = data[0]
        if not isinstance(data, dict):
            raise ServiceUnavailableError(
                "La base de datos devolvió una respuesta inesperada al aprobar.",
                code="database_error",
            )
        return data

    def reject_access_request(self, request_id: UUID, reviewer_id: UUID, reason: str) -> dict[str, Any]:
        """Rechaza atómicamente una solicitud y bloquea el perfil asociado."""
        try:
            response = self._client.rpc(
                "admin_reject_access_request",
                {
                    "p_request_id": str(request_id),
                    "p_reviewer_id": str(reviewer_id),
                    "p_reason": reason,
                },
            ).execute()
        except Exception as exc:
            message = str(exc).lower()
            logger.warning("No se pudo rechazar solicitud: %s", type(exc).__name__)
            if "not found" in message or "no existe" in message:
                raise NotFoundError("La solicitud ya no existe.", code="access_request_not_found") from None
            if "not pending" in message or "no está pendiente" in message:
                raise ConflictError("La solicitud ya fue revisada.", code="access_request_not_pending") from None
            if "profile is not pending" in message:
                raise ConflictError("El perfil ya no está pendiente de aprobación.", code="profile_not_pending") from None
            raise ServiceUnavailableError(
                "No se pudo rechazar la solicitud en la base de datos.",
                code="database_error",
            ) from None

        data = response.data
        if isinstance(data, list) and data:
            data = data[0]
        if not isinstance(data, dict):
            raise ServiceUnavailableError(
                "La base de datos devolvió una respuesta inesperada al rechazar.",
                code="database_error",
            )
        return data


AccessRepository = SupabaseAccessRepository

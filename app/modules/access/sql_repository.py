"""Adaptador SQLAlchemy portable para gestión transaccional de solicitudes de acceso."""

from __future__ import annotations

from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from app.core.exceptions import (
    AppError,
    ConflictError,
    ForbiddenError,
    NotFoundError,
    ServiceUnavailableError,
)
from app.core.logging import get_logger
from app.db.models import (
    AccessRequestModel,
    ProfileModel,
    RoleModel,
    UserModel,
    UserRoleModel,
    ensure_utc,
    utc_now,
)
from app.db.sql_engine import get_session_factory, session_scope
from app.modules.access.schemas.accessSchemas import AccessRequest
from app.modules.auth.sql_repository import compute_effective_module_keys

logger = get_logger("access.sql_repository")


def _ensure_reviewer_can_manage(session: Session, reviewer_id: str) -> None:
    reviewer = session.get(ProfileModel, reviewer_id)
    if reviewer is None or reviewer.status != "active":
        raise ForbiddenError(
            "Se requiere una cuenta activa con permiso de solicitudes.",
            code="active_request_manager_required",
        )
    role_names = list(
        session.scalars(
            select(RoleModel.name)
            .join(UserRoleModel, UserRoleModel.role_id == RoleModel.id)
            .where(UserRoleModel.user_id == reviewer_id)
        ).all()
    )
    effective_modules = compute_effective_module_keys(
        session,
        reviewer_id,
        [str(name) for name in role_names if name],
    )
    if "super_admin" not in role_names and "solicitudes" not in effective_modules:
        raise ForbiddenError(
            "Tu rol no tiene permiso para gestionar solicitudes de acceso.",
            code="module_access_denied",
        )


class SqlAccessRepository:
    """Implementación SQLAlchemy de ``AccessRepositoryPort`` con transacciones ACID."""

    def __init__(self, session_factory: sessionmaker[Session] | None = None) -> None:
        self._session_factory = session_factory

    def _scope(self):
        factory = self._session_factory or get_session_factory()
        return session_scope(session_factory=factory)

    def save_access_request(
        self,
        user_id: str,
        access_request: AccessRequest,
    ) -> dict[str, Any] | list[dict[str, Any]] | None:
        now = utc_now()
        try:
            with self._scope() as session:
                row = AccessRequestModel(
                    id=str(uuid4()),
                    user_id=str(user_id),
                    message=access_request.message,
                    status="pending",
                    created_at=now,
                )
                session.add(row)
                session.flush()
                return [
                    {
                        "id": row.id,
                        "user_id": row.user_id,
                        "message": row.message,
                        "status": row.status,
                        "created_at": ensure_utc(row.created_at).isoformat(),
                    }
                ]
        except AppError:
            raise
        except Exception as exc:
            logger.error("Error SQL guardando solicitud de acceso: %s: %s", type(exc).__name__, exc)
            raise ServiceUnavailableError(
                f"No se pudo guardar la solicitud de acceso en SQL ({type(exc).__name__}).",
                code="database_error",
            ) from exc

    def have_a_requests(self, user_id: str) -> list[dict[str, Any]] | None:
        try:
            with self._scope() as session:
                rows = session.scalars(
                    select(AccessRequestModel)
                    .where(AccessRequestModel.user_id == str(user_id))
                    .order_by(AccessRequestModel.created_at.desc())
                ).all()
                if not rows:
                    return None
                return [
                    {
                        "id": row.id,
                        "user_id": row.user_id,
                        "message": row.message,
                        "status": row.status,
                        "reviewed_by": row.reviewed_by,
                        "reviewed_at": ensure_utc(row.reviewed_at).isoformat()
                        if row.reviewed_at
                        else None,
                        "rejection_reason": row.rejection_reason,
                        "created_at": ensure_utc(row.created_at).isoformat(),
                    }
                    for row in rows
                ]
        except AppError:
            raise
        except Exception as exc:
            logger.error("Error SQL consultando solicitudes por usuario: %s: %s", type(exc).__name__, exc)
            raise ServiceUnavailableError(
                f"No se pudo consultar la base de datos SQL ({type(exc).__name__}).",
                code="database_error",
            ) from exc

    def list_access_request(self) -> list[dict[str, Any]]:
        """Lista solicitudes pendientes y materializa perfiles pendientes sin fila asociada."""
        try:
            with self._scope() as session:
                pending_profile_ids = list(
                    session.scalars(
                        select(ProfileModel.id).where(ProfileModel.status == "pending_approval")
                    ).all()
                )
                if pending_profile_ids:
                    existing_req_users = set(
                        session.scalars(
                            select(AccessRequestModel.user_id).where(
                                AccessRequestModel.user_id.in_(pending_profile_ids)
                            )
                        ).all()
                    )
                    now = utc_now()
                    for uid in pending_profile_ids:
                        if uid not in existing_req_users:
                            session.add(
                                AccessRequestModel(
                                    id=str(uuid4()),
                                    user_id=uid,
                                    message="Solicitud pendiente de revisión (perfil existente sin solicitud registrada).",
                                    status="pending",
                                    created_at=now,
                                )
                            )
                    session.flush()

                stmt = (
                    select(
                        AccessRequestModel.id,
                        AccessRequestModel.user_id,
                        AccessRequestModel.message,
                        AccessRequestModel.created_at,
                        ProfileModel.full_name,
                        UserModel.email,
                    )
                    .join(ProfileModel, ProfileModel.id == AccessRequestModel.user_id)
                    .outerjoin(UserModel, UserModel.id == AccessRequestModel.user_id)
                    .where(AccessRequestModel.status == "pending")
                    .order_by(AccessRequestModel.created_at.asc())
                )
                rows = session.execute(stmt).all()
                return [
                    {
                        "id_request": str(row.id),
                        "user_id": str(row.user_id),
                        "full_name": row.full_name or "Usuario",
                        "emailxd": row.email or "",
                        "message": row.message or "",
                        "created": ensure_utc(row.created_at).isoformat(),
                    }
                    for row in rows
                ]
        except AppError:
            raise
        except Exception as exc:
            logger.error("Error SQL listando solicitudes pendientes: %s: %s", type(exc).__name__, exc)
            raise ServiceUnavailableError(
                f"No se pudieron consultar las solicitudes pendientes en SQL ({type(exc).__name__}).",
                code="database_error",
            ) from exc

    def approve_access_request(self, request_id: UUID, reviewer_id: UUID) -> dict[str, Any]:
        """Aprueba atómicamente una solicitud y concede el rol inicial viewer."""
        req_id_str = str(request_id)
        rev_id_str = str(reviewer_id)
        now = utc_now()
        try:
            with self._scope() as session:
                _ensure_reviewer_can_manage(session, rev_id_str)

                req = session.get(AccessRequestModel, req_id_str)
                if req is None:
                    raise NotFoundError("La solicitud ya no existe.", code="access_request_not_found")
                if req.status != "pending":
                    raise ConflictError(
                        "La solicitud ya fue revisada.",
                        code="access_request_not_pending",
                    )

                viewer_role = session.scalar(select(RoleModel).where(RoleModel.name == "viewer"))
                if viewer_role is None:
                    raise ServiceUnavailableError(
                        "No está configurado el rol inicial viewer en la base de datos.",
                        code="initial_role_not_configured",
                    )

                profile = session.get(ProfileModel, req.user_id)
                if profile is None:
                    raise NotFoundError("No existe el perfil asociado a la solicitud.", code="profile_not_found")

                profile.status = "active"
                profile.approved_by = rev_id_str
                profile.approved_at = now
                profile.updated_at = now

                existing_link = session.get(UserRoleModel, (req.user_id, viewer_role.id))
                if existing_link is None:
                    session.add(
                        UserRoleModel(
                            user_id=req.user_id,
                            role_id=viewer_role.id,
                            assigned_by=rev_id_str,
                            created_at=now,
                        )
                    )

                req.status = "approved"
                req.reviewed_by = rev_id_str
                req.reviewed_at = now
                req.rejection_reason = None
                session.flush()

                return {
                    "request_id": req_id_str,
                    "user_id": req.user_id,
                    "status": "approved",
                    "role": "viewer",
                }
        except AppError:
            raise
        except Exception as exc:
            logger.error("Error SQL aprobando solicitud %s: %s: %s", req_id_str, type(exc).__name__, exc)
            raise ServiceUnavailableError(
                f"No se pudo aprobar la solicitud en SQL ({type(exc).__name__}).",
                code="database_error",
            ) from exc

    def reject_access_request(
        self,
        request_id: UUID,
        reviewer_id: UUID,
        reason: str,
    ) -> dict[str, Any]:
        """Rechaza atómicamente una solicitud y marca el perfil como rechazado."""
        cleaned_reason = (reason or "").strip()
        if len(cleaned_reason) < 3 or len(cleaned_reason) > 500:
            raise AppError(
                "El motivo de rechazo debe tener entre 3 y 500 caracteres.",
                code="invalid_rejection_reason",
                status_code=422,
            )

        req_id_str = str(request_id)
        rev_id_str = str(reviewer_id)
        now = utc_now()
        try:
            with self._scope() as session:
                _ensure_reviewer_can_manage(session, rev_id_str)

                req = session.get(AccessRequestModel, req_id_str)
                if req is None:
                    raise NotFoundError("La solicitud ya no existe.", code="access_request_not_found")
                if req.status != "pending":
                    raise ConflictError(
                        "La solicitud ya fue revisada.",
                        code="access_request_not_pending",
                    )

                profile = session.get(ProfileModel, req.user_id)
                if profile is None:
                    raise NotFoundError("No existe el perfil asociado a la solicitud.", code="profile_not_found")
                if profile.status != "pending_approval":
                    raise ConflictError(
                        "El perfil ya no está pendiente de aprobación.",
                        code="profile_not_pending",
                    )

                profile.status = "rejected"
                profile.updated_at = now
                req.status = "rejected"
                req.reviewed_by = rev_id_str
                req.reviewed_at = now
                req.rejection_reason = cleaned_reason
                session.flush()

                return {
                    "request_id": req_id_str,
                    "user_id": req.user_id,
                    "status": "rejected",
                }
        except AppError:
            raise
        except Exception as exc:
            logger.error("Error SQL rechazando solicitud %s: %s: %s", req_id_str, type(exc).__name__, exc)
            raise ServiceUnavailableError(
                f"No se pudo rechazar la solicitud en SQL ({type(exc).__name__}).",
                code="database_error",
            ) from exc

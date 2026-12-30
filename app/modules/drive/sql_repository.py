""" MENSAJE PARA ERICK
este archivo es el adaptador SQLALCHMY que implemente los 27 metodos que cree en 
DriveRepositoryPort sobre las 8 tablas
wa
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import case, func, select
from sqlalchemy.orm import Session, sessionmaker

from app.db.models import (
    DriveAuditLogModel,
    DriveCatalogNodeModel,
    DriveCatalogProjectModel,
    DriveGovernanceSettingsModel,
    DriveOauthStateModel,
    DriveProjectAccessRequestModel,
    DriveProjectMembershipModel,
    ProfileModel,
    UserDriveConnectionModel,
    ensure_utc,
    utc_now,
)
from app.db.sql_engine import get_session_factory, session_scope
from app.modules.drive.schemas import DriveProjectRole, DriveRequestStatus, DriveScope

_CONNECTION_MUTABLE_FIELDS = frozenset(
    {
        "access_token_encrypted",
        "refresh_token_encrypted",
        "google_email",
        "google_sub",
        "status",
        "scopes",
        "token_expires_at",
        "root_folder_id",
        "root_folder_name",
        "last_error",
        "connected_at",
    }
)

_SETTINGS_MUTABLE_FIELDS = frozenset(
    {
        "require_approval_by_default",
        "send_google_share_email",
        "restrict_capri_to_approved_only",
        "soft_delete_only",
        "corporate_root_folder_id",
        "corporate_root_folder_name",
    }
)

_PROJECT_MUTABLE_FIELDS = frozenset(
    {
        "drive_folder_name",
        "display_name",
        "area",
        "description",
        "is_visible",
    }
)


def _resolve_valid_actor_id(session: Session, actor_id: str | None) -> str | None:
    """Devuelve el ID del perfil si existe en la base de datos; en caso contrario None."""
    if not actor_id or actor_id == "system":
        return None
    exists = session.scalar(select(ProfileModel.id).where(ProfileModel.id == actor_id))
    return str(exists) if exists is not None else None


class SqlDriveRepository:
    """Implementacion SQLAlchemy de ``DriveRepositoryPort`` con transacciones ACID."""

    def __init__(self, session_factory: sessionmaker[Session] | None = None) -> None:
        self._session_factory = session_factory

    def _scope(self):
        factory = self._session_factory or get_session_factory()
        return session_scope(session_factory=factory)

    @staticmethod
    def _project_folder_counts(
        session: Session,
        project_ids: list[str],
    ) -> dict[str, tuple[int, int]]:
        """Obtiene (total_nodos, nodos_visibles) por proyecto en una sola consulta."""
        if not project_ids:
            return {}
        visible_sum = func.coalesce(
            func.sum(case((DriveCatalogNodeModel.is_visible.is_(True), 1), else_=0)),
            0,
        )
        rows = session.execute(
            select(
                DriveCatalogNodeModel.project_id,
                func.count(DriveCatalogNodeModel.id),
                visible_sum,
            )
            .where(DriveCatalogNodeModel.project_id.in_(project_ids))
            .group_by(DriveCatalogNodeModel.project_id)
        ).all()
        return {
            str(project_id): (int(total_count), int(visible_count))
            for project_id, total_count, visible_count in rows
        }

    # --- Mappers ORM -> dict ---

    @staticmethod
    def _connection_to_dict(row: UserDriveConnectionModel) -> dict[str, Any]:
        return {
            "id": row.id,
            "user_id": row.user_id,
            "scope": row.scope,
            "status": row.status,
            "google_email": row.google_email,
            "google_sub": row.google_sub,
            "access_token_encrypted": row.access_token_encrypted,
            "refresh_token_encrypted": row.refresh_token_encrypted,
            "scopes": row.scopes,
            "token_expires_at": ensure_utc(row.token_expires_at),
            "root_folder_id": row.root_folder_id,
            "root_folder_name": row.root_folder_name,
            "last_error": row.last_error,
            "connected_at": ensure_utc(row.connected_at),
            "created_at": ensure_utc(row.created_at),
            "updated_at": ensure_utc(row.updated_at),
        }

    @staticmethod
    def _oauth_state_to_dict(row: DriveOauthStateModel) -> dict[str, Any]:
        return {
            "state_hash": row.state_hash,
            "scope": row.scope,
            "user_id": row.user_id,
            "code_verifier_encrypted": row.code_verifier_encrypted,
            "created_at": ensure_utc(row.created_at),
            "expires_at": ensure_utc(row.expires_at),
        }

    @staticmethod
    def _settings_to_dict(row: DriveGovernanceSettingsModel) -> dict[str, Any]:
        return {
            "id": int(row.id),
            "require_approval_by_default": bool(row.require_approval_by_default),
            "send_google_share_email": bool(row.send_google_share_email),
            "restrict_capri_to_approved_only": bool(row.restrict_capri_to_approved_only),
            "soft_delete_only": bool(row.soft_delete_only),
            "corporate_root_folder_id": row.corporate_root_folder_id,
            "corporate_root_folder_name": row.corporate_root_folder_name,
            "updated_by": row.updated_by,
            "updated_at": ensure_utc(row.updated_at),
        }

    @staticmethod
    def _project_to_dict(
        row: DriveCatalogProjectModel,
        *,
        folders_count: int = 0,
        visible_folders_count: int = 0,
    ) -> dict[str, Any]:
        if not bool(row.is_visible):
            exposure_state = "hidden"
        elif folders_count > 0 and visible_folders_count < folders_count:
            exposure_state = "partial"
        else:
            exposure_state = "all_visible"

        return {
            "id": row.id,
            "published_by": row.published_by,
            "drive_folder_id": row.drive_folder_id,
            "drive_folder_name": row.drive_folder_name,
            "display_name": row.display_name,
            "area": row.area,
            "description": row.description,
            "is_visible": bool(row.is_visible),
            "folders_count": int(folders_count),
            "exposure_state": exposure_state,
            "created_at": ensure_utc(row.created_at),
            "updated_at": ensure_utc(row.updated_at),
        }

    @staticmethod
    def _node_to_dict(row: DriveCatalogNodeModel) -> dict[str, Any]:
        return {
            "id": row.id,
            "project_id": row.project_id,
            "drive_folder_id": row.drive_folder_id,
            "parent_folder_id": row.parent_folder_id,
            "name": row.name,
            "is_visible": bool(row.is_visible),
            "updated_by": row.updated_by,
            "created_at": ensure_utc(row.created_at),
            "updated_at": ensure_utc(row.updated_at),
        }

    @staticmethod
    def _membership_to_dict(row: DriveProjectMembershipModel) -> dict[str, Any]:
        return {
            "id": row.id,
            "project_id": row.project_id,
            "scope_folder_id": row.scope_folder_id,
            "scope_label": row.scope_label,
            "user_id": row.user_id,
            "google_email": row.google_email,
            "role": row.role,
            "google_permission_id": row.google_permission_id,
            "status": row.status,
            "expires_at": ensure_utc(row.expires_at),
            "granted_by": row.granted_by,
            "granted_at": ensure_utc(row.granted_at),
            "revoked_at": ensure_utc(row.revoked_at),
        }

    @staticmethod
    def _request_to_dict(row: DriveProjectAccessRequestModel) -> dict[str, Any]:
        return {
            "id": row.id,
            "project_id": row.project_id,
            "scope_folder_id": row.scope_folder_id,
            "scope_label": row.scope_label,
            "user_id": row.user_id,
            "google_email": row.google_email,
            "requested_role": row.requested_role,
            "requested_duration_days": row.requested_duration_days,
            "message": row.message,
            "status": row.status,
            "reviewed_by": row.reviewed_by,
            "reviewed_at": ensure_utc(row.reviewed_at),
            "rejection_reason": row.rejection_reason,
            "created_at": ensure_utc(row.created_at),
        }

    @staticmethod
    def _audit_to_dict(row: DriveAuditLogModel) -> dict[str, Any]:
        return {
            "id": row.id,
            "user_id": row.user_id,
            "source": row.source,
            "action": row.action,
            "actor_name": row.actor_name,
            "project_id": row.project_id,
            "file_id": row.file_id,
            "target_label": row.target_label,
            "detail": row.detail,
            "status": row.status,
            "error_detail": row.error_detail,
            "created_at": ensure_utc(row.created_at),
        }

    # --- Bloque A: Conexiones OAuth y estados temporales ---

    def get_connection(self, user_id: str, scope: DriveScope) -> dict[str, Any] | None:
        with self._scope() as session:
            row = session.scalar(
                select(UserDriveConnectionModel).where(
                    UserDriveConnectionModel.user_id == user_id,
                    UserDriveConnectionModel.scope == scope,
                )
            )
            return self._connection_to_dict(row) if row is not None else None

    def get_active_corporate_connection(self) -> dict[str, Any] | None:
        with self._scope() as session:
            row = session.scalar(
                select(UserDriveConnectionModel)
                .where(
                    UserDriveConnectionModel.scope == "corporate",
                    UserDriveConnectionModel.status == "connected",
                )
                .order_by(UserDriveConnectionModel.updated_at.desc())
                .limit(1)
            )
            return self._connection_to_dict(row) if row is not None else None

    def upsert_connection(
        self,
        *,
        user_id: str,
        scope: DriveScope,
        data: dict[str, Any],
    ) -> dict[str, Any]:
        filtered = {
            key: value for key, value in data.items() if key in _CONNECTION_MUTABLE_FIELDS
        }
        with self._scope() as session:
            row = session.scalar(
                select(UserDriveConnectionModel).where(
                    UserDriveConnectionModel.user_id == user_id,
                    UserDriveConnectionModel.scope == scope,
                )
            )
            if row is None:
                row = UserDriveConnectionModel(user_id=user_id, scope=scope, **filtered)
                session.add(row)
            else:
                for key, value in filtered.items():
                    setattr(row, key, value)
                row.updated_at = utc_now()
            session.flush()
            return self._connection_to_dict(row)

    def create_oauth_state(
        self,
        *,
        state_hash: str,
        scope: DriveScope,
        user_id: str,
        code_verifier_encrypted: str,
        expires_at: datetime,
    ) -> None:
        with self._scope() as session:
            row = DriveOauthStateModel(
                state_hash=state_hash,
                scope=scope,
                user_id=user_id,
                code_verifier_encrypted=code_verifier_encrypted,
                expires_at=expires_at,
            )
            session.add(row)
            session.flush()

    def consume_oauth_state(self, state_hash: str) -> dict[str, Any] | None:
        with self._scope() as session:
            row = session.get(DriveOauthStateModel, state_hash)
            if row is None:
                return None
            payload = self._oauth_state_to_dict(row)
            session.delete(row)
            session.flush()
            expires_at = payload["expires_at"]
            if expires_at is None or expires_at < utc_now():
                return None
            return payload

    # --- Bloque B: Configuracion global de gobernanza (singleton id=1) ---

    def get_governance_settings(self) -> dict[str, Any]:
        with self._scope() as session:
            row = session.get(DriveGovernanceSettingsModel, 1)
            if row is None:
                row = DriveGovernanceSettingsModel(id=1)
                session.add(row)
                session.flush()
            return self._settings_to_dict(row)

    def save_governance_settings(
        self,
        payload: dict[str, Any],
        *,
        updated_by: str | None = None,
    ) -> dict[str, Any]:
        filtered = {
            key: value for key, value in payload.items() if key in _SETTINGS_MUTABLE_FIELDS
        }
        with self._scope() as session:
            row = session.get(DriveGovernanceSettingsModel, 1)
            if row is None:
                row = DriveGovernanceSettingsModel(id=1)
                session.add(row)
            for key, value in filtered.items():
                setattr(row, key, value)
            row.updated_by = _resolve_valid_actor_id(session, updated_by)
            row.updated_at = utc_now()
            session.flush()
            return self._settings_to_dict(row)

    # --- Bloque C: Catalogo de proyectos y nodos/subcarpetas ---

    def list_catalog_projects(self, *, only_visible: bool = False) -> list[dict[str, Any]]:
        with self._scope() as session:
            stmt = select(DriveCatalogProjectModel)
            if only_visible:
                stmt = stmt.where(DriveCatalogProjectModel.is_visible.is_(True))
            rows = session.scalars(stmt.order_by(DriveCatalogProjectModel.display_name.asc())).all()
            counts = self._project_folder_counts(session, [row.id for row in rows])
            return [
                self._project_to_dict(
                    row,
                    folders_count=counts.get(row.id, (0, 0))[0],
                    visible_folders_count=counts.get(row.id, (0, 0))[1],
                )
                for row in rows
            ]

    def get_catalog_project(self, project_id: str) -> dict[str, Any] | None:
        with self._scope() as session:
            row = session.get(DriveCatalogProjectModel, project_id)
            if row is None:
                return None
            total_count, visible_count = self._project_folder_counts(session, [row.id]).get(
                row.id, (0, 0)
            )
            return self._project_to_dict(
                row,
                folders_count=total_count,
                visible_folders_count=visible_count,
            )

    def get_catalog_project_by_drive_id(self, drive_folder_id: str) -> dict[str, Any] | None:
        with self._scope() as session:
            row = session.scalar(
                select(DriveCatalogProjectModel).where(
                    DriveCatalogProjectModel.drive_folder_id == drive_folder_id
                )
            )
            if row is None:
                return None
            total_count, visible_count = self._project_folder_counts(session, [row.id]).get(
                row.id, (0, 0)
            )
            return self._project_to_dict(
                row,
                folders_count=total_count,
                visible_folders_count=visible_count,
            )

    def upsert_catalog_project(
        self,
        *,
        drive_folder_id: str,
        drive_folder_name: str,
        display_name: str | None = None,
        area: str | None = None,
        description: str | None = None,
        published_by: str | None = None,
    ) -> dict[str, Any]:
        with self._scope() as session:
            row = session.scalar(
                select(DriveCatalogProjectModel).where(
                    DriveCatalogProjectModel.drive_folder_id == drive_folder_id
                )
            )
            if row is None:
                row = DriveCatalogProjectModel(
                    drive_folder_id=drive_folder_id,
                    drive_folder_name=drive_folder_name,
                    display_name=display_name or drive_folder_name,
                    area=area or "General",
                    description=description or "",
                    is_visible=False,
                    published_by=_resolve_valid_actor_id(session, published_by),
                )
                session.add(row)
            else:
                # Preserva is_visible y metadatos ya configurados por el administrador.
                row.drive_folder_name = drive_folder_name
                if display_name is not None:
                    row.display_name = display_name
                if area is not None:
                    row.area = area
                if description is not None:
                    row.description = description
                row.updated_at = utc_now()
            session.flush()
            total_count, visible_count = self._project_folder_counts(session, [row.id]).get(
                row.id, (0, 0)
            )
            return self._project_to_dict(
                row,
                folders_count=total_count,
                visible_folders_count=visible_count,
            )

    def update_catalog_project(
        self,
        project_id: str,
        payload: dict[str, Any],
        *,
        updated_by: str | None = None,
    ) -> dict[str, Any] | None:
        filtered = {
            key: value for key, value in payload.items() if key in _PROJECT_MUTABLE_FIELDS
        }
        with self._scope() as session:
            row = session.get(DriveCatalogProjectModel, project_id)
            if row is None:
                return None
            for key, value in filtered.items():
                setattr(row, key, value)
            if filtered.get("is_visible") is True and updated_by is not None:
                row.published_by = _resolve_valid_actor_id(session, updated_by)
            row.updated_at = utc_now()
            session.flush()
            total_count, visible_count = self._project_folder_counts(session, [row.id]).get(
                row.id, (0, 0)
            )
            return self._project_to_dict(
                row,
                folders_count=total_count,
                visible_folders_count=visible_count,
            )

    def list_catalog_nodes(
        self,
        project_id: str,
        *,
        only_visible: bool = False,
    ) -> list[dict[str, Any]]:
        with self._scope() as session:
            stmt = select(DriveCatalogNodeModel).where(
                DriveCatalogNodeModel.project_id == project_id
            )
            if only_visible:
                stmt = stmt.where(DriveCatalogNodeModel.is_visible.is_(True))
            rows = session.scalars(stmt.order_by(DriveCatalogNodeModel.name.asc())).all()
            return [self._node_to_dict(row) for row in rows]

    def upsert_catalog_node(
        self,
        *,
        project_id: str,
        drive_folder_id: str,
        parent_folder_id: str | None,
        name: str,
        updated_by: str | None = None,
    ) -> dict[str, Any]:
        with self._scope() as session:
            actor_id = _resolve_valid_actor_id(session, updated_by)
            row = session.scalar(
                select(DriveCatalogNodeModel).where(
                    DriveCatalogNodeModel.drive_folder_id == drive_folder_id
                )
            )
            if row is None:
                row = DriveCatalogNodeModel(
                    project_id=project_id,
                    drive_folder_id=drive_folder_id,
                    parent_folder_id=parent_folder_id,
                    name=name,
                    is_visible=False,
                    updated_by=actor_id,
                )
                session.add(row)
            else:
                # Preserva el flag is_visible definido por el administrador.
                row.project_id = project_id
                row.parent_folder_id = parent_folder_id
                row.name = name
                row.updated_by = actor_id
                row.updated_at = utc_now()
            session.flush()
            return self._node_to_dict(row)

    def set_catalog_node_visibility(
        self,
        node_id: str,
        *,
        is_visible: bool,
        updated_by: str | None = None,
    ) -> dict[str, Any] | None:
        with self._scope() as session:
            row = session.get(DriveCatalogNodeModel, node_id)
            if row is None:
                return None
            row.is_visible = bool(is_visible)
            row.updated_by = _resolve_valid_actor_id(session, updated_by)
            row.updated_at = utc_now()
            session.flush()
            return self._node_to_dict(row)

    # --- Bloque D: Membresias, solicitudes de acceso y auditoria ---

    def list_memberships(
        self,
        *,
        project_id: str | None = None,
        user_id: str | None = None,
        active_only: bool = True,
    ) -> list[dict[str, Any]]:
        with self._scope() as session:
            stmt = select(DriveProjectMembershipModel)
            if project_id is not None:
                stmt = stmt.where(DriveProjectMembershipModel.project_id == project_id)
            if user_id is not None:
                stmt = stmt.where(DriveProjectMembershipModel.user_id == user_id)
            if active_only:
                stmt = stmt.where(DriveProjectMembershipModel.status == "active")
            rows = session.scalars(stmt.order_by(DriveProjectMembershipModel.granted_at.desc())).all()
            return [self._membership_to_dict(row) for row in rows]

    def get_membership(self, membership_id: str) -> dict[str, Any] | None:
        with self._scope() as session:
            row = session.get(DriveProjectMembershipModel, membership_id)
            return self._membership_to_dict(row) if row is not None else None

    def create_membership(self, payload: dict[str, Any]) -> dict[str, Any]:
        with self._scope() as session:
            row = DriveProjectMembershipModel(
                project_id=payload["project_id"],
                scope_folder_id=payload.get("scope_folder_id"),
                scope_label=payload.get("scope_label", "Todo lo visible del proyecto"),
                user_id=payload["user_id"],
                google_email=payload["google_email"],
                role=payload.get("role", "reader"),
                google_permission_id=payload.get("google_permission_id"),
                status=payload.get("status", "active"),
                expires_at=payload.get("expires_at"),
                granted_by=_resolve_valid_actor_id(session, payload.get("granted_by")),
            )
            session.add(row)
            session.flush()
            return self._membership_to_dict(row)

    def update_membership_role(
        self,
        membership_id: str,
        role: DriveProjectRole,
    ) -> dict[str, Any] | None:
        with self._scope() as session:
            row = session.get(DriveProjectMembershipModel, membership_id)
            if row is None:
                return None
            row.role = role
            session.flush()
            return self._membership_to_dict(row)

    def revoke_membership(self, membership_id: str) -> dict[str, Any] | None:
        with self._scope() as session:
            row = session.get(DriveProjectMembershipModel, membership_id)
            if row is None:
                return None
            row.status = "revoked"
            row.revoked_at = utc_now()
            session.flush()
            return self._membership_to_dict(row)

    def list_access_requests(
        self,
        *,
        user_id: str | None = None,
        project_id: str | None = None,
        status: DriveRequestStatus | None = None,
    ) -> list[dict[str, Any]]:
        with self._scope() as session:
            stmt = select(DriveProjectAccessRequestModel)
            if user_id is not None:
                stmt = stmt.where(DriveProjectAccessRequestModel.user_id == user_id)
            if project_id is not None:
                stmt = stmt.where(DriveProjectAccessRequestModel.project_id == project_id)
            if status is not None:
                stmt = stmt.where(DriveProjectAccessRequestModel.status == status)
            rows = session.scalars(
                stmt.order_by(DriveProjectAccessRequestModel.created_at.desc())
            ).all()
            return [self._request_to_dict(row) for row in rows]

    def get_access_request(self, request_id: str) -> dict[str, Any] | None:
        with self._scope() as session:
            row = session.get(DriveProjectAccessRequestModel, request_id)
            return self._request_to_dict(row) if row is not None else None

    def create_access_request(self, payload: dict[str, Any]) -> dict[str, Any]:
        with self._scope() as session:
            row = DriveProjectAccessRequestModel(
                project_id=payload["project_id"],
                scope_folder_id=payload.get("scope_folder_id"),
                scope_label=payload.get("scope_label", "Todo lo visible del proyecto"),
                user_id=payload["user_id"],
                google_email=payload["google_email"],
                requested_role=payload.get("requested_role", "reader"),
                requested_duration_days=payload.get("requested_duration_days"),
                message=payload.get("message", ""),
                status=payload.get("status", "pending"),
            )
            session.add(row)
            session.flush()
            return self._request_to_dict(row)

    def resolve_access_request(
        self,
        request_id: str,
        *,
        status: DriveRequestStatus,
        reviewed_by: str,
        rejection_reason: str | None = None,
    ) -> dict[str, Any] | None:
        with self._scope() as session:
            row = session.get(DriveProjectAccessRequestModel, request_id)
            if row is None:
                return None
            row.status = status
            row.reviewed_by = _resolve_valid_actor_id(session, reviewed_by)
            row.reviewed_at = utc_now()
            row.rejection_reason = rejection_reason
            session.flush()
            return self._request_to_dict(row)

    def delete_pending_access_request(self, request_id: str, *, user_id: str) -> bool:
        with self._scope() as session:
            row = session.scalar(
                select(DriveProjectAccessRequestModel).where(
                    DriveProjectAccessRequestModel.id == request_id,
                    DriveProjectAccessRequestModel.user_id == user_id,
                    DriveProjectAccessRequestModel.status == "pending",
                )
            )
            if row is None:
                return False
            session.delete(row)
            session.flush()
            return True

    def create_audit_log(self, payload: dict[str, Any]) -> dict[str, Any]:
        with self._scope() as session:
            row = DriveAuditLogModel(
                user_id=_resolve_valid_actor_id(session, payload.get("user_id")),
                source=payload["source"],
                action=payload["action"],
                actor_name=payload["actor_name"],
                project_id=payload.get("project_id"),
                file_id=payload.get("file_id"),
                target_label=payload["target_label"],
                detail=payload.get("detail", ""),
                status=payload.get("status", "completed"),
                error_detail=payload.get("error_detail"),
            )
            session.add(row)
            session.flush()
            return self._audit_to_dict(row)

    def list_audit_logs(
        self,
        *,
        user_id: str | None = None,
        project_id: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        clamped_limit = max(1, min(int(limit), 500))
        with self._scope() as session:
            stmt = select(DriveAuditLogModel)
            if user_id is not None:
                stmt = stmt.where(DriveAuditLogModel.user_id == user_id)
            if project_id is not None:
                stmt = stmt.where(DriveAuditLogModel.project_id == project_id)
            rows = session.scalars(
                stmt.order_by(DriveAuditLogModel.created_at.desc()).limit(clamped_limit)
            ).all()
            return [self._audit_to_dict(row) for row in rows]

@dataclass(frozen=True)
class ExampleItem:
    id: str
    name: str
    tags: tuple[str, ...] = ()          # tuple (no list) porque frozen=True exige inmutabilidad
    expires_at: datetime | None = None  # los campos con default van al final


@runtime_checkable
class ExampleRepositoryPort(Protocol):
    """Contrato de persistencia (operaciones síncronas)."""

    def get_item(self, item_id: str) -> dict[str, Any] | None: ...

    def upsert_item(
        self,
        *,                              # todo lo que va después de * exige pasar nombre=valor
        item_id: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]: ...


@runtime_checkable
class ExampleExternalClientPort(Protocol):
    """Contrato hacia API externa (operaciones de red con async def)."""

    def build_url(self, *, state: str) -> str: ...

    async def fetch_item(
        self,
        *,
        access_token: str,
        item_id: str,
    ) -> ExampleItem: ...


from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from app.db.models import (
    DriveGovernanceSettingsModel,
    DriveOauthStateModel,
    UserDriveConnectionModel,
    ensure_utc,
    utc_now,
)
from app.db.sql_engine import get_session_factory, session_scope
from app.modules.drive.schemas import DriveScope


class SqlDriveRepository:
    def __init__(self, session_factory: sessionmaker[Session] | None = None) -> None:
        self._session_factory = session_factory

    def _scope(self):
        factory = self._session_factory or get_session_factory()
        return session_scope(session_factory=factory)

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

    def get_connection(self, user_id: str, scope: DriveScope) -> dict[str, Any] | None:
        with self._scope() as session:
            row = session.scalar(
                select(UserDriveConnectionModel).where(
                    UserDriveConnectionModel.user_id == user_id,
                    UserDriveConnectionModel.scope == scope,
                )
            )
            return self._connection_to_dict(row) if row is not None else Nonez
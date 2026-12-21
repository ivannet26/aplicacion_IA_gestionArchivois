"""Puertos de dominio (contratos) para el flujo de solicitudes de acceso."""

from __future__ import annotations

from typing import Any, Protocol, runtime_checkable
from uuid import UUID

from app.modules.access.schemas.accessSchemas import AccessRequest


@runtime_checkable
class AccessRepositoryPort(Protocol):
    """Contrato de persistencia y resolución transaccional de solicitudes de acceso."""

    def save_access_request(
        self,
        user_id: str,
        access_request: AccessRequest,
    ) -> dict[str, Any] | list[dict[str, Any]] | None: ...

    def have_a_requests(self, user_id: str) -> list[dict[str, Any]] | None: ...

    def list_access_request(self) -> list[dict[str, Any]] | None: ...

    def approve_access_request(self, request_id: UUID, reviewer_id: UUID) -> dict[str, Any]: ...

    def reject_access_request(self, request_id: UUID, reviewer_id: UUID, reason: str) -> dict[str, Any]: ...

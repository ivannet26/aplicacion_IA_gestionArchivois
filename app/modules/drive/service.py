"""Logica de negocio para gobernanza Admin-First, OAuth 2.0 PKCE y Google Drive API v3."""

from __future__ import annotations

import asyncio
import base64
from datetime import timedelta
import hashlib
import secrets
from typing import Any

from app.core.config import Settings
from app.core.crypto import decrypt_secret, encrypt_secret
from app.core.exceptions import (
    AppError,
    ConflictError,
    ForbiddenError,
    NotFoundError,
    ServiceUnavailableError,
    UnauthorizedError,
)
from app.core.logging import get_logger
from app.db.models import ensure_utc, utc_now
from app.modules.auth.schemas.loginSchemas import CurrentUserResponse
from app.modules.drive.google_client import GOOGLE_FOLDER_MIME
from app.modules.drive.ports import (
    DriveRepositoryPort,
    GoogleDriveClientPort,
    GoogleDriveItem,
)
from app.modules.drive.schemas import (
    CreateAccessRequestPayload,
    CreateDriveFolderRequest,
    DriveAccessRequestSchema,
    DriveAuditLogSchema,
    DriveCatalogNodeSchema,
    DriveCatalogProjectSchema,
    DriveConnectionResponse,
    DriveFileItemSchema,
    DriveGovernanceSettingsSchema,
    DriveMembershipSchema,
    DriveOAuthStartResponse,
    DriveProjectRole,
    DriveRequestStatus,
    DriveScope,
    DriveSyncCatalogResponse,
    GrantMembershipRequest,
    RenameDriveItemRequest,
    SelectCorporateRootRequest,
    UpdateDriveProjectRequest,
)

logger = get_logger("drive.service")

MAX_UPLOAD_BYTES = 25 * 1024 * 1024
OAUTH_STATE_TTL_MINUTES = 10
TOKEN_REFRESH_MARGIN_SECONDS = 120
MAX_SYNC_DEPTH = 4


def _is_admin(user: CurrentUserResponse) -> bool:
    return "super_admin" in user.roles or "admin" in user.roles


def _ensure_admin(user: CurrentUserResponse) -> None:
    if not _is_admin(user):
        raise ForbiddenError(
            "Se requiere rol de administrador para gestionar el catalogo y permisos de Google Drive.",
            code="admin_required",
        )


def _hash_state(state: str) -> str:
    return hashlib.sha256(state.encode("utf-8")).hexdigest()


def _generate_pkce_pair() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(64)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return verifier, challenge


def _encode_permission_refs(refs: list[tuple[str, str]]) -> str:
    """Codifica pares (drive_folder_id, permission_id) para soportar exposicion parcial."""
    return ",".join(f"{folder_id}:{perm_id}" for folder_id, perm_id in refs)


def _decode_permission_refs(
    raw: str | None,
    fallback_folder_id: str,
) -> list[tuple[str, str]]:
    """Decodifica referencias de permisos almacenadas en ``google_permission_id``."""
    if not raw or not raw.strip():
        return []
    refs: list[tuple[str, str]] = []
    for chunk in raw.split(","):
        token = chunk.strip()
        if not token:
            continue
        if ":" in token:
            folder_id, perm_id = token.split(":", 1)
            if folder_id.strip() and perm_id.strip():
                refs.append((folder_id.strip(), perm_id.strip()))
        else:
            refs.append((fallback_folder_id, token))
    return refs


def _build_node_maps(
    nodes: list[dict[str, Any]],
) -> tuple[dict[str, dict[str, Any]], dict[str | None, list[dict[str, Any]]]]:
    by_id: dict[str, dict[str, Any]] = {str(node["id"]): node for node in nodes}
    children_by_parent: dict[str | None, list[dict[str, Any]]] = {}
    for node in nodes:
        parent_id = str(node["parent_folder_id"]) if node.get("parent_folder_id") else None
        children_by_parent.setdefault(parent_id, []).append(node)
    return by_id, children_by_parent


def _is_effectively_visible(
    node_id: str,
    by_id: dict[str, dict[str, Any]],
) -> bool:
    """Devuelve True solo si el nodo y toda su cadena de ancestros son visibles."""
    visited: set[str] = set()
    current_id: str | None = node_id
    while current_id is not None:
        if current_id in visited:
            return False
        visited.add(current_id)
        node = by_id.get(current_id)
        if node is None or not bool(node.get("is_visible")):
            return False
        parent = node.get("parent_folder_id")
        current_id = str(parent) if parent else None
    return True


def _visible_nodes_with_ancestors(nodes: list[dict[str, Any]]) -> list[dict[str, Any]]:
    by_id, _ = _build_node_maps(nodes)
    return [node for node in nodes if _is_effectively_visible(str(node["id"]), by_id)]


def _has_hidden_descendant(
    node_id: str,
    children_by_parent: dict[str | None, list[dict[str, Any]]],
    visited: set[str] | None = None,
) -> bool:
    seen = visited if visited is not None else set()
    if node_id in seen:
        return False
    seen.add(node_id)
    for child in children_by_parent.get(node_id, []):
        if not bool(child.get("is_visible")):
            return True
        if _has_hidden_descendant(str(child["id"]), children_by_parent, seen):
            return True
    return False


def _collect_safe_subtrees(
    node: dict[str, Any],
    children_by_parent: dict[str | None, list[dict[str, Any]]],
    targets: list[str],
    visited: set[str],
) -> None:
    node_id = str(node["id"])
    if node_id in visited or not bool(node.get("is_visible")):
        return
    visited.add(node_id)
    if not _has_hidden_descendant(node_id, children_by_parent):
        targets.append(str(node["drive_folder_id"]))
        return
    for child in children_by_parent.get(node_id, []):
        _collect_safe_subtrees(child, children_by_parent, targets, visited)


def _resolve_safe_share_targets(
    project: dict[str, Any],
    nodes: list[dict[str, Any]],
    scope_folder_id: str | None,
) -> tuple[list[str], str]:
    """Calcula las carpetas de Google Drive seguras para compartir sin filtrar nodos ocultos.

    Regla de herencia de Google Drive: si un proyecto o subcarpeta contiene al menos un
    descendiente oculto, nunca se comparte esa carpeta padre; solo se comparten las
    subramas visibles maximas sin descendientes ocultos.
    """
    by_id, children_by_parent = _build_node_maps(nodes)

    if scope_folder_id:
        target = by_id.get(scope_folder_id)
        if target is None or str(target["project_id"]) != str(project["id"]):
            raise NotFoundError(
                "La subcarpeta solicitada no pertenece a este proyecto.",
                code="drive_node_not_found",
            )
        if not _is_effectively_visible(scope_folder_id, by_id):
            raise ForbiddenError(
                "La subcarpeta seleccionada esta oculta en el catalogo.",
                code="drive_node_hidden",
            )
        targets: list[str] = []
        _collect_safe_subtrees(target, children_by_parent, targets, set())
        if not targets:
            raise AppError(
                "No existen subcarpetas visibles sin contenido oculto para compartir en este alcance.",
                code="no_visible_folders_to_share",
                status_code=400,
            )
        return targets, str(target["name"])

    # Alcance de proyecto completo.
    if not bool(project.get("is_visible")):
        raise ForbiddenError(
            "El proyecto esta oculto en el catalogo corporativo.",
            code="drive_project_hidden",
        )
    has_any_hidden = any(not bool(node.get("is_visible")) for node in nodes)
    if not has_any_hidden:
        return [str(project["drive_folder_id"])], "Todo lo visible del proyecto"

    targets = []
    visited: set[str] = set()
    for top_node in children_by_parent.get(None, []):
        _collect_safe_subtrees(top_node, children_by_parent, targets, visited)
    if not targets:
        raise AppError(
            "El proyecto tiene subcarpetas ocultas y no posee ramas visibles seguras para compartir.",
            code="no_visible_folders_to_share",
            status_code=400,
        )
    return targets, "Todo lo visible del proyecto"


def _item_to_schema(item: GoogleDriveItem) -> DriveFileItemSchema:
    return DriveFileItemSchema(
        id=item.id,
        name=item.name,
        mime_type=item.mime_type,
        is_folder=(item.mime_type == GOOGLE_FOLDER_MIME),
        size_bytes=item.size,
        parents=list(item.parents),
        modified_time=item.modified_time,
        web_view_link=item.web_view_link,
        trashed=item.trashed,
    )


def _connection_row_to_response(
    row: dict[str, Any] | None,
    scope: DriveScope,
) -> DriveConnectionResponse:
    if row is None:
        return DriveConnectionResponse(
            connected=False,
            scope=scope,
            status="disconnected",
        )
    status_value = row["status"]
    return DriveConnectionResponse(
        connected=(status_value == "connected"),
        scope=row["scope"],
        status=status_value,
        google_email=row.get("google_email"),
        root_folder_id=row.get("root_folder_id"),
        root_folder_name=row.get("root_folder_name"),
        connected_at=ensure_utc(row.get("connected_at")),
        last_error=row.get("last_error"),
    )


def _membership_row_to_schema(row: dict[str, Any]) -> DriveMembershipSchema:
    return DriveMembershipSchema(
        id=row["id"],
        project_id=row["project_id"],
        scope_folder_id=row.get("scope_folder_id"),
        scope_label=row["scope_label"],
        user_id=row["user_id"],
        google_email=row["google_email"],
        role=row["role"],
        status=row["status"],
        expires_at=ensure_utc(row.get("expires_at")),
        granted_by=row.get("granted_by"),
        granted_at=ensure_utc(row["granted_at"]),
        revoked_at=ensure_utc(row.get("revoked_at")),
    )


def _request_row_to_schema(row: dict[str, Any]) -> DriveAccessRequestSchema:
    return DriveAccessRequestSchema(
        id=row["id"],
        project_id=row["project_id"],
        scope_folder_id=row.get("scope_folder_id"),
        scope_label=row["scope_label"],
        user_id=row["user_id"],
        google_email=row["google_email"],
        requested_role=row["requested_role"],
        requested_duration_days=row.get("requested_duration_days"),
        message=row["message"],
        status=row["status"],
        reviewed_by=row.get("reviewed_by"),
        reviewed_at=ensure_utc(row.get("reviewed_at")),
        rejection_reason=row.get("rejection_reason"),
        created_at=ensure_utc(row["created_at"]),
    )


def _audit_row_to_schema(row: dict[str, Any]) -> DriveAuditLogSchema:
    return DriveAuditLogSchema(
        id=row["id"],
        user_id=row.get("user_id"),
        source=row["source"],
        action=row["action"],
        actor_name=row["actor_name"],
        project_id=row.get("project_id"),
        file_id=row.get("file_id"),
        target_label=row["target_label"],
        detail=row["detail"],
        status=row["status"],
        error_detail=row.get("error_detail"),
        created_at=ensure_utc(row["created_at"]),
    )


class DriveService:
    """Orquesta OAuth PKCE, gobernanza de catalogo, permisos reales y archivos en Drive."""

    def __init__(
        self,
        repository: DriveRepositoryPort,
        client: GoogleDriveClientPort,
        settings: Settings,
    ) -> None:
        self._repository = repository
        self._client = client
        self._settings = settings
        self._refresh_locks: dict[tuple[str, str], asyncio.Lock] = {}

    def _lock_for(self, user_id: str, scope: DriveScope) -> asyncio.Lock:
        key = (user_id, scope)
        lock = self._refresh_locks.get(key)
        if lock is None:
            lock = asyncio.Lock()
            self._refresh_locks[key] = lock
        return lock

    def _require_encryption_key(self) -> str:
        key_secret = self._settings.google_drive_token_encryption_key
        key = key_secret.get_secret_value().strip() if key_secret is not None else ""
        if not key:
            raise ServiceUnavailableError(
                "Falta GOOGLE_DRIVE_TOKEN_ENCRYPTION_KEY en la configuracion del backend.",
                code="drive_encryption_key_missing",
            )
        return key

    def _encrypt(self, plaintext: str) -> str:
        return encrypt_secret(plaintext, self._require_encryption_key())

    def _decrypt(self, ciphertext: str) -> str:
        try:
            return decrypt_secret(ciphertext, self._require_encryption_key())
        except ValueError as exc:
            raise ServiceUnavailableError(
                f"No se pudo descifrar el token almacenado de Google Drive: {exc}",
                code="drive_token_decrypt_failed",
            ) from exc

    def _log_audit(
        self,
        *,
        user_id: str | None,
        source: str,
        action: str,
        actor_name: str,
        target_label: str,
        detail: str = "",
        project_id: str | None = None,
        file_id: str | None = None,
        status: str = "completed",
        error_detail: str | None = None,
    ) -> None:
        self._repository.create_audit_log(
            {
                "user_id": user_id,
                "source": source,
                "action": action,
                "actor_name": actor_name,
                "project_id": project_id,
                "file_id": file_id,
                "target_label": target_label,
                "detail": detail,
                "status": status,
                "error_detail": error_detail,
            }
        )

    async def _get_valid_access_token(
        self,
        user_id: str,
        scope: DriveScope,
    ) -> tuple[str, dict[str, Any]]:
        async with self._lock_for(user_id, scope):
            conn = self._repository.get_connection(user_id, scope)
            if conn is None or conn.get("status") != "connected":
                raise UnauthorizedError(
                    f"La cuenta Google Drive ({scope}) no esta conectada o requiere reconexion.",
                    code="google_drive_not_connected",
                )
            encrypted_access = conn.get("access_token_encrypted")
            if not encrypted_access:
                raise UnauthorizedError(
                    f"La conexion Google Drive ({scope}) no posee un access_token almacenado.",
                    code="google_drive_missing_token",
                )

            expires_at = ensure_utc(conn.get("token_expires_at"))
            now = utc_now()
            needs_refresh = (
                expires_at is None
                or (expires_at - now).total_seconds() < TOKEN_REFRESH_MARGIN_SECONDS
            )
            if not needs_refresh:
                return self._decrypt(encrypted_access), conn

            encrypted_refresh = conn.get("refresh_token_encrypted")
            if not encrypted_refresh:
                msg = "El access_token expiro y no hay refresh_token disponible. Reconecte su cuenta."
                self._repository.upsert_connection(
                    user_id=user_id,
                    scope=scope,
                    data={"status": "expired", "last_error": msg},
                )
                raise UnauthorizedError(msg, code="google_drive_token_expired")

            refresh_token = self._decrypt(encrypted_refresh)
            try:
                refreshed = await self._client.refresh_access_token(refresh_token=refresh_token)
            except AppError as exc:
                is_invalid_grant = (
                    exc.code == "invalid_grant" or exc.status_code in {400, 401}
                )
                if is_invalid_grant:
                    self._repository.upsert_connection(
                        user_id=user_id,
                        scope=scope,
                        data={"status": "expired", "last_error": exc.message},
                    )
                    raise UnauthorizedError(
                        f"La sesion de Google Drive ({scope}) expiro o fue revocada: {exc.message}",
                        code="google_drive_token_expired",
                        details=exc.details,
                    ) from exc
                raise

            update_data: dict[str, Any] = {
                "access_token_encrypted": self._encrypt(refreshed.access_token),
                "token_expires_at": utc_now() + timedelta(seconds=refreshed.expires_in),
                "status": "connected",
                "last_error": None,
            }
            if refreshed.refresh_token:
                update_data["refresh_token_encrypted"] = self._encrypt(refreshed.refresh_token)
            if refreshed.scope:
                update_data["scopes"] = refreshed.scope

            updated = self._repository.upsert_connection(
                user_id=user_id,
                scope=scope,
                data=update_data,
            )
            return refreshed.access_token, updated

    async def _get_corporate_token(self) -> tuple[str, dict[str, Any]]:
        corp = self._repository.get_active_corporate_connection()
        if corp is None:
            raise ServiceUnavailableError(
                "No hay una cuenta corporativa de Google Drive conectada.",
                code="corporate_drive_not_connected",
            )
        return await self._get_valid_access_token(str(corp["user_id"]), "corporate")

    # --- OAuth 2.0 y estado de conexion ---

    def start_oauth(
        self,
        user: CurrentUserResponse,
        scope: DriveScope,
    ) -> DriveOAuthStartResponse:
        if scope == "corporate":
            _ensure_admin(user)
        # Valida la clave Fernet antes de redirigir al usuario a Google.
        _ = self._require_encryption_key()
        state = secrets.token_urlsafe(32)
        verifier, challenge = _generate_pkce_pair()
        auth_url = self._client.build_authorization_url(
            state=state,
            code_challenge=challenge,
            scope=scope,
            login_hint=user.email,
        )
        self._repository.create_oauth_state(
            state_hash=_hash_state(state),
            scope=scope,
            user_id=str(user.id),
            code_verifier_encrypted=self._encrypt(verifier),
            expires_at=utc_now() + timedelta(minutes=OAUTH_STATE_TTL_MINUTES),
        )
        return DriveOAuthStartResponse(auth_url=auth_url, state=state)

    async def handle_oauth_callback(
        self,
        *,
        code: str,
        state: str,
    ) -> DriveConnectionResponse:
        if not code.strip() or not state.strip():
            raise AppError(
                "Faltan los parametros 'code' o 'state' en el callback OAuth.",
                code="invalid_oauth_callback",
                status_code=400,
            )
        state_record = self._repository.consume_oauth_state(_hash_state(state.strip()))
        if state_record is None:
            raise UnauthorizedError(
                "El estado OAuth es invalido, expiro o ya fue utilizado.",
                code="invalid_oauth_state",
            )

        user_id = str(state_record["user_id"])
        scope: DriveScope = state_record["scope"]
        code_verifier = self._decrypt(str(state_record["code_verifier_encrypted"]))
        tokens = await self._client.exchange_code_for_tokens(
            code=code.strip(),
            code_verifier=code_verifier,
        )

        existing = self._repository.get_connection(user_id, scope)
        data: dict[str, Any] = {
            "access_token_encrypted": self._encrypt(tokens.access_token),
            "google_email": tokens.google_email,
            "google_sub": tokens.google_sub,
            "scopes": tokens.scope,
            "status": "connected",
            "token_expires_at": utc_now() + timedelta(seconds=tokens.expires_in),
            "connected_at": utc_now(),
            "last_error": None,
        }
        if tokens.refresh_token:
            data["refresh_token_encrypted"] = self._encrypt(tokens.refresh_token)
        elif existing is not None and existing.get("refresh_token_encrypted"):
            data["refresh_token_encrypted"] = existing["refresh_token_encrypted"]

        saved = self._repository.upsert_connection(user_id=user_id, scope=scope, data=data)
        self._log_audit(
            user_id=user_id,
            source="admin" if scope == "corporate" else "usuario",
            action="drive.oauth_connected",
            actor_name=tokens.google_email or user_id,
            target_label=f"Drive ({scope})",
            detail=f"Cuenta vinculada: {tokens.google_email or 'desconocida'}",
        )
        return _connection_row_to_response(saved, scope)

    def get_connection(
        self,
        user: CurrentUserResponse,
        scope: DriveScope,
    ) -> DriveConnectionResponse:
        if scope == "corporate":
            row = self._repository.get_active_corporate_connection()
            if row is None and _is_admin(user):
                row = self._repository.get_connection(str(user.id), "corporate")
            return _connection_row_to_response(row, "corporate")
        row = self._repository.get_connection(str(user.id), "personal")
        return _connection_row_to_response(row, "personal")

    async def disconnect_connection(
        self,
        user: CurrentUserResponse,
        scope: DriveScope,
    ) -> dict[str, Any]:
        target_user_id = str(user.id)
        if scope == "corporate":
            _ensure_admin(user)
            corp = self._repository.get_active_corporate_connection()
            if corp is not None:
                target_user_id = str(corp["user_id"])

        existing = self._repository.get_connection(target_user_id, scope)
        revoke_warning: str | None = None
        if existing is not None:
            token_enc = existing.get("refresh_token_encrypted") or existing.get(
                "access_token_encrypted"
            )
            if token_enc:
                try:
                    raw_token = self._decrypt(str(token_enc))
                    await self._client.revoke_token(token=raw_token)
                except AppError as exc:
                    revoke_warning = exc.message
                    logger.warning("No se pudo revocar token en Google (%s): %s", scope, exc.message)

            self._repository.upsert_connection(
                user_id=target_user_id,
                scope=scope,
                data={
                    "status": "disconnected",
                    "access_token_encrypted": None,
                    "refresh_token_encrypted": None,
                    "token_expires_at": None,
                    "last_error": revoke_warning,
                },
            )
            self._log_audit(
                user_id=str(user.id),
                source="admin" if scope == "corporate" else "usuario",
                action="drive.oauth_disconnected",
                actor_name=user.full_name,
                target_label=f"Drive ({scope})",
                detail="Cuenta desconectada.",
                status="warning" if revoke_warning else "completed",
                error_detail=revoke_warning,
            )

        return {"ok": True, "scope": scope, "warning": revoke_warning}

    # --- Politicas de gobernanza y carpeta raiz corporativa ---

    def get_governance_settings(
        self,
        user: CurrentUserResponse,
    ) -> DriveGovernanceSettingsSchema:
        _ensure_admin(user)
        row = self._repository.get_governance_settings()
        return DriveGovernanceSettingsSchema(
            require_approval_by_default=row["require_approval_by_default"],
            send_google_share_email=row["send_google_share_email"],
            restrict_capri_to_approved_only=row["restrict_capri_to_approved_only"],
            soft_delete_only=row["soft_delete_only"],
            corporate_root_folder_id=row.get("corporate_root_folder_id"),
            corporate_root_folder_name=row["corporate_root_folder_name"],
        )

    def update_governance_settings(
        self,
        user: CurrentUserResponse,
        payload: DriveGovernanceSettingsSchema,
    ) -> DriveGovernanceSettingsSchema:
        _ensure_admin(user)
        updated = self._repository.save_governance_settings(
            {
                "require_approval_by_default": payload.require_approval_by_default,
                "send_google_share_email": payload.send_google_share_email,
                "restrict_capri_to_approved_only": payload.restrict_capri_to_approved_only,
                "soft_delete_only": payload.soft_delete_only,
                "corporate_root_folder_id": payload.corporate_root_folder_id,
                "corporate_root_folder_name": payload.corporate_root_folder_name,
            },
            updated_by=str(user.id),
        )
        self._log_audit(
            user_id=str(user.id),
            source="admin",
            action="drive.settings_updated",
            actor_name=user.full_name,
            target_label="Politicas de gobernanza",
            detail=f"Carpeta raiz: {updated['corporate_root_folder_name']}",
        )
        return DriveGovernanceSettingsSchema(
            require_approval_by_default=updated["require_approval_by_default"],
            send_google_share_email=updated["send_google_share_email"],
            restrict_capri_to_approved_only=updated["restrict_capri_to_approved_only"],
            soft_delete_only=updated["soft_delete_only"],
            corporate_root_folder_id=updated.get("corporate_root_folder_id"),
            corporate_root_folder_name=updated["corporate_root_folder_name"],
        )

    async def list_corporate_root_candidates(
        self,
        user: CurrentUserResponse,
    ) -> list[DriveFileItemSchema]:
        _ensure_admin(user)
        access_token, _ = await self._get_corporate_token()
        items = await self._client.list_children(
            access_token=access_token,
            folder_id="root",
            folders_only=True,
        )
        return [_item_to_schema(item) for item in items]

    async def select_corporate_root(
        self,
        user: CurrentUserResponse,
        payload: SelectCorporateRootRequest,
    ) -> DriveGovernanceSettingsSchema:
        _ensure_admin(user)
        access_token, corp_conn = await self._get_corporate_token()
        meta = await self._client.get_item_metadata(
            access_token=access_token,
            item_id=payload.root_folder_id,
        )
        if meta.mime_type != GOOGLE_FOLDER_MIME:
            raise AppError(
                "El elemento seleccionado no es una carpeta de Google Drive.",
                code="invalid_root_folder",
                status_code=400,
            )
        self._repository.upsert_connection(
            user_id=str(corp_conn["user_id"]),
            scope="corporate",
            data={
                "root_folder_id": meta.id,
                "root_folder_name": payload.root_folder_name or meta.name,
            },
        )
        updated = self._repository.save_governance_settings(
            {
                "corporate_root_folder_id": meta.id,
                "corporate_root_folder_name": payload.root_folder_name or meta.name,
            },
            updated_by=str(user.id),
        )
        self._log_audit(
            user_id=str(user.id),
            source="admin",
            action="drive.root_selected",
            actor_name=user.full_name,
            target_label=updated["corporate_root_folder_name"],
            detail=f"root_folder_id={meta.id}",
        )
        return DriveGovernanceSettingsSchema(
            require_approval_by_default=updated["require_approval_by_default"],
            send_google_share_email=updated["send_google_share_email"],
            restrict_capri_to_approved_only=updated["restrict_capri_to_approved_only"],
            soft_delete_only=updated["soft_delete_only"],
            corporate_root_folder_id=updated.get("corporate_root_folder_id"),
            corporate_root_folder_name=updated["corporate_root_folder_name"],
        )

    # --- Catalogo de proyectos y subcarpetas ---

    async def _sync_folder_tree(
        self,
        *,
        access_token: str,
        project_id: str,
        parent_drive_id: str,
        parent_node_id: str | None,
        depth: int,
        updated_by: str,
    ) -> int:
        if depth >= MAX_SYNC_DEPTH:
            return 0
        children = await self._client.list_children(
            access_token=access_token,
            folder_id=parent_drive_id,
            folders_only=True,
        )
        synced = 0
        for child in children:
            node = self._repository.upsert_catalog_node(
                project_id=project_id,
                drive_folder_id=child.id,
                parent_folder_id=parent_node_id,
                name=child.name,
                updated_by=updated_by,
            )
            synced += 1
            synced += await self._sync_folder_tree(
                access_token=access_token,
                project_id=project_id,
                parent_drive_id=child.id,
                parent_node_id=str(node["id"]),
                depth=depth + 1,
                updated_by=updated_by,
            )
        return synced

    async def sync_catalog(self, user: CurrentUserResponse) -> DriveSyncCatalogResponse:
        _ensure_admin(user)
        access_token, corp_conn = await self._get_corporate_token()
        settings_row = self._repository.get_governance_settings()
        root_folder_id = (
            settings_row.get("corporate_root_folder_id")
            or corp_conn.get("root_folder_id")
            or "root"
        )
        project_folders = await self._client.list_children(
            access_token=access_token,
            folder_id=str(root_folder_id),
            folders_only=True,
        )

        projects_synced = 0
        nodes_synced = 0
        for folder in project_folders:
            project = self._repository.upsert_catalog_project(
                drive_folder_id=folder.id,
                drive_folder_name=folder.name,
                published_by=str(user.id),
            )
            projects_synced += 1
            nodes_synced += await self._sync_folder_tree(
                access_token=access_token,
                project_id=str(project["id"]),
                parent_drive_id=folder.id,
                parent_node_id=None,
                depth=0,
                updated_by=str(user.id),
            )

        self._log_audit(
            user_id=str(user.id),
            source="admin",
            action="drive.catalog_synced",
            actor_name=user.full_name,
            target_label=f"Raiz {root_folder_id}",
            detail=f"{projects_synced} proyectos y {nodes_synced} subcarpetas sincronizadas.",
        )
        projects = self._repository.list_catalog_projects(only_visible=False)
        return DriveSyncCatalogResponse(
            root_folder_id=str(root_folder_id),
            projects_synced=projects_synced,
            nodes_synced=nodes_synced,
            projects=[DriveCatalogProjectSchema(**row) for row in projects],
        )

    def list_projects(self, user: CurrentUserResponse) -> list[DriveCatalogProjectSchema]:
        rows = self._repository.list_catalog_projects(only_visible=not _is_admin(user))
        return [DriveCatalogProjectSchema(**row) for row in rows]

    def update_project(
        self,
        user: CurrentUserResponse,
        project_id: str,
        payload: UpdateDriveProjectRequest,
    ) -> DriveCatalogProjectSchema:
        _ensure_admin(user)
        changes = payload.model_dump(exclude_unset=True)
        updated = self._repository.update_catalog_project(
            project_id,
            changes,
            updated_by=str(user.id),
        )
        if updated is None:
            raise NotFoundError("Proyecto no encontrado en el catalogo.", code="drive_project_not_found")
        self._log_audit(
            user_id=str(user.id),
            source="admin",
            action="drive.project_updated",
            actor_name=user.full_name,
            project_id=project_id,
            target_label=updated["display_name"],
            detail=f"Campos actualizados: {', '.join(sorted(changes.keys()))}",
        )
        return DriveCatalogProjectSchema(**updated)

    def list_project_nodes(
        self,
        user: CurrentUserResponse,
        project_id: str,
    ) -> list[DriveCatalogNodeSchema]:
        project = self._repository.get_catalog_project(project_id)
        if project is None:
            raise NotFoundError("Proyecto no encontrado.", code="drive_project_not_found")
        is_admin = _is_admin(user)
        if not is_admin and not bool(project.get("is_visible")):
            raise ForbiddenError("No tienes acceso a este proyecto.", code="drive_project_hidden")
        nodes = self._repository.list_catalog_nodes(project_id, only_visible=False)
        if not is_admin:
            nodes = _visible_nodes_with_ancestors(nodes)
        return [DriveCatalogNodeSchema(**node) for node in nodes]

    def toggle_node_visibility(
        self,
        user: CurrentUserResponse,
        node_id: str,
        is_visible: bool,
    ) -> DriveCatalogNodeSchema:
        _ensure_admin(user)
        updated = self._repository.set_catalog_node_visibility(
            node_id,
            is_visible=is_visible,
            updated_by=str(user.id),
        )
        if updated is None:
            raise NotFoundError("Subcarpeta no encontrada en el catalogo.", code="drive_node_not_found")
        self._log_audit(
            user_id=str(user.id),
            source="admin",
            action="drive.node_visibility_changed",
            actor_name=user.full_name,
            project_id=updated["project_id"],
            target_label=updated["name"],
            detail="Visible en catalogo" if is_visible else "Oculta del catalogo",
        )
        return DriveCatalogNodeSchema(**updated)

    # --- Membresias (transaccional Google-first) ---

    def list_memberships(
        self,
        user: CurrentUserResponse,
        *,
        project_id: str | None = None,
        active_only: bool = True,
    ) -> list[DriveMembershipSchema]:
        if _is_admin(user):
            rows = self._repository.list_memberships(
                project_id=project_id,
                active_only=active_only,
            )
        else:
            rows = self._repository.list_memberships(
                project_id=project_id,
                user_id=str(user.id),
                active_only=active_only,
            )
        return [_membership_row_to_schema(row) for row in rows]

    async def _grant_membership_internal(
        self,
        *,
        actor: CurrentUserResponse,
        project_id: str,
        scope_folder_id: str | None,
        user_id: str,
        google_email: str,
        role: DriveProjectRole,
        duration_days: int | None,
    ) -> dict[str, Any]:
        project = self._repository.get_catalog_project(project_id)
        if project is None:
            raise NotFoundError("Proyecto no encontrado.", code="drive_project_not_found")
        nodes = self._repository.list_catalog_nodes(project_id, only_visible=False)
        target_folder_ids, scope_label = _resolve_safe_share_targets(project, nodes, scope_folder_id)

        settings_row = self._repository.get_governance_settings()
        send_email = bool(settings_row.get("send_google_share_email", True))
        corp_token, _ = await self._get_corporate_token()

        # Ejecutar primero en Google Drive; si falla una carpeta posterior, revertir las ya creadas.
        created_refs: list[tuple[str, str]] = []
        try:
            for folder_id in target_folder_ids:
                perm = await self._client.create_permission(
                    access_token=corp_token,
                    folder_id=folder_id,
                    email=google_email,
                    role=role,
                    send_notification_email=send_email,
                )
                created_refs.append((folder_id, perm.id))
        except Exception as primary_exc:
            for created_folder_id, created_perm_id in created_refs:
                try:
                    await self._client.delete_permission(
                        access_token=corp_token,
                        folder_id=created_folder_id,
                        permission_id=created_perm_id,
                    )
                except Exception as cleanup_exc:
                    logger.error(
                        "Fallo al revertir permiso parcial %s en carpeta %s: %s",
                        created_perm_id,
                        created_folder_id,
                        cleanup_exc,
                    )
            raise primary_exc

        expires_at = (
            utc_now() + timedelta(days=int(duration_days)) if duration_days else None
        )
        membership = self._repository.create_membership(
            {
                "project_id": project_id,
                "scope_folder_id": scope_folder_id,
                "scope_label": scope_label,
                "user_id": user_id,
                "google_email": google_email,
                "role": role,
                "google_permission_id": _encode_permission_refs(created_refs),
                "status": "active",
                "expires_at": expires_at,
                "granted_by": str(actor.id),
            }
        )
        self._log_audit(
            user_id=str(actor.id),
            source="admin",
            action="drive.membership_granted",
            actor_name=actor.full_name,
            project_id=project_id,
            target_label=f"{google_email} ({scope_label})",
            detail=f"Rol={role}, carpetas compartidas={len(created_refs)}",
        )
        return membership

    async def grant_membership(
        self,
        user: CurrentUserResponse,
        payload: GrantMembershipRequest,
    ) -> DriveMembershipSchema:
        _ensure_admin(user)
        row = await self._grant_membership_internal(
            actor=user,
            project_id=payload.project_id,
            scope_folder_id=payload.scope_folder_id,
            user_id=payload.user_id,
            google_email=payload.google_email,
            role=payload.role,
            duration_days=payload.duration_days,
        )
        return _membership_row_to_schema(row)

    async def update_membership_role(
        self,
        user: CurrentUserResponse,
        membership_id: str,
        role: DriveProjectRole,
    ) -> DriveMembershipSchema:
        _ensure_admin(user)
        membership = self._repository.get_membership(membership_id)
        if membership is None:
            raise NotFoundError("Membresia no encontrada.", code="drive_membership_not_found")
        if membership["status"] != "active":
            raise ConflictError(
                "No se puede cambiar el rol de una membresia revocada.",
                code="drive_membership_revoked",
            )
        project = self._repository.get_catalog_project(str(membership["project_id"]))
        fallback_folder = str(project["drive_folder_id"]) if project else ""
        refs = _decode_permission_refs(membership.get("google_permission_id"), fallback_folder)

        corp_token, _ = await self._get_corporate_token()
        for folder_id, perm_id in refs:
            await self._client.update_permission(
                access_token=corp_token,
                folder_id=folder_id,
                permission_id=perm_id,
                role=role,
            )

        updated = self._repository.update_membership_role(membership_id, role)
        assert updated is not None
        self._log_audit(
            user_id=str(user.id),
            source="admin",
            action="drive.membership_role_updated",
            actor_name=user.full_name,
            project_id=updated["project_id"],
            target_label=f"{updated['google_email']} ({updated['scope_label']})",
            detail=f"Nuevo rol: {role}",
        )
        return _membership_row_to_schema(updated)

    async def revoke_membership(
        self,
        user: CurrentUserResponse,
        membership_id: str,
    ) -> DriveMembershipSchema:
        _ensure_admin(user)
        membership = self._repository.get_membership(membership_id)
        if membership is None:
            raise NotFoundError("Membresia no encontrada.", code="drive_membership_not_found")
        project = self._repository.get_catalog_project(str(membership["project_id"]))
        fallback_folder = str(project["drive_folder_id"]) if project else ""
        refs = _decode_permission_refs(membership.get("google_permission_id"), fallback_folder)

        notes: list[str] = []
        if refs:
            corp_token, _ = await self._get_corporate_token()
            for folder_id, perm_id in refs:
                try:
                    await self._client.delete_permission(
                        access_token=corp_token,
                        folder_id=folder_id,
                        permission_id=perm_id,
                    )
                except NotFoundError:
                    notes.append(f"Permiso {perm_id} ya no existia en carpeta {folder_id}.")

        revoked = self._repository.revoke_membership(membership_id)
        assert revoked is not None
        detail = "Acceso revocado en Google Drive y base de datos."
        if notes:
            detail = f"{detail} {' '.join(notes)}"
        self._log_audit(
            user_id=str(user.id),
            source="admin",
            action="drive.membership_revoked",
            actor_name=user.full_name,
            project_id=revoked["project_id"],
            target_label=f"{revoked['google_email']} ({revoked['scope_label']})",
            detail=detail,
            status="warning" if notes else "completed",
        )
        return _membership_row_to_schema(revoked)

    # --- Solicitudes de acceso ---

    def list_access_requests(
        self,
        user: CurrentUserResponse,
        *,
        project_id: str | None = None,
        status: DriveRequestStatus | None = None,
    ) -> list[DriveAccessRequestSchema]:
        if _is_admin(user):
            rows = self._repository.list_access_requests(project_id=project_id, status=status)
        else:
            rows = self._repository.list_access_requests(
                user_id=str(user.id),
                project_id=project_id,
                status=status,
            )
        return [_request_row_to_schema(row) for row in rows]

    def create_access_request(
        self,
        user: CurrentUserResponse,
        payload: CreateAccessRequestPayload,
    ) -> DriveAccessRequestSchema:
        conn = self._repository.get_connection(str(user.id), "personal")
        if conn is None or conn.get("status") != "connected" or not conn.get("google_email"):
            raise AppError(
                "Debes vincular tu cuenta Google personal antes de solicitar acceso a un proyecto.",
                code="personal_drive_required",
                status_code=400,
            )
        project = self._repository.get_catalog_project(payload.project_id)
        if project is None or not bool(project.get("is_visible")):
            raise NotFoundError(
                "El proyecto solicitado no esta disponible en el catalogo.",
                code="drive_project_not_found",
            )

        scope_label = "Todo lo visible del proyecto"
        if payload.scope_folder_id:
            nodes = self._repository.list_catalog_nodes(payload.project_id, only_visible=False)
            by_id, _ = _build_node_maps(nodes)
            target_node = by_id.get(payload.scope_folder_id)
            if target_node is None or not _is_effectively_visible(payload.scope_folder_id, by_id):
                raise NotFoundError(
                    "La subcarpeta solicitada no esta disponible en el catalogo.",
                    code="drive_node_not_found",
                )
            scope_label = str(target_node["name"])

        existing_pending = self._repository.list_access_requests(
            user_id=str(user.id),
            project_id=payload.project_id,
            status="pending",
        )
        if any(r.get("scope_folder_id") == payload.scope_folder_id for r in existing_pending):
            raise ConflictError(
                "Ya tienes una solicitud pendiente para este proyecto o subcarpeta.",
                code="duplicate_access_request",
            )

        created = self._repository.create_access_request(
            {
                "project_id": payload.project_id,
                "scope_folder_id": payload.scope_folder_id,
                "scope_label": scope_label,
                "user_id": str(user.id),
                "google_email": str(conn["google_email"]),
                "requested_role": payload.requested_role,
                "requested_duration_days": payload.requested_duration_days,
                "message": payload.message,
                "status": "pending",
            }
        )
        self._log_audit(
            user_id=str(user.id),
            source="usuario",
            action="drive.request_created",
            actor_name=user.full_name,
            project_id=payload.project_id,
            target_label=f"{project['display_name']} · {scope_label}",
            detail=f"Rol solicitado: {payload.requested_role}",
        )
        return _request_row_to_schema(created)

    async def approve_access_request(
        self,
        user: CurrentUserResponse,
        request_id: str,
    ) -> tuple[DriveAccessRequestSchema, DriveMembershipSchema]:
        _ensure_admin(user)
        req = self._repository.get_access_request(request_id)
        if req is None:
            raise NotFoundError("Solicitud no encontrada.", code="drive_request_not_found")
        if req["status"] != "pending":
            raise ConflictError(
                f"La solicitud ya fue resuelta con estado '{req['status']}'.",
                code="drive_request_already_resolved",
            )

        # Transaccional Google-first: si Google falla, la solicitud sigue pending.
        membership = await self._grant_membership_internal(
            actor=user,
            project_id=str(req["project_id"]),
            scope_folder_id=req.get("scope_folder_id"),
            user_id=str(req["user_id"]),
            google_email=str(req["google_email"]),
            role=req["requested_role"],
            duration_days=req.get("requested_duration_days"),
        )
        resolved = self._repository.resolve_access_request(
            request_id,
            status="approved",
            reviewed_by=str(user.id),
        )
        assert resolved is not None
        self._log_audit(
            user_id=str(user.id),
            source="admin",
            action="drive.request_approved",
            actor_name=user.full_name,
            project_id=resolved["project_id"],
            target_label=f"{resolved['google_email']} ({resolved['scope_label']})",
            detail=f"Solicitud aprobada con rol {resolved['requested_role']}",
        )
        return _request_row_to_schema(resolved), _membership_row_to_schema(membership)

    def reject_access_request(
        self,
        user: CurrentUserResponse,
        request_id: str,
        reason: str,
    ) -> DriveAccessRequestSchema:
        _ensure_admin(user)
        req = self._repository.get_access_request(request_id)
        if req is None:
            raise NotFoundError("Solicitud no encontrada.", code="drive_request_not_found")
        if req["status"] != "pending":
            raise ConflictError(
                f"La solicitud ya fue resuelta con estado '{req['status']}'.",
                code="drive_request_already_resolved",
            )
        resolved = self._repository.resolve_access_request(
            request_id,
            status="rejected",
            reviewed_by=str(user.id),
            rejection_reason=reason.strip(),
        )
        assert resolved is not None
        self._log_audit(
            user_id=str(user.id),
            source="admin",
            action="drive.request_rejected",
            actor_name=user.full_name,
            project_id=resolved["project_id"],
            target_label=f"{resolved['google_email']} ({resolved['scope_label']})",
            detail=f"Motivo: {reason.strip()}",
        )
        return _request_row_to_schema(resolved)

    def cancel_access_request(
        self,
        user: CurrentUserResponse,
        request_id: str,
    ) -> dict[str, Any]:
        deleted = self._repository.delete_pending_access_request(
            request_id,
            user_id=str(user.id),
        )
        if not deleted:
            raise NotFoundError(
                "No se encontro una solicitud pendiente perteneciente al usuario.",
                code="drive_request_not_found",
            )
        return {"ok": True, "id": request_id}

    # --- Archivos y carpetas (doble candado) ---

    async def _authorize_project_access(
        self,
        user: CurrentUserResponse,
        project_id: str,
        *,
        require_write: bool = False,
    ) -> tuple[str, dict[str, Any], bool]:
        project = self._repository.get_catalog_project(project_id)
        if project is None:
            raise NotFoundError("Proyecto no encontrado.", code="drive_project_not_found")
        if _is_admin(user):
            token, _ = await self._get_corporate_token()
            return token, project, True

        if not bool(project.get("is_visible")):
            raise ForbiddenError("El proyecto esta oculto en el catalogo.", code="drive_project_hidden")

        memberships = self._repository.list_memberships(
            project_id=project_id,
            user_id=str(user.id),
            active_only=True,
        )
        now = utc_now()
        valid = [
            m
            for m in memberships
            if m.get("expires_at") is None or ensure_utc(m["expires_at"]) > now
        ]
        if not valid:
            raise ForbiddenError(
                "No tienes una membresia activa para este proyecto.",
                code="drive_access_denied",
            )
        if require_write and not any(m.get("role") == "writer" for m in valid):
            raise ForbiddenError(
                "Tu acceso a este proyecto es de solo lectura.",
                code="drive_write_denied",
            )

        token, _ = await self._get_valid_access_token(str(user.id), "personal")
        return token, project, False

    async def list_project_files(
        self,
        user: CurrentUserResponse,
        project_id: str,
        *,
        folder_id: str | None = None,
        search_query: str | None = None,
    ) -> list[DriveFileItemSchema]:
        access_token, project, is_admin = await self._authorize_project_access(user, project_id)
        target_folder_id = folder_id.strip() if folder_id and folder_id.strip() else str(project["drive_folder_id"])

        hidden_drive_ids: set[str] = set()
        if not is_admin:
            nodes = self._repository.list_catalog_nodes(project_id, only_visible=False)
            by_id, _ = _build_node_maps(nodes)
            visible_drive_ids = {
                str(n["drive_folder_id"])
                for n in nodes
                if _is_effectively_visible(str(n["id"]), by_id)
            }
            for node in nodes:
                node_drive_id = str(node["drive_folder_id"])
                if node_drive_id not in visible_drive_ids:
                    hidden_drive_ids.add(node_drive_id)
            if target_folder_id in hidden_drive_ids:
                raise ForbiddenError(
                    "No tienes permiso para explorar una carpeta oculta.",
                    code="drive_node_hidden",
                )

        items = await self._client.list_children(
            access_token=access_token,
            folder_id=target_folder_id,
            search_query=search_query,
        )
        if hidden_drive_ids:
            items = [
                item
                for item in items
                if not (item.mime_type == GOOGLE_FOLDER_MIME and item.id in hidden_drive_ids)
            ]
        return [_item_to_schema(item) for item in items]

    async def create_project_folder(
        self,
        user: CurrentUserResponse,
        project_id: str,
        payload: CreateDriveFolderRequest,
    ) -> DriveFileItemSchema:
        access_token, project, is_admin = await self._authorize_project_access(
            user, project_id, require_write=True
        )
        parent_id = (
            payload.parent_folder_id.strip()
            if payload.parent_folder_id and payload.parent_folder_id.strip()
            else str(project["drive_folder_id"])
        )
        created = await self._client.create_folder(
            access_token=access_token,
            parent_folder_id=parent_id,
            name=payload.name,
        )
        self._log_audit(
            user_id=str(user.id),
            source="admin" if is_admin else "usuario",
            action="drive.folder_created",
            actor_name=user.full_name,
            project_id=project_id,
            file_id=created.id,
            target_label=created.name,
            detail=f"Creada dentro de {parent_id}",
        )
        return _item_to_schema(created)

    async def upload_project_file(
        self,
        user: CurrentUserResponse,
        project_id: str,
        *,
        folder_id: str | None,
        filename: str,
        content: bytes,
        mime_type: str,
    ) -> DriveFileItemSchema:
        if len(content) > MAX_UPLOAD_BYTES:
            raise AppError(
                f"El archivo excede el limite maximo permitido ({MAX_UPLOAD_BYTES // (1024 * 1024)} MB).",
                code="payload_too_large",
                status_code=413,
            )
        access_token, project, is_admin = await self._authorize_project_access(
            user, project_id, require_write=True
        )
        parent_id = folder_id.strip() if folder_id and folder_id.strip() else str(project["drive_folder_id"])
        uploaded = await self._client.upload_file(
            access_token=access_token,
            parent_folder_id=parent_id,
            filename=filename,
            content=content,
            mime_type=mime_type,
        )
        self._log_audit(
            user_id=str(user.id),
            source="admin" if is_admin else "usuario",
            action="drive.file_uploaded",
            actor_name=user.full_name,
            project_id=project_id,
            file_id=uploaded.id,
            target_label=uploaded.name,
            detail=f"{len(content)} bytes en {parent_id}",
        )
        return _item_to_schema(uploaded)

    async def download_project_file(
        self,
        user: CurrentUserResponse,
        project_id: str,
        file_id: str,
    ) -> tuple[bytes, str, str]:
        access_token, _, is_admin = await self._authorize_project_access(user, project_id)
        data, filename, mime_type = await self._client.download_file(
            access_token=access_token,
            file_id=file_id,
        )
        self._log_audit(
            user_id=str(user.id),
            source="admin" if is_admin else "usuario",
            action="drive.file_downloaded",
            actor_name=user.full_name,
            project_id=project_id,
            file_id=file_id,
            target_label=filename,
            detail=f"{len(data)} bytes",
        )
        return data, filename, mime_type

    async def rename_project_item(
        self,
        user: CurrentUserResponse,
        project_id: str,
        item_id: str,
        payload: RenameDriveItemRequest,
    ) -> DriveFileItemSchema:
        access_token, _, is_admin = await self._authorize_project_access(
            user, project_id, require_write=True
        )
        updated = await self._client.rename_or_trash_item(
            access_token=access_token,
            item_id=item_id,
            new_name=payload.new_name,
        )
        self._log_audit(
            user_id=str(user.id),
            source="admin" if is_admin else "usuario",
            action="drive.item_renamed",
            actor_name=user.full_name,
            project_id=project_id,
            file_id=item_id,
            target_label=updated.name,
            detail="Elemento renombrado en Google Drive.",
        )
        return _item_to_schema(updated)

    async def trash_project_item(
        self,
        user: CurrentUserResponse,
        project_id: str,
        item_id: str,
    ) -> DriveFileItemSchema:
        access_token, _, is_admin = await self._authorize_project_access(
            user, project_id, require_write=True
        )
        trashed = await self._client.rename_or_trash_item(
            access_token=access_token,
            item_id=item_id,
            trashed=True,
        )
        self._log_audit(
            user_id=str(user.id),
            source="admin" if is_admin else "usuario",
            action="drive.item_trashed",
            actor_name=user.full_name,
            project_id=project_id,
            file_id=item_id,
            target_label=trashed.name,
            detail="Elemento movido a la papelera (reversible).",
        )
        return _item_to_schema(trashed)

    # --- Auditoria ---

    def list_audit_logs(
        self,
        user: CurrentUserResponse,
        *,
        project_id: str | None = None,
        limit: int = 100,
    ) -> list[DriveAuditLogSchema]:
        if _is_admin(user):
            rows = self._repository.list_audit_logs(project_id=project_id, limit=limit)
        else:
            rows = self._repository.list_audit_logs(
                user_id=str(user.id),
                project_id=project_id,
                limit=limit,
            )
        return [_audit_row_to_schema(row) for row in rows]

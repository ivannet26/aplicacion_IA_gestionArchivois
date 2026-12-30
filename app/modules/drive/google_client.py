"""Adaptador HTTP asincrono para OAuth 2.0 (PKCE S256) y Google Drive API v3."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import re
from typing import Any
from urllib.parse import urlencode
from uuid import uuid4

import httpx

from app.core.config import Settings
from app.core.exceptions import (
    AppError,
    ForbiddenError,
    NotFoundError,
    ServiceUnavailableError,
    UnauthorizedError,
)
from app.modules.drive.ports import (
    GoogleDriveItem,
    GoogleDrivePermission,
    GoogleOAuthTokens,
)
from app.modules.drive.schemas import DriveProjectRole, DriveScope

GOOGLE_AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
GOOGLE_REVOKE_URL = "https://oauth2.googleapis.com/revoke"
GOOGLE_USERINFO_URL = "https://openidconnect.googleapis.com/v1/userinfo"
GOOGLE_DRIVE_API_BASE = "https://www.googleapis.com/drive/v3"
GOOGLE_DRIVE_UPLOAD_BASE = "https://www.googleapis.com/upload/drive/v3"
GOOGLE_DRIVE_SCOPES = "openid email profile https://www.googleapis.com/auth/drive"
GOOGLE_FOLDER_MIME = "application/vnd.google-apps.folder"
_DRIVE_ITEM_FIELDS = "id,name,mimeType,size,parents,modifiedTime,webViewLink,trashed"
_DRIVE_ID_PATTERN = re.compile(r"^[A-Za-z0-9._-]+$")
_MAX_LIST_PAGES = 10


def _escape_drive_query(value: str) -> str:
    """Escapa comillas simples y barras invertidas para el parametro ``q`` de Drive v3."""
    return value.replace("\\", "\\\\").replace("'", "\\'")


def _validate_drive_id(value: str, field_name: str = "drive_id") -> str:
    """Valida identificadores de Google Drive para prevenir inyeccion en rutas o queries."""
    cleaned = value.strip()
    if not cleaned or not _DRIVE_ID_PATTERN.fullmatch(cleaned):
        raise AppError(
            f"El identificador '{field_name}' no tiene un formato valido de Google Drive.",
            code="invalid_drive_id",
            status_code=400,
            details={"field": field_name, "value": value[:64]},
        )
    return cleaned


def _parse_iso_datetime(raw: str | None) -> datetime | None:
    if not raw:
        return None
    normalized = raw.replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _parse_drive_item(raw: dict[str, Any]) -> GoogleDriveItem:
    raw_size = raw.get("size")
    size_value: int | None = None
    if raw_size is not None and raw_size != "":
        try:
            size_value = int(raw_size)
        except (TypeError, ValueError):
            size_value = None

    parents_raw = raw.get("parents") or []
    parents = tuple(str(parent_id) for parent_id in parents_raw)

    return GoogleDriveItem(
        id=str(raw["id"]),
        name=str(raw.get("name", "")),
        mime_type=str(raw.get("mimeType", "application/octet-stream")),
        size=size_value,
        parents=parents,
        modified_time=_parse_iso_datetime(raw.get("modifiedTime")),
        web_view_link=str(raw["webViewLink"]) if raw.get("webViewLink") else None,
        trashed=bool(raw.get("trashed", False)),
    )


def _parse_permission(raw: dict[str, Any]) -> GoogleDrivePermission:
    return GoogleDrivePermission(
        id=str(raw["id"]),
        role=str(raw.get("role", "reader")),
        type=str(raw.get("type", "user")),
        email_address=str(raw["emailAddress"]) if raw.get("emailAddress") else None,
    )


def _extract_google_error_info(response: httpx.Response) -> tuple[str | None, str, Any]:
    """Extrae (codigo_upstream, mensaje, payload) para ambos formatos de error de Google."""
    try:
        payload = response.json()
    except ValueError:
        text = response.text.strip()[:400] or response.reason_phrase or "Respuesta vacia"
        return None, text, {"raw": text}

    if isinstance(payload, dict):
        error_field = payload.get("error")
        if isinstance(error_field, dict):
            code = error_field.get("status") or error_field.get("reason")
            message = str(error_field.get("message") or response.reason_phrase or "Error de Google Drive")
            errors_list = error_field.get("errors")
            if not code and isinstance(errors_list, list) and errors_list:
                first_err = errors_list[0]
                if isinstance(first_err, dict):
                    code = first_err.get("reason")
            return (str(code) if code else None), message, payload
        if isinstance(error_field, str):
            description = payload.get("error_description")
            message = f"{error_field}: {description}" if description else error_field
            return error_field, message, payload

    return None, str(payload)[:400], payload


def _raise_for_google_error(response: httpx.Response, *, operation: str) -> None:
    """Convierte respuestas HTTP de error de Google en excepciones explicitas del backend."""
    if response.is_success:
        return

    upstream_code, upstream_message, payload = _extract_google_error_info(response)
    status_code = response.status_code
    message = (
        f"Google Drive API fallo en {operation} (HTTP {status_code}): {upstream_message}"
    )
    details = {
        "operation": operation,
        "upstream_status": status_code,
        "upstream_code": upstream_code,
        "upstream_body": payload,
    }

    if status_code == 401:
        raise UnauthorizedError(
            message,
            code=upstream_code or "google_drive_unauthorized",
            details=details,
        )
    if status_code == 403:
        raise ForbiddenError(
            message,
            code=upstream_code or "google_drive_forbidden",
            details=details,
        )
    if status_code == 404:
        raise NotFoundError(
            message,
            code=upstream_code or "google_drive_not_found",
            details=details,
        )
    if status_code >= 500:
        raise ServiceUnavailableError(
            message,
            code=upstream_code or "google_drive_upstream_error",
            details=details,
        )
    raise AppError(
        message,
        code=upstream_code or "google_drive_error",
        status_code=status_code,
        details=details,
    )


def _auth_headers(access_token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {access_token}"}


def _build_multipart_related_body(
    metadata: dict[str, Any],
    content: bytes,
    mime_type: str,
) -> tuple[bytes, str]:
    """Construye un cuerpo multipart/related (RFC 2387) para subidas con metadata."""
    boundary = f"gm-drive-{uuid4().hex}"
    meta_bytes = json.dumps(metadata, ensure_ascii=False).encode("utf-8")
    body = b"".join(
        [
            f"--{boundary}\r\n".encode("ascii"),
            b"Content-Type: application/json; charset=UTF-8\r\n\r\n",
            meta_bytes,
            f"\r\n--{boundary}\r\n".encode("ascii"),
            f"Content-Type: {mime_type or 'application/octet-stream'}\r\n\r\n".encode("utf-8"),
            content,
            f"\r\n--{boundary}--\r\n".encode("ascii"),
        ]
    )
    return body, f"multipart/related; boundary={boundary}"


class GoogleDriveClient:
    """Implementacion HTTP de ``GoogleDriveClientPort`` usando ``httpx.AsyncClient``."""

    def __init__(
        self,
        settings: Settings,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._settings = settings
        self._transport = transport

    def _build_http_client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            timeout=self._settings.google_drive_timeout_seconds,
            transport=self._transport,
        )

    def _require_oauth_credentials(self) -> tuple[str, str]:
        client_id = (self._settings.google_drive_client_id or "").strip()
        secret_obj = self._settings.google_drive_client_secret
        client_secret = secret_obj.get_secret_value().strip() if secret_obj is not None else ""
        if not client_id or not client_secret:
            raise ServiceUnavailableError(
                "Faltan GOOGLE_DRIVE_CLIENT_ID o GOOGLE_DRIVE_CLIENT_SECRET en la configuracion del backend.",
                code="google_drive_not_configured",
            )
        return client_id, client_secret

    async def _send(
        self,
        client: httpx.AsyncClient,
        method: str,
        url: str,
        *,
        operation: str,
        **kwargs: Any,
    ) -> httpx.Response:
        try:
            return await client.request(method, url, **kwargs)
        except httpx.RequestError as exc:
            raise ServiceUnavailableError(
                f"Error de red en {operation} ({type(exc).__name__}): {exc}",
                code="google_drive_network_error",
                details={"operation": operation, "exception_type": type(exc).__name__},
            ) from exc

    # --- OAuth 2.0 + PKCE S256 ---

    def build_authorization_url(
        self,
        *,
        state: str,
        code_challenge: str,
        scope: DriveScope,
        login_hint: str | None = None,
    ) -> str:
        _ = scope  # Ambos ambitos usan el mismo scope de Google Drive API v3.
        client_id, _ = self._require_oauth_credentials()
        params: dict[str, str] = {
            "client_id": client_id,
            "redirect_uri": self._settings.google_drive_redirect_uri,
            "response_type": "code",
            "scope": GOOGLE_DRIVE_SCOPES,
            "access_type": "offline",
            "prompt": "consent",
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
            "state": state,
        }
        if login_hint:
            params["login_hint"] = login_hint
        return f"{GOOGLE_AUTH_URL}?{urlencode(params)}"

    async def exchange_code_for_tokens(
        self,
        *,
        code: str,
        code_verifier: str,
    ) -> GoogleOAuthTokens:
        client_id, client_secret = self._require_oauth_credentials()
        async with self._build_http_client() as client:
            token_resp = await self._send(
                client,
                "POST",
                GOOGLE_TOKEN_URL,
                operation="oauth.exchange_code",
                data={
                    "code": code,
                    "client_id": client_id,
                    "client_secret": client_secret,
                    "redirect_uri": self._settings.google_drive_redirect_uri,
                    "grant_type": "authorization_code",
                    "code_verifier": code_verifier,
                },
            )
            _raise_for_google_error(token_resp, operation="oauth.exchange_code")
            token_payload = token_resp.json()
            access_token = str(token_payload["access_token"])

            userinfo_resp = await self._send(
                client,
                "GET",
                GOOGLE_USERINFO_URL,
                operation="oauth.userinfo",
                headers=_auth_headers(access_token),
            )
            _raise_for_google_error(userinfo_resp, operation="oauth.userinfo")
            userinfo = userinfo_resp.json()

        return GoogleOAuthTokens(
            access_token=access_token,
            refresh_token=str(token_payload["refresh_token"])
            if token_payload.get("refresh_token")
            else None,
            expires_in=int(token_payload.get("expires_in", 3600)),
            scope=str(token_payload.get("scope", "")),
            token_type=str(token_payload.get("token_type", "Bearer")),
            google_email=str(userinfo["email"]) if userinfo.get("email") else None,
            google_sub=str(userinfo["sub"]) if userinfo.get("sub") else None,
        )

    async def refresh_access_token(
        self,
        *,
        refresh_token: str,
    ) -> GoogleOAuthTokens:
        client_id, client_secret = self._require_oauth_credentials()
        async with self._build_http_client() as client:
            resp = await self._send(
                client,
                "POST",
                GOOGLE_TOKEN_URL,
                operation="oauth.refresh_token",
                data={
                    "client_id": client_id,
                    "client_secret": client_secret,
                    "refresh_token": refresh_token,
                    "grant_type": "refresh_token",
                },
            )
            _raise_for_google_error(resp, operation="oauth.refresh_token")
            payload = resp.json()

        return GoogleOAuthTokens(
            access_token=str(payload["access_token"]),
            refresh_token=str(payload["refresh_token"]) if payload.get("refresh_token") else None,
            expires_in=int(payload.get("expires_in", 3600)),
            scope=str(payload.get("scope", "")),
            token_type=str(payload.get("token_type", "Bearer")),
            google_email=None,
            google_sub=None,
        )

    async def revoke_token(self, *, token: str) -> None:
        async with self._build_http_client() as client:
            resp = await self._send(
                client,
                "POST",
                GOOGLE_REVOKE_URL,
                operation="oauth.revoke_token",
                data={"token": token},
            )
        if resp.is_success:
            return
        if resp.status_code == 400:
            upstream_code, _, _ = _extract_google_error_info(resp)
            if upstream_code == "invalid_token":
                return
        _raise_for_google_error(resp, operation="oauth.revoke_token")

    # --- Archivos y carpetas (Google Drive API v3) ---

    async def list_children(
        self,
        *,
        access_token: str,
        folder_id: str,
        folders_only: bool = False,
        search_query: str | None = None,
    ) -> list[GoogleDriveItem]:
        safe_folder_id = _validate_drive_id(folder_id, "folder_id")
        query_parts = [f"'{_escape_drive_query(safe_folder_id)}' in parents", "trashed = false"]
        if folders_only:
            query_parts.append(f"mimeType = '{GOOGLE_FOLDER_MIME}'")
        if search_query and search_query.strip():
            escaped_search = _escape_drive_query(search_query.strip())
            query_parts.append(f"name contains '{escaped_search}'")
        q_string = " and ".join(query_parts)

        items: list[GoogleDriveItem] = []
        page_token: str | None = None

        async with self._build_http_client() as client:
            for _ in range(_MAX_LIST_PAGES):
                params: dict[str, Any] = {
                    "q": q_string,
                    "fields": f"nextPageToken,files({_DRIVE_ITEM_FIELDS})",
                    "pageSize": 100,
                    "orderBy": "folder,name",
                }
                if page_token:
                    params["pageToken"] = page_token

                resp = await self._send(
                    client,
                    "GET",
                    f"{GOOGLE_DRIVE_API_BASE}/files",
                    operation="drive.list_children",
                    headers=_auth_headers(access_token),
                    params=params,
                )
                _raise_for_google_error(resp, operation="drive.list_children")
                payload = resp.json()
                for raw_file in payload.get("files", []):
                    items.append(_parse_drive_item(raw_file))
                page_token = payload.get("nextPageToken")
                if not page_token:
                    break

        return items

    async def get_item_metadata(
        self,
        *,
        access_token: str,
        item_id: str,
    ) -> GoogleDriveItem:
        safe_id = _validate_drive_id(item_id, "item_id")
        async with self._build_http_client() as client:
            resp = await self._send(
                client,
                "GET",
                f"{GOOGLE_DRIVE_API_BASE}/files/{safe_id}",
                operation="drive.get_item_metadata",
                headers=_auth_headers(access_token),
                params={"fields": _DRIVE_ITEM_FIELDS},
            )
            _raise_for_google_error(resp, operation="drive.get_item_metadata")
            return _parse_drive_item(resp.json())

    async def create_folder(
        self,
        *,
        access_token: str,
        parent_folder_id: str,
        name: str,
    ) -> GoogleDriveItem:
        safe_parent_id = _validate_drive_id(parent_folder_id, "parent_folder_id")
        clean_name = name.strip()
        if not clean_name:
            raise AppError(
                "El nombre de la carpeta no puede estar vacio.",
                code="invalid_folder_name",
                status_code=400,
            )
        async with self._build_http_client() as client:
            resp = await self._send(
                client,
                "POST",
                f"{GOOGLE_DRIVE_API_BASE}/files",
                operation="drive.create_folder",
                headers=_auth_headers(access_token),
                params={"fields": _DRIVE_ITEM_FIELDS},
                json={
                    "name": clean_name,
                    "mimeType": GOOGLE_FOLDER_MIME,
                    "parents": [safe_parent_id],
                },
            )
            _raise_for_google_error(resp, operation="drive.create_folder")
            return _parse_drive_item(resp.json())

    async def upload_file(
        self,
        *,
        access_token: str,
        parent_folder_id: str,
        filename: str,
        content: bytes,
        mime_type: str,
    ) -> GoogleDriveItem:
        safe_parent_id = _validate_drive_id(parent_folder_id, "parent_folder_id")
        clean_name = filename.strip() or "archivo"
        effective_mime = (mime_type or "application/octet-stream").strip()
        metadata = {"name": clean_name, "parents": [safe_parent_id]}
        body, content_type = _build_multipart_related_body(metadata, content, effective_mime)

        headers = _auth_headers(access_token)
        headers["Content-Type"] = content_type

        async with self._build_http_client() as client:
            resp = await self._send(
                client,
                "POST",
                f"{GOOGLE_DRIVE_UPLOAD_BASE}/files",
                operation="drive.upload_file",
                headers=headers,
                params={"uploadType": "multipart", "fields": _DRIVE_ITEM_FIELDS},
                content=body,
            )
            _raise_for_google_error(resp, operation="drive.upload_file")
            return _parse_drive_item(resp.json())

    async def download_file(
        self,
        *,
        access_token: str,
        file_id: str,
    ) -> tuple[bytes, str, str]:
        safe_id = _validate_drive_id(file_id, "file_id")
        item = await self.get_item_metadata(access_token=access_token, item_id=safe_id)
        is_google_native = item.mime_type.startswith("application/vnd.google-apps.")

        async with self._build_http_client() as client:
            if is_google_native:
                resp = await self._send(
                    client,
                    "GET",
                    f"{GOOGLE_DRIVE_API_BASE}/files/{safe_id}/export",
                    operation="drive.export_file",
                    headers=_auth_headers(access_token),
                    params={"mimeType": "application/pdf"},
                )
                _raise_for_google_error(resp, operation="drive.export_file")
                filename = item.name if item.name.lower().endswith(".pdf") else f"{item.name}.pdf"
                return resp.content, filename, "application/pdf"

            resp = await self._send(
                client,
                "GET",
                f"{GOOGLE_DRIVE_API_BASE}/files/{safe_id}",
                operation="drive.download_file",
                headers=_auth_headers(access_token),
                params={"alt": "media"},
            )
            _raise_for_google_error(resp, operation="drive.download_file")
            return resp.content, item.name, item.mime_type

    async def rename_or_trash_item(
        self,
        *,
        access_token: str,
        item_id: str,
        new_name: str | None = None,
        trashed: bool | None = None,
    ) -> GoogleDriveItem:
        safe_id = _validate_drive_id(item_id, "item_id")
        body: dict[str, Any] = {}
        if new_name is not None:
            cleaned = new_name.strip()
            if not cleaned:
                raise AppError(
                    "El nuevo nombre no puede estar vacio.",
                    code="invalid_item_name",
                    status_code=400,
                )
            body["name"] = cleaned
        if trashed is not None:
            body["trashed"] = bool(trashed)
        if not body:
            raise AppError(
                "Debe indicar new_name o trashed para actualizar el elemento en Google Drive.",
                code="empty_drive_patch",
                status_code=400,
            )

        async with self._build_http_client() as client:
            resp = await self._send(
                client,
                "PATCH",
                f"{GOOGLE_DRIVE_API_BASE}/files/{safe_id}",
                operation="drive.rename_or_trash_item",
                headers=_auth_headers(access_token),
                params={"fields": _DRIVE_ITEM_FIELDS},
                json=body,
            )
            _raise_for_google_error(resp, operation="drive.rename_or_trash_item")
            return _parse_drive_item(resp.json())

    # --- Permisos reales de comparticion en Google Drive ---

    async def create_permission(
        self,
        *,
        access_token: str,
        folder_id: str,
        email: str,
        role: DriveProjectRole,
        send_notification_email: bool = True,
    ) -> GoogleDrivePermission:
        safe_folder_id = _validate_drive_id(folder_id, "folder_id")
        clean_email = email.strip()
        if not clean_email:
            raise AppError(
                "El correo Google es obligatorio para compartir la carpeta.",
                code="invalid_google_email",
                status_code=400,
            )
        async with self._build_http_client() as client:
            resp = await self._send(
                client,
                "POST",
                f"{GOOGLE_DRIVE_API_BASE}/files/{safe_folder_id}/permissions",
                operation="drive.create_permission",
                headers=_auth_headers(access_token),
                params={
                    "sendNotificationEmail": "true" if send_notification_email else "false",
                    "fields": "id,role,type,emailAddress",
                },
                json={
                    "type": "user",
                    "role": role,
                    "emailAddress": clean_email,
                },
            )
            _raise_for_google_error(resp, operation="drive.create_permission")
            return _parse_permission(resp.json())

    async def update_permission(
        self,
        *,
        access_token: str,
        folder_id: str,
        permission_id: str,
        role: DriveProjectRole,
    ) -> GoogleDrivePermission:
        safe_folder_id = _validate_drive_id(folder_id, "folder_id")
        safe_perm_id = _validate_drive_id(permission_id, "permission_id")
        async with self._build_http_client() as client:
            resp = await self._send(
                client,
                "PATCH",
                f"{GOOGLE_DRIVE_API_BASE}/files/{safe_folder_id}/permissions/{safe_perm_id}",
                operation="drive.update_permission",
                headers=_auth_headers(access_token),
                params={"fields": "id,role,type,emailAddress"},
                json={"role": role},
            )
            _raise_for_google_error(resp, operation="drive.update_permission")
            return _parse_permission(resp.json())

    async def delete_permission(
        self,
        *,
        access_token: str,
        folder_id: str,
        permission_id: str,
    ) -> None:
        safe_folder_id = _validate_drive_id(folder_id, "folder_id")
        safe_perm_id = _validate_drive_id(permission_id, "permission_id")
        async with self._build_http_client() as client:
            resp = await self._send(
                client,
                "DELETE",
                f"{GOOGLE_DRIVE_API_BASE}/files/{safe_folder_id}/permissions/{safe_perm_id}",
                operation="drive.delete_permission",
                headers=_auth_headers(access_token),
            )
            _raise_for_google_error(resp, operation="drive.delete_permission")

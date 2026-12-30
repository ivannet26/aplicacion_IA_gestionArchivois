"""Endpoints FastAPI para gobernanza, OAuth 2.0 y operaciones de Google Drive."""

from __future__ import annotations

import html
from typing import Annotated
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, File, Form, Query, Response, UploadFile
from fastapi.responses import HTMLResponse

from app.core.config import Settings, get_settings
from app.core.container import get_drive_service as build_drive_service
from app.core.dependencies import ActiveUserDep
from app.core.exceptions import AppError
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
    DriveOAuthStartRequest,
    DriveOAuthStartResponse,
    DriveRequestStatus,
    DriveScope,
    DriveSyncCatalogResponse,
    GrantMembershipRequest,
    RejectAccessRequestPayload,
    RenameDriveItemRequest,
    SelectCorporateRootRequest,
    ToggleNodeVisibilityRequest,
    UpdateDriveProjectRequest,
    UpdateMembershipRoleRequest,
)
from app.modules.drive.service import DriveService

router = APIRouter(prefix="/drive", tags=["drive"])


def get_drive_service(
    settings: Annotated[Settings, Depends(get_settings)],
) -> DriveService:
    """Fabrica del servicio delegada al Composition Root y sobre-escribible en pytest."""
    return build_drive_service(settings)


DriveServiceDep = Annotated[DriveService, Depends(get_drive_service)]


def _render_oauth_callback_html(
    *,
    success: bool,
    title: str,
    message: str,
    scope: str = "",
    email: str = "",
) -> str:
    status_param = "ok" if success else "error"
    deep_link_params = urlencode(
        {
            "status": status_param,
            "scope": scope,
            "email": email,
            "message": message,
        }
    )
    deep_link = f"gm-ingenieros://drive-oauth?{deep_link_params}"
    safe_title = html.escape(title)
    safe_message = html.escape(message)
    safe_link = html.escape(deep_link, quote=True)
    accent = "#10b981" if success else "#ef4444"
    return (
        "<!doctype html><html lang='es'><head><meta charset='utf-8'>"
        f"<title>{safe_title}</title>"
        "<style>body{font-family:system-ui,-apple-system,sans-serif;background:#0f0d1a;"
        "color:#f1f5f9;display:flex;min-height:100vh;align-items:center;justify-content:center;"
        "margin:0;padding:24px}.card{max-width:460px;background:#1a162b;border:1px solid "
        f"{accent}55;border-radius:16px;padding:28px;text-align:center}}"
        f"h1{{font-size:20px;margin:0 0 12px;color:{accent}}}"
        "p{color:#cbd5e1;line-height:1.5;margin:0 0 20px}"
        f"a{{display:inline-block;background:{accent};color:#0b101b;text-decoration:none;"
        "font-weight:600;padding:10px 18px;border-radius:999px}</style></head><body>"
        f"<div class='card'><h1>{safe_title}</h1><p>{safe_message}</p>"
        f"<a href='{safe_link}'>Volver a GM Workspace</a></div></body></html>"
    )


# --- OAuth 2.0 y conexiones ---

@router.post("/oauth/start", response_model=DriveOAuthStartResponse)
async def start_drive_oauth(
    payload: DriveOAuthStartRequest,
    current_user: ActiveUserDep,
    service: DriveServiceDep,
) -> DriveOAuthStartResponse:
    return service.start_oauth(current_user, payload.scope)


@router.get("/oauth/callback", response_class=HTMLResponse)
async def drive_oauth_callback(
    service: DriveServiceDep,
    code: str | None = Query(default=None),
    state: str | None = Query(default=None),
    error: str | None = Query(default=None),
    error_description: str | None = Query(default=None),
) -> HTMLResponse:
    if error:
        detail = f"{error}: {error_description}" if error_description else error
        return HTMLResponse(
            content=_render_oauth_callback_html(
                success=False,
                title="Autorizacion cancelada o rechazada",
                message=detail,
            ),
            status_code=400,
        )
    try:
        conn = await service.handle_oauth_callback(code=code or "", state=state or "")
    except AppError as exc:
        return HTMLResponse(
            content=_render_oauth_callback_html(
                success=False,
                title="No se pudo completar la vinculacion",
                message=f"[{exc.code}] {exc.message}",
            ),
            status_code=exc.status_code,
        )
    return HTMLResponse(
        content=_render_oauth_callback_html(
            success=True,
            title="Google Drive vinculado correctamente",
            message=f"Cuenta conectada: {conn.google_email or 'OK'}. Ya puedes volver a la aplicacion.",
            scope=conn.scope,
            email=conn.google_email or "",
        ),
        status_code=200,
    )


@router.get("/connection", response_model=DriveConnectionResponse)
async def get_drive_connection(
    current_user: ActiveUserDep,
    service: DriveServiceDep,
    scope: DriveScope = Query(default="personal"),
) -> DriveConnectionResponse:
    return service.get_connection(current_user, scope)


@router.delete("/connection")
async def disconnect_drive_connection(
    current_user: ActiveUserDep,
    service: DriveServiceDep,
    scope: DriveScope = Query(default="personal"),
) -> dict[str, object]:
    return await service.disconnect_connection(current_user, scope)


# --- Administracion de gobernanza y catalogo ---

@router.get(
    "/admin/settings",
    response_model=DriveGovernanceSettingsSchema,
    response_model_by_alias=True,
)
async def get_drive_governance_settings(
    current_user: ActiveUserDep,
    service: DriveServiceDep,
) -> DriveGovernanceSettingsSchema:
    return service.get_governance_settings(current_user)


@router.put(
    "/admin/settings",
    response_model=DriveGovernanceSettingsSchema,
    response_model_by_alias=True,
)
async def update_drive_governance_settings(
    payload: DriveGovernanceSettingsSchema,
    current_user: ActiveUserDep,
    service: DriveServiceDep,
) -> DriveGovernanceSettingsSchema:
    return service.update_governance_settings(current_user, payload)


@router.get(
    "/admin/root-folders",
    response_model=list[DriveFileItemSchema],
    response_model_by_alias=True,
)
async def list_corporate_root_folders(
    current_user: ActiveUserDep,
    service: DriveServiceDep,
) -> list[DriveFileItemSchema]:
    return await service.list_corporate_root_candidates(current_user)


@router.put(
    "/admin/root-folder",
    response_model=DriveGovernanceSettingsSchema,
    response_model_by_alias=True,
)
async def select_corporate_root_folder(
    payload: SelectCorporateRootRequest,
    current_user: ActiveUserDep,
    service: DriveServiceDep,
) -> DriveGovernanceSettingsSchema:
    return await service.select_corporate_root(current_user, payload)


@router.post(
    "/admin/sync",
    response_model=DriveSyncCatalogResponse,
    response_model_by_alias=True,
)
async def sync_drive_catalog(
    current_user: ActiveUserDep,
    service: DriveServiceDep,
) -> DriveSyncCatalogResponse:
    return await service.sync_catalog(current_user)


@router.patch(
    "/admin/projects/{project_id}",
    response_model=DriveCatalogProjectSchema,
    response_model_by_alias=True,
)
async def update_drive_catalog_project(
    project_id: str,
    payload: UpdateDriveProjectRequest,
    current_user: ActiveUserDep,
    service: DriveServiceDep,
) -> DriveCatalogProjectSchema:
    return service.update_project(current_user, project_id, payload)


@router.patch(
    "/admin/nodes/{node_id}/visibility",
    response_model=DriveCatalogNodeSchema,
    response_model_by_alias=True,
)
async def toggle_drive_node_visibility(
    node_id: str,
    payload: ToggleNodeVisibilityRequest,
    current_user: ActiveUserDep,
    service: DriveServiceDep,
) -> DriveCatalogNodeSchema:
    return service.toggle_node_visibility(current_user, node_id, payload.is_visible)


# --- Lectura del catalogo ---

@router.get(
    "/projects",
    response_model=list[DriveCatalogProjectSchema],
    response_model_by_alias=True,
)
async def list_drive_projects(
    current_user: ActiveUserDep,
    service: DriveServiceDep,
) -> list[DriveCatalogProjectSchema]:
    return service.list_projects(current_user)


@router.get(
    "/projects/{project_id}/nodes",
    response_model=list[DriveCatalogNodeSchema],
    response_model_by_alias=True,
)
async def list_drive_project_nodes(
    project_id: str,
    current_user: ActiveUserDep,
    service: DriveServiceDep,
) -> list[DriveCatalogNodeSchema]:
    return service.list_project_nodes(current_user, project_id)


# --- Membresias ---

@router.get(
    "/memberships",
    response_model=list[DriveMembershipSchema],
    response_model_by_alias=True,
)
async def list_drive_memberships(
    current_user: ActiveUserDep,
    service: DriveServiceDep,
    project_id: str | None = Query(default=None),
    active_only: bool = Query(default=True),
) -> list[DriveMembershipSchema]:
    return service.list_memberships(current_user, project_id=project_id, active_only=active_only)


@router.post(
    "/admin/memberships",
    response_model=DriveMembershipSchema,
    response_model_by_alias=True,
)
async def grant_drive_membership(
    payload: GrantMembershipRequest,
    current_user: ActiveUserDep,
    service: DriveServiceDep,
) -> DriveMembershipSchema:
    return await service.grant_membership(current_user, payload)


@router.patch(
    "/admin/memberships/{membership_id}",
    response_model=DriveMembershipSchema,
    response_model_by_alias=True,
)
async def update_drive_membership_role(
    membership_id: str,
    payload: UpdateMembershipRoleRequest,
    current_user: ActiveUserDep,
    service: DriveServiceDep,
) -> DriveMembershipSchema:
    return await service.update_membership_role(current_user, membership_id, payload.role)


@router.delete(
    "/admin/memberships/{membership_id}",
    response_model=DriveMembershipSchema,
    response_model_by_alias=True,
)
async def revoke_drive_membership(
    membership_id: str,
    current_user: ActiveUserDep,
    service: DriveServiceDep,
) -> DriveMembershipSchema:
    return await service.revoke_membership(current_user, membership_id)


# --- Solicitudes de acceso ---

@router.get(
    "/requests",
    response_model=list[DriveAccessRequestSchema],
    response_model_by_alias=True,
)
async def list_drive_access_requests(
    current_user: ActiveUserDep,
    service: DriveServiceDep,
    project_id: str | None = Query(default=None),
    status: DriveRequestStatus | None = Query(default=None),
) -> list[DriveAccessRequestSchema]:
    return service.list_access_requests(current_user, project_id=project_id, status=status)


@router.post(
    "/requests",
    response_model=DriveAccessRequestSchema,
    response_model_by_alias=True,
)
async def create_drive_access_request(
    payload: CreateAccessRequestPayload,
    current_user: ActiveUserDep,
    service: DriveServiceDep,
) -> DriveAccessRequestSchema:
    return service.create_access_request(current_user, payload)


@router.delete("/requests/{request_id}")
async def cancel_drive_access_request(
    request_id: str,
    current_user: ActiveUserDep,
    service: DriveServiceDep,
) -> dict[str, object]:
    return service.cancel_access_request(current_user, request_id)


@router.post("/admin/requests/{request_id}/approve")
async def approve_drive_access_request(
    request_id: str,
    current_user: ActiveUserDep,
    service: DriveServiceDep,
) -> dict[str, object]:
    req, membership = await service.approve_access_request(current_user, request_id)
    return {
        "request": req.model_dump(by_alias=True),
        "membership": membership.model_dump(by_alias=True),
    }


@router.post(
    "/admin/requests/{request_id}/reject",
    response_model=DriveAccessRequestSchema,
    response_model_by_alias=True,
)
async def reject_drive_access_request(
    request_id: str,
    payload: RejectAccessRequestPayload,
    current_user: ActiveUserDep,
    service: DriveServiceDep,
) -> DriveAccessRequestSchema:
    return service.reject_access_request(current_user, request_id, payload.reason)


# --- Archivos y carpetas dentro de proyectos ---

@router.get(
    "/projects/{project_id}/files",
    response_model=list[DriveFileItemSchema],
    response_model_by_alias=True,
)
async def list_drive_project_files(
    project_id: str,
    current_user: ActiveUserDep,
    service: DriveServiceDep,
    folder_id: str | None = Query(default=None),
    search: str | None = Query(default=None),
) -> list[DriveFileItemSchema]:
    return await service.list_project_files(
        current_user,
        project_id,
        folder_id=folder_id,
        search_query=search,
    )


@router.post(
    "/projects/{project_id}/folders",
    response_model=DriveFileItemSchema,
    response_model_by_alias=True,
)
async def create_drive_project_folder(
    project_id: str,
    payload: CreateDriveFolderRequest,
    current_user: ActiveUserDep,
    service: DriveServiceDep,
) -> DriveFileItemSchema:
    return await service.create_project_folder(current_user, project_id, payload)


@router.post(
    "/projects/{project_id}/files/upload",
    response_model=DriveFileItemSchema,
    response_model_by_alias=True,
)
async def upload_drive_project_file(
    project_id: str,
    current_user: ActiveUserDep,
    service: DriveServiceDep,
    file: UploadFile = File(...),
    folder_id: str | None = Form(default=None),
) -> DriveFileItemSchema:
    content = await file.read()
    return await service.upload_project_file(
        current_user,
        project_id,
        folder_id=folder_id,
        filename=file.filename or "archivo",
        content=content,
        mime_type=file.content_type or "application/octet-stream",
    )


@router.get("/projects/{project_id}/files/{file_id}/download")
async def download_drive_project_file(
    project_id: str,
    file_id: str,
    current_user: ActiveUserDep,
    service: DriveServiceDep,
) -> Response:
    content, filename, mime_type = await service.download_project_file(
        current_user,
        project_id,
        file_id,
    )
    safe_filename = filename.replace('"', "").replace("\r", "").replace("\n", "")
    return Response(
        content=content,
        media_type=mime_type,
        headers={"Content-Disposition": f'attachment; filename="{safe_filename}"'},
    )


@router.patch(
    "/projects/{project_id}/files/{item_id}",
    response_model=DriveFileItemSchema,
    response_model_by_alias=True,
)
async def rename_drive_project_item(
    project_id: str,
    item_id: str,
    payload: RenameDriveItemRequest,
    current_user: ActiveUserDep,
    service: DriveServiceDep,
) -> DriveFileItemSchema:
    return await service.rename_project_item(current_user, project_id, item_id, payload)


@router.delete(
    "/projects/{project_id}/files/{item_id}",
    response_model=DriveFileItemSchema,
    response_model_by_alias=True,
)
async def trash_drive_project_item(
    project_id: str,
    item_id: str,
    current_user: ActiveUserDep,
    service: DriveServiceDep,
) -> DriveFileItemSchema:
    return await service.trash_project_item(current_user, project_id, item_id)


# --- Auditoria ---

@router.get(
    "/audit",
    response_model=list[DriveAuditLogSchema],
    response_model_by_alias=True,
)
async def list_drive_audit_logs(
    current_user: ActiveUserDep,
    service: DriveServiceDep,
    project_id: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
) -> list[DriveAuditLogSchema]:
    return service.list_audit_logs(current_user, project_id=project_id, limit=limit)

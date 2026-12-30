from __future__ import annotations
from typing import Literal

#Contrados Pydantic que validan entrada y salida, YALA con estos temas
from datetime import datetime
from pydantic import BaseModel, ConfigDict, Field

"""
MENSAJE PARA ERICK: 
si no entiendes preguntale a la IA pero basicamente son como 'plantillas' o estructuras
que el sistema a de seguir a la hora de recibir o enviar informacion. 

    PALABRAS QUE NO SE SU SIGNIFICADO
- EXPOSURE
"""

# Tipos literal exactos (espejo de lo CheckConstraint del segundo SQL) y de drive.types.ts
DriveScope = Literal["personal", "corporate"]
DriveConnectionStatus = Literal["disconnected", "connected", "expired", "revoked", "error"]
DriveProjectRole = Literal["reader", "writer"]
DriveExposureState = Literal["all_visible", "partial", "hidden"]
DriveMembershipStatus = Literal["active", "revoked"]
DriveRequestStatus = Literal["pending", "approved", "rejected"]
DriveAuditSource = Literal["ui", "admin", "usuario", "capri_tool"]
DriveAuditStatus = Literal["completed", "info", "warning", "error"]


# Modelos, lo mero bueno
#
class DriveConnectionResponse(BaseModel):
    connected: bool
    scope: DriveScope
    status: DriveConnectionStatus
    google_email: str | None = None
    root_folder_id: str | None = None
    root_folder_name: str | None = None
    connected_at: datetime | None = None
    last_error: str | None = None

class DriveOAuthStartRequest(BaseModel):
    scope: DriveScope = "personal"

class DriveOAuthStartResponse(BaseModel):
    auth_url: str
    state: str 

# schemas para la politica de gobernandza, osea la configuracion pues

class DriveGovernanceSettingsSchema(BaseModel):
    model_config = ConfigDict(populate_by_name=True)
    
    require_approval_by_default: bool = Field(default=True, alias="requireApprovalByDefault")
    send_google_share_email:bool = Field(default=True, alias="sendGoogleShareEmail")
    restrict_capri_to_approved_only: bool = Field(default=True, alias="restrictCapriToApprovedOnly")
    soft_delete_only: bool = Field(default=True, alias="softDeleteOnly")
    corporate_root_folder_id: str | None = Field(default=None, alias="corporateRootFolderId")
    corporate_root_folder_name: str = Field(default="GM_INGENIEROS_PROYECTOS", alias="corporateRootFolderName", 
                                        min_length=1, max_length=255)
    
# Schema  para el catalogo de proyectos  y NODOS

class DriveCatalogNodeSchema(BaseModel):
    model_config = ConfigDict(populate_by_name=True)
    
    id: str 
    project_id: str = Field(..., alias="projectId")
    drive_folder_id: str = Field(..., alias="driveFolderId")
    parent_folder_id: str | None = Field(default=None, alias="parentFolderId")
    name: str
    is_visible: bool = Field(default=False, alias="isVisible")
    updated_at: datetime  = Field(..., alias="updatedAt")

class DriveCatalogProjectSchema(BaseModel): 
    model_config = ConfigDict(populate_by_name=True)

    id: str
    drive_folder_id: str = Field(..., alias="driveFolderId")
    drive_folder_name: str = Field(..., alias="driveFolderName")
    display_name: str = Field(..., alias="displayName")
    area: str 
    description: str
    is_visible: bool = Field(..., alias="isVisible")
    folders_count: int = Field(default=0, alias="foldersCount")
    exposure_state: DriveExposureState = Field(default="hidden", alias="exposureState")
    updated_at: datetime = Field(..., alias="updatedAt")

# En los patchs todos los campos son opcionales
class UpdateDriveProjectRequest(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    display_name: str | None = Field(default=None, max_length=128, alias="displayName", min_length=1)
    area: str | None = Field(default=None, max_length=120, min_length=1)
    description: str | None = Field(default=None, max_length=255)
    is_visible: bool | None= Field(default=None, alias="isVisible")

class ToggleNodeVisibilityRequest(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    is_visible: bool = Field(alias="isVisible")


# AHORA ESQUEMAS/SCHEMAS de las membresias, soliciitudes y la auditoria ,wa


class DriveMembershipSchema(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    id: str
    project_id: str = Field(..., alias="projectId")
    scope_label: str = Field(..., alias="scopeLabel")
    google_email: str = Field(..., alias="googleEmail")
    role: DriveProjectRole
    status: DriveMembershipStatus
    expires_at: datetime | None = Field(default=None, alias="expiresAt")
    granted_by: str | None = Field(default=None, alias="grantedBy")
    granted_at: datetime = Field(..., alias="grantedAt")
    revoked_at: datetime | None = Field(default=None, alias="revokedAt")
    scope_folder_id: str | None = Field(default=None, alias="scopeFolderId")
    user_id: str = Field(...,alias="userId")

class GrantMembershipRequest(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    project_id: str = Field(..., alias="projectId")
    scope_folder_id: str | None = Field(default=None, alias="scopeFolderId")
    user_id: str = Field(..., alias="userId")
    google_email: str = Field(..., min_length=5, max_length=255, alias="googleEmail")
    role: DriveProjectRole = "reader"
    duration_days: int | None = Field(default=None, alias="durationDays", ge=1, le=3650)

class UpdateMembershipRoleRequest(BaseModel): 
    model_config = ConfigDict(populate_by_name=True)

    role: DriveProjectRole

class DriveAccessRequestSchema(BaseModel):
    model_config = ConfigDict(populate_by_name=True)
    
    id: str
    project_id: str = Field(..., alias="projectId")
    scope_folder_id: str |  None = Field(default=None, alias="scopeFolderId")
    scope_label: str = Field(..., alias="scopeLabel")
    user_id:str = Field(..., alias="userId")
    google_email: str = Field(..., min_length=5 , max_length=255, alias="googleEmail")
    requested_role: DriveProjectRole = Field(..., alias="requestedRole")
    requested_duration_days: int | None = Field(default=None, alias="requestedDurationDays")
    message: str
    status: DriveRequestStatus
    reviewed_by: str | None = Field(default=None, alias="reviewedBy")
    reviewed_at: datetime | None = Field(default=None, alias="reviewedAt")
    rejection_reason: str | None = Field(default=None, alias="rejectionReason")
    created_at: datetime = Field(..., alias="createdAt")

# esquemas post de creacion
class CreateAccessRequestPayload(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    project_id: str = Field(..., alias="projectId")
    scope_folder_id:str | None = Field(default=None, alias="scopeFolderId")
    requested_role: DriveProjectRole = Field(default="reader", alias="requestedRole")
    requested_duration_days: int | None = Field(default=None, alias="requestedDurationDays", ge=1, le=3650)
    message: str = Field(default="", max_length=1000)

class RejectAccessRequestPayload(BaseModel): 
    model_config = ConfigDict(populate_by_name=True)

    reason: str = Field(..., min_length=3, max_length=500)

class DriveAuditLogSchema(BaseModel): 
    model_config = ConfigDict(populate_by_name=True)
    id: str 
    user_id: str |  None = Field(default=None, alias="userId")
    source: DriveAuditSource
    action: str
    actor_name: str = Field(..., alias="actorName")
    project_id: str  | None = Field(default=None, alias="projectId")
    file_id: str | None = Field(default=None, alias="fileId")
    target_label: str = Field(alias="targetLabel")
    detail: str
    status: DriveAuditStatus 
    error_detail: str | None = Field(default=None, alias="errorDetail")
    created_at:  datetime = Field(..., alias="createdAt")

# correciones :v, EXPOSURE  = Nivel de exposicioon de un proyecto hacia usuarios normales
# ALL_VISIBLE = proyecto y todas sus subcarpetas visibles
# PARTIAL = proyecto visible pero con subcarpetas ocultas adentro (activa la proteccion contra herencia en Google Drive)
# HIDDEN = Proyecto oculto del catalogo


# --- Esquemas para archivos, carpetas, sincronizacion y seleccion de raiz ---

class DriveFileItemSchema(BaseModel):
    """Representacion HTTP de un archivo o carpeta dentro de Google Drive."""

    model_config = ConfigDict(populate_by_name=True)

    id: str
    name: str
    mime_type: str = Field(..., alias="mimeType")
    is_folder: bool = Field(default=False, alias="isFolder")
    size_bytes: int | None = Field(default=None, alias="sizeBytes")
    parents: list[str] = Field(default_factory=list)
    modified_time: datetime | None = Field(default=None, alias="modifiedTime")
    web_view_link: str | None = Field(default=None, alias="webViewLink")
    trashed: bool = False


class CreateDriveFolderRequest(BaseModel):
    """Solicitud para crear una nueva subcarpeta en un proyecto de Google Drive."""

    model_config = ConfigDict(populate_by_name=True)

    parent_folder_id: str | None = Field(default=None, alias="parentFolderId")
    name: str = Field(..., min_length=1, max_length=255)


class RenameDriveItemRequest(BaseModel):
    """Solicitud para renombrar un archivo o carpeta en Google Drive."""

    model_config = ConfigDict(populate_by_name=True)

    new_name: str = Field(..., min_length=1, max_length=255, alias="newName")


class DriveSyncCatalogResponse(BaseModel):
    """Resumen devuelto tras sincronizar el arbol de carpetas desde Google Drive."""

    model_config = ConfigDict(populate_by_name=True)

    root_folder_id: str = Field(..., alias="rootFolderId")
    projects_synced: int = Field(..., alias="projectsSynced")
    nodes_synced: int = Field(..., alias="nodesSynced")
    projects: list[DriveCatalogProjectSchema] = Field(default_factory=list)


class SelectCorporateRootRequest(BaseModel):
    """Solicitud para fijar la carpeta raiz corporativa en Google Drive."""

    model_config = ConfigDict(populate_by_name=True)

    root_folder_id: str = Field(..., min_length=1, max_length=128, alias="rootFolderId")
    root_folder_name: str = Field(..., min_length=1, max_length=255, alias="rootFolderName")




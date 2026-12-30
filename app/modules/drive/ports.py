

## bloques de port 
"""
Son una interfaz o contrato (en python se escribe con Protocol, equivalente a una interface
en Java, C# o TypeScript) que define QUE operaciones necesita el negocio, sin decir
COMO ni CON QUE tecnologia se ejecutan.
"""
from __future__ import annotations
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Protocol, runtime_checkable
from app.modules.drive.schemas import DriveProjectRole, DriveRequestStatus, DriveScope


"""
mensaje para erick: 
El porque diseñamos Ports asi y que es, basicamente para la estructura y conexion con base de datos usamos 
la arquitectura hexagonal que basicamente trata de aislar por asi decirlo la logica de negocio para separarla
de la infraestructura del codigo, asi no estara encadenado a una determinada tecnologia
"""

"""El JSON crudo que responde google drive es verboso por asi decirlo, utiliza mimetype, parents[], etc
   por ello traducirlo una sola vez en google client a un dataclass evita keyError y desacopla Service
   del formato de Google. frozen impide inmutar tokens o permisos almacenados en la memoria
"""


#Esta cosa son los DTOs inmutables, si no sabes que es un DTO retirate de la empresa :v
@dataclass(frozen=True)
class GoogleOAuthTokens:
    access_token: str
    refresh_token: str | None
    expires_in: int
    scope: str
    token_type: str = "Bearer"
    google_email: str | None = None
    google_sub: str | None = None

@dataclass(frozen=True)
class GoogleDriveItem:
    id: str
    name: str
    mime_type: str
    size: int | None = None
    parents: tuple[str, ...] = ()
    modified_time: datetime | None = None
    web_view_link: str | None = None
    trashed: bool = False

@dataclass(frozen=True)
class GoogleDrivePermission:
    id: str
    role: str
    type: str
    email_address: str | None = None


# Protocolos

@runtime_checkable
class DriveRepositoryPort(Protocol):
    # lo separo en categorias
    # wa, conexiones OAuth y para los estados temporales 
    def get_connection(self, user_id: str, scope: DriveScope) -> dict[str, Any] | None: ...
    def get_active_corporate_connection(self) -> dict[str, Any] | None: ...
    def upsert_connection(self,*,user_id:str, scope:DriveScope, data: dict[str, Any]) -> dict[str, Any]: ...
    def create_oauth_state(self,*,state_hash: str, scope:DriveScope, user_id: str, code_verifier_encrypted:str, expires_at:datetime) -> None: ...
    def consume_oauth_state(self, state_hash:str) -> dict[str, Any] | None: ...

    # Configuracion de gobernanzaa, osea para los ajustes
    def get_governance_settings(self) -> dict[str, Any]: ...
    def save_governance_settings(self, payload:dict[str, Any],*, updated_by:str | None = None) -> dict[str, Any]: ...

    # ahora para el catalogo y todos sus subcarpetas
    def list_catalog_projects(self, *, only_visible:bool = False) -> list[dict[str, Any]]: ...
    def get_catalog_project(self, project_id: str) -> dict[str, Any] | None: ...
    def get_catalog_project_by_drive_id(self, drive_folder_id: str) -> dict[str, Any] | None: ...
    def upsert_catalog_project(self, *, drive_folder_id: str, drive_folder_name: str, display_name: str | None = None, area: str | None = None, description: str | None = None, published_by: str | None = None) -> dict[str, Any]:...
    def update_catalog_project(self, project_id: str, payload: dict[str, Any],*,updated_by:str | None = None) -> dict[str, Any] | None:...
    def list_catalog_nodes(self, project_id: str, *, only_visible: bool = False) -> list[dict[str, Any]]: ...
    def upsert_catalog_node(self, *, project_id: str, drive_folder_id: str, parent_folder_id:str | None, name: str, updated_by: str | None = None) -> dict[str, Any]:...
    def set_catalog_node_visibility(self, node_id: str, *, is_visible: bool, updated_by: str | None = None) -> dict[str, Any] | None:...

    #ahora los relacionados a Membresias, solicitudes de accesso, auditoria 
    def list_memberships(self, *, project_id: str |None = None, user_id:str | None = None, active_only: bool = True) -> list[dict[str, Any]]:...
    def get_membership(self, membership_id: str) -> dict[str, Any] | None: ...
    def create_membership(self, payload:dict[str, Any]) -> dict[str, Any]:...
    def update_membership_role(self, membership_id: str, role: DriveProjectRole) -> dict[str, Any] | None: ...
    def revoke_membership(self, membership_id: str) -> dict[str, Any] | None: ...
    def list_access_requests(self, *, user_id: str | None = None, project_id:str | None = None, status: DriveRequestStatus | None = None) -> list[dict[str, Any]]:...
    def get_access_request(self, request_id: str) -> dict[str, Any] | None:...
    def create_access_request(self, payload: dict[str, Any]) -> dict[str, Any]:...
    def resolve_access_request(self, request_id: str, *, status:DriveRequestStatus, reviewed_by: str, rejection_reason: str | None = None) -> dict[str, Any] | None:...
    def delete_pending_access_request(self, request_id: str, *, user_id: str) -> bool: ...
    def create_audit_log(self, payload:dict[str, Any]) -> dict[str,Any]:...
    def list_audit_logs(self, *, user_id: str | None = None, project_id: str | None = None, limit: int = 100) -> list[dict[str,Any]]: ...

    

# 2da clase :v, esta es de Google p
@runtime_checkable
class GoogleDriveClientPort(Protocol):
    def build_authorization_url(self, *, state: str, code_challenge:str, scope: DriveScope, login_hint: str | None = None) -> str:...
    async def exchange_code_for_tokens(self, *, code:str, code_verifier:str) -> GoogleOAuthTokens:...
    async def refresh_access_token(self, *, refresh_token:str) -> GoogleOAuthTokens: ...
    async def revoke_token(self, *, token:str) -> None:...

    # archivos y carpetas DE Drive Api :v
    async def list_children(self,*, access_token: str, folder_id: str, folders_only:bool = False, search_query: str | None = None) -> list[GoogleDriveItem]:...
    async def get_item_metadata(self,*, access_token: str, item_id:str ) -> GoogleDriveItem:...
    async def create_folder(self, *, access_token: str, parent_folder_id: str, name: str) -> GoogleDriveItem:...
    async def upload_file(self, *, access_token: str, parent_folder_id: str, filename: str, content:bytes, mime_type:str) -> GoogleDriveItem:...
    async def download_file(self, *, access_token: str, file_id: str) -> tuple[bytes, str, str]: ...
    async def rename_or_trash_item(self, *, access_token: str, item_id: str, new_name:str | None = None, trashed: bool | None = None) -> GoogleDriveItem:...

    # Permisos reales de comparticion en Google Drive
    async def create_permission(
        self,
        *,
        access_token: str,
        folder_id: str,
        email: str,
        role: DriveProjectRole,
        send_notification_email: bool = True,
    ) -> GoogleDrivePermission: ...
    async def update_permission(
        self,
        *,
        access_token: str,
        folder_id: str,
        permission_id: str,
        role: DriveProjectRole,
    ) -> GoogleDrivePermission: ...
    async def delete_permission(
        self,
        *,
        access_token: str,
        folder_id: str,
        permission_id: str,
    ) -> None: ...
     

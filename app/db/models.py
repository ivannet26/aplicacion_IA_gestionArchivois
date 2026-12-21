"""Modelos ORM SQLAlchemy 2.0 portables (compatibles con MySQL, SQLite, MSSQL y PostgreSQL)."""

from __future__ import annotations

from datetime import datetime, timezone
from uuid import uuid4

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    SmallInteger,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.mysql import MEDIUMTEXT
from sqlalchemy.orm import Mapped, mapped_column

from app.db.sql_engine import Base

AvatarTextType = Text().with_variant(MEDIUMTEXT(), "mysql")


def utc_now() -> datetime:
    """Marca temporal actual en UTC con tzinfo explícito."""
    return datetime.now(timezone.utc)


def ensure_utc(dt: datetime | None) -> datetime | None:
    """Normaliza datetimes naive (como los devueltos por SQLite/MySQL) a UTC aware."""
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


class UserModel(Base):
    """Identidad de acceso local o federada que reemplaza a auth.users de Supabase."""

    __tablename__ = "users"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    email: Mapped[str] = mapped_column(String(255), nullable=False, unique=True, index=True)
    password_hash: Mapped[str | None] = mapped_column(String(255), nullable=True)
    auth_provider: Mapped[str] = mapped_column(String(32), nullable=False, default="local")
    external_subject: Mapped[str | None] = mapped_column(String(255), nullable=True, unique=True)
    is_email_verified: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utc_now)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now, onupdate=utc_now
    )


class RefreshTokenModel(Base):
    """Tokens de refresco revocables almacenados mediante hash SHA-256."""

    __tablename__ = "refresh_tokens"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    user_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utc_now)


class ProfileModel(Base):
    """Perfil de usuario y estado de habilitación corporativa."""

    __tablename__ = "profiles"
    __table_args__ = (
        CheckConstraint(
            "status in ('pending_approval', 'active', 'rejected', 'suspended')",
            name="profile_status_valid",
        ),
        Index("ix_profiles_status_created_at", "status", "created_at"),
    )

    id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("users.id", ondelete="CASCADE"),
        primary_key=True,
    )
    full_name: Mapped[str] = mapped_column(String(200), nullable=False, default="Usuario")
    avatar_url: Mapped[str | None] = mapped_column(AvatarTextType, nullable=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="pending_approval")
    approved_by: Mapped[str | None] = mapped_column(
        String(36),
        ForeignKey("profiles.id", ondelete="NO ACTION"),
        nullable=True,
    )
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now, index=True
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now, onupdate=utc_now
    )


class RoleModel(Base):
    """Catálogo de roles administrativos y operativos."""

    __tablename__ = "roles"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    name: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utc_now)


class UserRoleModel(Base):
    """Asignación N:M de roles a perfiles de usuario."""

    __tablename__ = "user_roles"

    user_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("profiles.id", ondelete="CASCADE"),
        primary_key=True,
    )
    role_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("roles.id", ondelete="CASCADE"),
        primary_key=True,
    )
    assigned_by: Mapped[str | None] = mapped_column(
        String(36),
        ForeignKey("profiles.id", ondelete="NO ACTION"),
        nullable=True,
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utc_now)


class ModulePermissionModel(Base):
    """Catálogo maestro de módulos habilitables en el dashboard."""

    __tablename__ = "module_permissions"

    module_key: Mapped[str] = mapped_column(String(64), primary_key=True)
    label: Mapped[str] = mapped_column(String(120), nullable=False)


class RoleModulePermissionModel(Base):
    """Permisos modulares concedidos por defecto a cada rol."""

    __tablename__ = "role_module_permissions"

    role_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("roles.id", ondelete="CASCADE"),
        primary_key=True,
    )
    module_key: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("module_permissions.module_key", ondelete="CASCADE"),
        primary_key=True,
    )
    assigned_by: Mapped[str | None] = mapped_column(
        String(36),
        ForeignKey("profiles.id", ondelete="NO ACTION"),
        nullable=True,
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utc_now)


class UserModulePermissionModel(Base):
    """Excepciones individuales (grant/revoke) de acceso modular por usuario."""

    __tablename__ = "user_module_permissions"

    user_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("profiles.id", ondelete="CASCADE"),
        primary_key=True,
    )
    module_key: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("module_permissions.module_key", ondelete="CASCADE"),
        primary_key=True,
    )
    granted: Mapped[bool] = mapped_column(Boolean, nullable=False)
    assigned_by: Mapped[str | None] = mapped_column(
        String(36),
        ForeignKey("profiles.id", ondelete="NO ACTION"),
        nullable=True,
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utc_now)


class AccessRequestModel(Base):
    """Solicitudes de ingreso al sistema y registro de decisiones administrativas."""

    __tablename__ = "access_requests"
    __table_args__ = (
        CheckConstraint(
            "status in ('pending', 'approved', 'rejected')",
            name="access_request_status_valid",
        ),
        Index("ix_access_requests_status_reviewed_at", "status", "reviewed_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    user_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("profiles.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    message: Mapped[str] = mapped_column(Text, nullable=False, default="")
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="pending")
    reviewed_by: Mapped[str | None] = mapped_column(
        String(36),
        ForeignKey("profiles.id", ondelete="NO ACTION"),
        nullable=True,
    )
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    rejection_reason: Mapped[str | None] = mapped_column(String(500), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utc_now)


class AiProviderModel(Base):
    """Proveedores de IA Cloud configurables y estado de verificación de credenciales."""

    __tablename__ = "ai_providers"
    __table_args__ = (
        CheckConstraint(
            "provider_key in ('gemini', 'openai', 'anthropic')",
            name="ai_provider_key_valid",
        ),
        CheckConstraint(
            "verification_status in ('unverified', 'valid', 'invalid', 'quota_exceeded')",
            name="ai_provider_verification_valid",
        ),
    )

    provider_key: Mapped[str] = mapped_column(String(32), primary_key=True)
    display_name: Mapped[str] = mapped_column(String(100), nullable=False)
    api_key_secret: Mapped[str | None] = mapped_column(Text, nullable=True)
    verification_status: Mapped[str] = mapped_column(String(32), nullable=False, default="unverified")
    last_verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    updated_by: Mapped[str | None] = mapped_column(
        String(36),
        ForeignKey("profiles.id", ondelete="SET NULL"),
        nullable=True,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now, onupdate=utc_now
    )


class AiModelRecord(Base):
    """Catálogo corporativo de modelos de IA por proveedor y capacidad."""

    __tablename__ = "ai_models"
    __table_args__ = (
        UniqueConstraint("provider_key", "model_id", name="uq_ai_models_provider_model_id"),
        CheckConstraint(
            "capability in ('llm', 'live', 'stt', 'tts')",
            name="ai_model_capability_valid",
        ),
        Index("ix_ai_models_provider_sort", "provider_key", "sort_order"),
        Index("ix_ai_models_capability_enabled", "capability", "enabled_for_users", "sort_order"),
    )

    id: Mapped[str] = mapped_column(String(120), primary_key=True)
    provider_key: Mapped[str] = mapped_column(
        String(32),
        ForeignKey("ai_providers.provider_key", ondelete="RESTRICT"),
        nullable=False,
    )
    model_id: Mapped[str] = mapped_column(String(150), nullable=False)
    display_name: Mapped[str] = mapped_column(String(150), nullable=False)
    context_window_label: Mapped[str] = mapped_column(
        String(120), nullable=False, default="128K tokens · Multimodal"
    )
    supports_vision: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    enabled_for_users: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    capability: Mapped[str] = mapped_column(String(16), nullable=False, default="llm")
    supports_tools: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    is_deprecated: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    sort_order: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now, onupdate=utc_now
    )


class AiSettingsModel(Base):
    """Fila singleton (id=1) con los modelos activos por capacidad y endpoint."""

    __tablename__ = "ai_settings"
    __table_args__ = (
        CheckConstraint("id = 1", name="ai_settings_singleton_id"),
    )

    id: Mapped[int] = mapped_column(SmallInteger, primary_key=True, default=1, autoincrement=False)
    active_model_id: Mapped[str | None] = mapped_column(
        String(120),
        ForeignKey("ai_models.id", ondelete="NO ACTION"),
        nullable=True,
    )
    active_live_model_id: Mapped[str | None] = mapped_column(
        String(120),
        ForeignKey("ai_models.id", ondelete="NO ACTION"),
        nullable=True,
    )
    active_stt_model_id: Mapped[str | None] = mapped_column(
        String(120),
        ForeignKey("ai_models.id", ondelete="NO ACTION"),
        nullable=True,
    )
    active_tts_model_id: Mapped[str | None] = mapped_column(
        String(120),
        ForeignKey("ai_models.id", ondelete="NO ACTION"),
        nullable=True,
    )
    proxy_endpoint: Mapped[str] = mapped_column(
        String(500), nullable=False, default="http://127.0.0.1:8000/ai"
    )
    auto_fallback_to_local: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    updated_by: Mapped[str | None] = mapped_column(
        String(36),
        ForeignKey("profiles.id", ondelete="SET NULL"),
        nullable=True,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now, onupdate=utc_now
    )


"""
    mensaje para erick
    las clases a partir de aca por temas de portabilidad siguen 4 reglas
    1) UUID en claves primarias
    2) Fechas en UTC siempre
    3) textos largos o los cifrados que usamos y requerimos guardar, en text no varchar 
    4) Estados cerrados, recomenadble no usar enum.
    waa
"""

"""
Esta tabla guarda el vinculo OAuth 2.0 cifrado de un usuario y Google Drive
__table_args__ = (
    UniqueConstraint("user_id", "scope", name="uq_drive_conn_user_scope"),
    CheckConstraint("scope in ('personal', 'corporate')", name="drive_conn_scope_valid"),
)
"""
class UserDriveConnectionModel(Base):

    __tablename__ = "user_drive_connections"
    # almacena la sesion OAuth cifrada contra google drive :v
    __table_args__ = (
        UniqueConstraint("user_id", "scope", name="uq_drive_conn_user_scope"),# un mismo admin puede tener 1 conexion 
        CheckConstraint("scope in ('personal','corporate')", name="drive_personal_allow"),
        CheckConstraint("status in ('revoked', 'error', 'disconnected', 'connected', 'expired')", name="drive_conn_status")
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True,
                                    default=lambda: str(uuid4())) 

    user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("profiles.id", ondelete="CASCADE"), nullable=False, index=True
    )
    access_token_encrypted: Mapped[str | None] = mapped_column(
        Text, nullable=True
    )
    refresh_token_encrypted: Mapped[str | None] = mapped_column(
        Text, nullable=True
    )
    google_email: Mapped[str | None] = mapped_column(
        String(255), nullable=True
    )
    google_sub: Mapped[str | None] = mapped_column(
        String(128), nullable=True
    )
    scope: Mapped[str] = mapped_column(
        String(16), nullable=False
    )
    status: Mapped[str] = mapped_column(
        String(24), nullable=False, default="disconnected"
    )
    scopes: Mapped[str] = mapped_column(
        Text, default="", nullable=False
    )
    token_expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    root_folder_id: Mapped[str | None] = mapped_column(
        String(128), nullable=True
    )
    root_folder_name: Mapped[str | None] = mapped_column(
        String(255), nullable=True
    )
    last_error: Mapped[str | None] = mapped_column(
        Text, nullable=True
    )
    connected_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, onupdate=utc_now, default=utc_now
    )

"""
2DA TABLA. DRIVE_OAUTH_STATES 
sirve para almacenar los estados temporales, para anti CSRF y PKCE S256 durante el login
con google, se bora una vez al usarse noma, izi
"""
class DriveOauthStateModel(Base):

    __tablename__= "drive_oauth_states"
    __table_args__ = (
        CheckConstraint("scope in ('personal','corporate')", name="drive_state_allow"),    
    )

    state_hash: Mapped[str] = mapped_column(
        String(64), nullable=False, primary_key=True
    )
    scope: Mapped[str] = mapped_column(
        String(16), nullable=False
    )
    user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("profiles.id", ondelete="CASCADE"), index=True, nullable=False
    )
    code_verifier_encrypted: Mapped[str] = mapped_column(
        Text, nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), index=True, nullable=False
    )

"""
TECERA TABLA 3. drive_catalog_projects
Espejo de las carpetas raiz del proyecto del Drive corporativo que el Admin controla en Mis
proyectos
"""
class DriveCatalogProjectModel(Base):

    __tablename__ = "drive_catalog_projects"
    # wa
    __table_args__ = (
        # indice basado en si es visible y su nombre
        Index("ix_drive_project_visible_name", "is_visible", "display_name"),
    )

    id: Mapped[str] = mapped_column(
        String(36), nullable=False, primary_key=True, default=lambda:str(uuid4())
    )
    published_by: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("profiles.id", ondelete="SET NULL"),nullable=True
    )
    drive_folder_id: Mapped[str] = mapped_column(
        String(128), unique=True, nullable=False
    )
    is_visible: Mapped[bool] = mapped_column(
        Boolean, default=False, nullable=False
    )
    drive_folder_name: Mapped[str] = mapped_column(
        String(255), nullable=False
    )
    display_name: Mapped[str] = mapped_column(
        String(255), nullable=False
    )
    area: Mapped[str] = mapped_column(
        String(120), default="General", nullable=False
    )
    description: Mapped[str] = mapped_column(
        Text, nullable=False, default=""
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now, onupdate=utc_now
    )
   



""" 5 TABLAS MAS :v """

# 1RA tabla para el arbol de anexos y subcarpetas dentro de cada proyecto
class DriveCatalogNodeModel(Base):

    __tablename__ = "drive_catalog_nodes"
    __table_args__ = (
        Index("ix_drive_nodes_project_parent", "project_id", "parent_folder_id"),
    )

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid4())
    )
    # id de proyecto sss
    project_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("drive_catalog_projects.id", ondelete="CASCADE"), nullable=False,index=True
    )
    drive_folder_id: Mapped[str] = mapped_column(
        String(128), nullable=False, unique=True
    )
    parent_folder_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("drive_catalog_nodes.id", ondelete="NO ACTION"), nullable=True, index=True
    )
    name: Mapped[str] = mapped_column(
        String(255), nullable=False
    )
    is_visible: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False
    )
    updated_by: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("profiles.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, onupdate=utc_now, default=utc_now
    )


# 2da Tabla para permisos reales vigentes otorgados en google drive proyecto completo o subcarpeta puntual
# tabla DriveProjectMembershipModel
class DriveProjectMembershipModel(Base):
    __tablename__ = "drive_project_memberships"
    __table_args__ = (
        CheckConstraint("role in ('reader', 'writer')", name="drive_membership_role_valid"),
        CheckConstraint("status in ('active', 'revoked')", name="drive_membership_status_valid"),
        Index("ix_drive_memberships_user_project_status", "user_id", "project_id", "status")
    )

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid4())
    )
    project_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("drive_catalog_projects.id", ondelete="CASCADE"), nullable=False, index=True
    )
    scope_folder_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("drive_catalog_nodes.id", ondelete="SET NULL"),nullable=True, index=True
    )
    scope_label: Mapped[str] = mapped_column(
        String(255), nullable=False, default="Todo lo visible del proyecto"
    )
    user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("profiles.id", ondelete="CASCADE"), nullable=False, index=True
    )
    google_email: Mapped[str] = mapped_column(
        String(255), nullable=False
    )
    role: Mapped[str] = mapped_column(
        String(16), nullable=False, default='reader'
    )
    # es nullable ya que este permiso se puede REVOKAR :v
    google_permission_id: Mapped[str | None] = mapped_column(
        String(128), nullable=True
    )
    status: Mapped[str] = mapped_column(
        String(16), nullable=False, default="active"
    )
    expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    granted_by: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("profiles.id", ondelete="SET NULL"), nullable=True
    )
    granted_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )
    revoked_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )


#3RA TABLA :v,  DriveProjectAcccesRequestModel, basicamente son las solicitudes enviadas por lo spracticantes, e usuarios.
#

class DriveProjectAccessRequestModel(Base):
    __tablename__ = "drive_project_access_requests"
    __table_args__ = (
        CheckConstraint("requested_role in ('reader', 'writer')", name="drive_req_role_valid"),
        CheckConstraint("status in ('pending', 'approved', 'rejected')", name="drive_req_status_valid"),
        Index("ix_drive_requests_status_created", "status", "created_at")
    )

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid4())
    )
    project_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("drive_catalog_projects.id", ondelete="CASCADE"), nullable=False, index=True
    )
    scope_folder_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("drive_catalog_nodes.id", ondelete="SET NULL"), nullable=True
    )
    scope_label: Mapped[str] = mapped_column(
        String(255), nullable=False, default="Todo lo visible del proyecto"
    )
    user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("profiles.id", ondelete="CASCADE"),  nullable=False, index=True
    )
    google_email: Mapped[str] = mapped_column(
        String(255), nullable=False
    )
    requested_role: Mapped[str] = mapped_column(
        String(16), nullable=False, default="reader"
    )
    requested_duration_days: Mapped[int | None] = mapped_column(
        Integer, nullable=True
    )
    message: Mapped[str] = mapped_column(
        Text, nullable=False, default=""
    )
    status: Mapped[str] = mapped_column(
        String(16),  nullable=False, default="pending"
    )
    # esto es si alguien vio tu solicitud , como un mensaje de whatsapp te pueden dejar en visto :v
    reviewed_by: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("profiles.id", ondelete="SET NULL"), nullable=True
    )
    reviewed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    rejection_reason: Mapped[str | None] = mapped_column(
        Text, nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )


# 4TA TABLA -> DriveAuditLogModel :v
# Esta tabla tiene el proposito de ser el registro inmutable de trazabilidad para el historial 

class DriveAuditLogModel(Base):

    __tablename__  = "drive_audit_logs"
    __table_args__ = (
        CheckConstraint("source in ('ui', 'admin', 'usuario', 'capri_tool')", name="drive_audit_source_valid"),
        CheckConstraint("status in ('completed', 'info', 'warning', 'error')", name="drive_audit_status_valid"),
        Index("ix_drive_audit_created_at", "created_at")
    )

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid4())
    )
    user_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("profiles.id", ondelete="SET NULL"), nullable=True, index=True
    )
    source: Mapped[str] = mapped_column(
        String(24), nullable=False
    )
    action: Mapped[str] = mapped_column(
        String(120), nullable=False
    )
    actor_name: Mapped[str] = mapped_column(
        String(200), nullable=False
    )
    project_id: Mapped[str | None] = mapped_column(
        String(36), nullable=True
    )
    file_id: Mapped[str | None] = mapped_column(
        String(128), nullable=True
    )
    target_label: Mapped[str] = mapped_column(
        String(255), nullable=False
    )
    detail: Mapped[str] = mapped_column(
        Text, nullable=False, default=""
    )
    status: Mapped[str] = mapped_column(
        String(16), nullable=False, default="completed"
    )
    error_detail: Mapped[str | None] = mapped_column(
        Text, nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )


# 5TA TABLA DriveGovernanceSettingsModel :v
# esta tabla Singleton con las politicas globales de la configuracion Google Drive

class DriveGovernanceSettingsModel(Base): 
    
    __tablename__ = "drive_governance_settings"
    __table_args__ = (
        CheckConstraint("id = 1", name="drive_governance_singleton_id"),
    )

    id: Mapped[int] = mapped_column(
        SmallInteger, primary_key=True, default=1, autoincrement=False
    )
    require_approval_by_default: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True
    )
    send_google_share_email: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True
    )
    restrict_capri_to_approved_only: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True
    )
    soft_delete_only: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True
    )
    # xd
    corporate_root_folder_id: Mapped[str | None] = mapped_column(
        String(128), nullable=True
    )
    corporate_root_folder_name: Mapped[str] = mapped_column(
        String(255), nullable=False, default="GM_INGENIEROS_PROYECTOS"
    )
    updated_by: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("profiles.id", ondelete="SET NULL"), nullable=True
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now,  onupdate=utc_now, nullable=False
    )
    
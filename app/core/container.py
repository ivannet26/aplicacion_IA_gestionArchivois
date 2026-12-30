"""Composition Root central del backend (Inversión de Dependencias).

Centraliza la construcción e inyección de adaptadores concretos detrás de sus
contratos ``Protocol`` según ``Settings.db_provider`` y ``Settings.auth_provider``.
Migrar de proveedor de base de datos o identidad en el futuro solo requiere
registrar aquí el nuevo adaptador sin modificar routers ni servicios.
"""

from __future__ import annotations

from app.core.config import Settings, get_settings
from app.core.exceptions import ServiceUnavailableError
from app.core.security import TokenVerifierPort, build_jwt_verifier, get_jwt_verifier
from app.modules.access.ports import AccessRepositoryPort
from app.modules.access.repository import SupabaseAccessRepository
from app.modules.access.service import AccessService
from app.modules.access.sql_repository import SqlAccessRepository
from app.modules.ai_settings.ports import (
    AiProvidersClientPort,
    AiSettingsRepositoryPort,
)
from app.modules.ai_settings.providers_client import AiProvidersClient
from app.modules.ai_settings.repository import (
    InMemoryAiSettingsRepository,
    SupabaseAiSettingsRepository,
)
from app.modules.ai_settings.service import AiSettingsService
from app.modules.ai_settings.sql_repository import SqlAiSettingsRepository
from app.modules.auth.ports import AuthRepositoryPort
from app.modules.auth.repository import SupabaseAuthRepository
from app.modules.auth.service import AuthService
from app.modules.auth.sql_repository import SqlAuthRepository
from app.modules.drive.google_client import GoogleDriveClient
from app.modules.drive.ports import DriveRepositoryPort, GoogleDriveClientPort
from app.modules.drive.service import DriveService
from app.modules.drive.sql_repository import SqlDriveRepository
from app.modules.users.ports import UserAdminRepositoryPort
from app.modules.users.repository import SupabaseUserAdminRepository
from app.modules.users.service import UserAdminService
from app.modules.users.sql_repository import SqlUserAdminRepository


def _unsupported_provider_error(module_name: str, provider: str) -> ServiceUnavailableError:
    return ServiceUnavailableError(
        f"El proveedor de base de datos '{provider}' no tiene adaptador registrado para {module_name}.",
        code="unsupported_db_provider",
    )


def get_token_verifier(settings: Settings | None = None) -> TokenVerifierPort:
    if settings is not None:
        return build_jwt_verifier(settings)
    return get_jwt_verifier()


def get_auth_repository(settings: Settings | None = None) -> AuthRepositoryPort:
    cfg = settings or get_settings()
    if cfg.db_provider == "sql":
        return SqlAuthRepository()
    if cfg.db_provider == "supabase":
        return SupabaseAuthRepository()
    raise _unsupported_provider_error("auth", cfg.db_provider)


def get_user_admin_repository(settings: Settings | None = None) -> UserAdminRepositoryPort:
    cfg = settings or get_settings()
    if cfg.db_provider == "sql":
        return SqlUserAdminRepository()
    if cfg.db_provider == "supabase":
        return SupabaseUserAdminRepository()
    raise _unsupported_provider_error("users", cfg.db_provider)


def get_access_repository(settings: Settings | None = None) -> AccessRepositoryPort:
    cfg = settings or get_settings()
    if cfg.db_provider == "sql":
        return SqlAccessRepository()
    if cfg.db_provider == "supabase":
        return SupabaseAccessRepository()
    raise _unsupported_provider_error("access", cfg.db_provider)


def get_ai_settings_repository(settings: Settings | None = None) -> AiSettingsRepositoryPort:
    cfg = settings or get_settings()
    if cfg.db_provider == "memory":
        return InMemoryAiSettingsRepository()
    if cfg.db_provider == "sql":
        return SqlAiSettingsRepository()
    if cfg.db_provider == "supabase":
        return SupabaseAiSettingsRepository()
    raise _unsupported_provider_error("ai_settings", cfg.db_provider)


def get_ai_providers_client() -> AiProvidersClientPort:
    return AiProvidersClient()


def get_auth_service(settings: Settings | None = None) -> AuthService:
    return AuthService(repository=get_auth_repository(settings))


def get_user_admin_service(settings: Settings | None = None) -> UserAdminService:
    return UserAdminService(repository=get_user_admin_repository(settings))


def get_access_service(settings: Settings | None = None) -> AccessService:
    return AccessService(repository=get_access_repository(settings))


def get_ai_settings_service(settings: Settings | None = None) -> AiSettingsService:
    return AiSettingsService(
        repository=get_ai_settings_repository(settings),
        providers_client=get_ai_providers_client(),
    )


def get_drive_repository(settings: Settings | None = None) -> DriveRepositoryPort:
    cfg = settings or get_settings()
    if cfg.db_provider == "sql":
        return SqlDriveRepository()
    raise _unsupported_provider_error("drive", cfg.db_provider)


def get_drive_client(settings: Settings | None = None) -> GoogleDriveClientPort:
    return GoogleDriveClient(settings or get_settings())


def get_drive_service(settings: Settings | None = None) -> DriveService:
    cfg = settings or get_settings()
    return DriveService(
        repository=get_drive_repository(cfg),
        client=get_drive_client(cfg),
        settings=cfg,
    )

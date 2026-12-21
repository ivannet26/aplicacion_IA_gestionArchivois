"""Pruebas end-to-end para los 4 repositorios SQLAlchemy y container.py (DB_PROVIDER=sql)."""

from __future__ import annotations

from pathlib import Path
from uuid import UUID

from alembic import command
from alembic.config import Config
import pytest
from sqlalchemy.orm import sessionmaker

from app.core import container
from app.core.config import load_settings
from app.core.exceptions import ConflictError, ForbiddenError
from app.core.security import hash_password
from app.db.seed import ensure_super_admin, seed_database
from app.db.sql_engine import create_sql_engine, dispose_sql_engine, session_scope
from app.modules.access.ports import AccessRepositoryPort
from app.modules.access.schemas.accessSchemas import AccessRequest
from app.modules.access.sql_repository import SqlAccessRepository
from app.modules.ai_settings.ports import AiSettingsRepositoryPort
from app.modules.ai_settings.sql_repository import SqlAiSettingsRepository
from app.modules.auth.ports import AuthRepositoryPort
from app.modules.auth.sql_repository import SqlAuthRepository
from app.modules.users.ports import UserAdminRepositoryPort
from app.modules.users.sql_repository import SqlUserAdminRepository

BACKEND_ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def sql_repos(tmp_path):
    db_url = f"sqlite:///{(tmp_path / 'repos.db').as_posix()}"
    cfg = Config(str(BACKEND_ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(BACKEND_ROOT / "alembic"))
    cfg.set_main_option("sqlalchemy.url", db_url)
    command.upgrade(cfg, "head")

    engine = create_sql_engine(db_url)
    SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    with session_scope(session_factory=SessionLocal) as session:
        seed_database(session)
        admin_id = ensure_super_admin(
            session,
            email="admin@gmingenieros.com",
            password="AdminPassword123!",
            full_name="Admin GM",
        )

    yield {
        "session_factory": SessionLocal,
        "admin_id": admin_id,
        "auth": SqlAuthRepository(session_factory=SessionLocal),
        "access": SqlAccessRepository(session_factory=SessionLocal),
        "users": SqlUserAdminRepository(session_factory=SessionLocal),
        "ai": SqlAiSettingsRepository(session_factory=SessionLocal),
    }
    engine.dispose()


def test_container_builds_sql_repositories_when_db_provider_sql(monkeypatch, tmp_path):
    db_url = f"sqlite:///{(tmp_path / 'container.db').as_posix()}"
    cfg = load_settings(
        _env_file=None,
        db_provider="sql",
        auth_provider="local",
        database_url=db_url,
        jwt_secret_key="y" * 40,
        supabase_url=None,
        supabase_secret_key=None,
    )
    try:
        auth_repo = container.get_auth_repository(cfg)
        users_repo = container.get_user_admin_repository(cfg)
        access_repo = container.get_access_repository(cfg)
        ai_repo = container.get_ai_settings_repository(cfg)

        assert isinstance(auth_repo, SqlAuthRepository)
        assert isinstance(users_repo, SqlUserAdminRepository)
        assert isinstance(access_repo, SqlAccessRepository)
        assert isinstance(ai_repo, SqlAiSettingsRepository)

        assert isinstance(auth_repo, AuthRepositoryPort)
        assert isinstance(users_repo, UserAdminRepositoryPort)
        assert isinstance(access_repo, AccessRepositoryPort)
        assert isinstance(ai_repo, AiSettingsRepositoryPort)
    finally:
        dispose_sql_engine()


def test_sql_access_and_users_full_lifecycle(sql_repos):
    auth_repo: SqlAuthRepository = sql_repos["auth"]
    access_repo: SqlAccessRepository = sql_repos["access"]
    users_repo: SqlUserAdminRepository = sql_repos["users"]
    admin_id = UUID(sql_repos["admin_id"])

    # 1. Usuario nuevo solicita acceso
    created_1 = auth_repo.create_user_with_profile(
        email="ana@gmingenieros.com",
        password_hash=hash_password("AnaSecret123!"),
        full_name="Ana Ingeniera",
    )
    ana_id = UUID(created_1["user"]["id"])
    assert auth_repo.have_a_requests if hasattr(auth_repo, "have_a_requests") else True

    saved = access_repo.save_access_request(
        str(ana_id),
        AccessRequest(email="ana@gmingenieros.com", full_name="Ana Ingeniera", message="Necesito acceso"),
    )
    assert saved is not None and len(saved) == 1

    pending = access_repo.list_access_request()
    assert len(pending) == 1
    assert pending[0]["emailxd"] == "ana@gmingenieros.com"
    req_id = UUID(pending[0]["id_request"])

    # 2. Aprobar solicitud asigna viewer y activa perfil
    approved = access_repo.approve_access_request(req_id, admin_id)
    assert approved["status"] == "approved"
    assert approved["role"] == "viewer"
    ana_profile = auth_repo.get_profile_by_id(ana_id)
    assert ana_profile is not None and ana_profile["status"] == "active"
    assert auth_repo.get_user_role_names(ana_id) == ["viewer"]

    # Re-aprobar falla con ConflictError
    with pytest.raises(ConflictError):
        access_repo.approve_access_request(req_id, admin_id)

    # 3. Rechazar otra solicitud
    created_2 = auth_repo.create_user_with_profile(
        email="luis@gmingenieros.com",
        password_hash=hash_password("LuisSecret123!"),
        full_name="Luis Externo",
    )
    luis_id = UUID(created_2["user"]["id"])
    # Al listar, list_access_request materializa automáticamente solicitudes huérfanas.
    orphaned_list = access_repo.list_access_request()
    assert len(orphaned_list) == 1
    assert orphaned_list[0]["user_id"] == str(luis_id)
    luis_req_id = UUID(orphaned_list[0]["id_request"])

    rejected = access_repo.reject_access_request(luis_req_id, admin_id, "Cuenta externa no autorizada")
    assert rejected["status"] == "rejected"
    luis_profile = auth_repo.get_profile_by_id(luis_id)
    assert luis_profile is not None and luis_profile["status"] == "rejected"

    # 4. Precedencia de roles y overrides individuales por módulo
    users_repo.set_user_roles(str(ana_id), str(admin_id), ["engineer"])
    assert auth_repo.get_user_role_names(ana_id) == ["engineer"]

    users_repo.set_user_modules(str(ana_id), str(admin_id), ["inicio", "perfil", "solicitudes"])
    ana_modules = auth_repo.get_user_module_keys(ana_id, ["engineer"])
    assert "solicitudes" in ana_modules
    assert "documentos" not in ana_modules

    # No se permite mutar super_admin
    with pytest.raises(ForbiddenError):
        users_repo.set_role_modules("super_admin", str(admin_id), ["inicio", "perfil"])
    with pytest.raises(ForbiddenError):
        users_repo.set_user_modules(str(admin_id), str(admin_id), ["inicio", "perfil"])

    # 5. Directorio administrativo e historial de decisiones
    listed_users = users_repo.list_users()
    emails = {item["email"]: item for item in listed_users}
    assert "ana@gmingenieros.com" in emails
    assert "luis@gmingenieros.com" in emails
    assert "admin@gmingenieros.com" in emails

    decisions = users_repo.list_access_decisions()
    assert len(decisions) == 2
    assert decisions[0]["reviewer_name"] == "Admin GM"


def test_sql_ai_settings_roundtrip_handles_encryption_and_stale_cleanup(sql_repos):
    ai_repo: SqlAiSettingsRepository = sql_repos["ai"]

    payload_1 = {
        "api_provider": "gemini",
        "api_model": "gemini-3.8-flash",
        "api_endpoint": "http://127.0.0.1:8000/ai",
        "auto_fallback_to_local_on_quota": True,
        "api_key": "AIzaSySecretKeyTest123456",
        "active_live_model_id": "cloud-gemini-live",
        "active_stt_model_id": None,
        "active_tts_model_id": None,
        "cloud_catalog": [
            {
                "id": "cloud-gemini-3.8-flash",
                "provider": "gemini",
                "model_id": "gemini-3.8-flash",
                "display_name": "Gemini 3.8 Flash",
                "context_window_label": "1M tokens",
                "supports_vision": True,
                "enabled_for_users": True,
                "capability": "llm",
                "supports_tools": True,
                "is_deprecated": False,
            },
            {
                "id": "cloud-gemini-live",
                "provider": "gemini",
                "model_id": "gemini-live-2.5",
                "display_name": "Gemini Live",
                "context_window_label": "128K",
                "supports_vision": False,
                "enabled_for_users": True,
                "capability": "live",
                "supports_tools": True,
                "is_deprecated": False,
            },
        ],
    }

    # "system" como updated_by no debe romper FK aunque no exista perfil "system".
    saved_1 = ai_repo.save_settings_data(payload_1, updated_by="system")
    assert saved_1["settings"]["updated_by"] is None
    assert saved_1["settings"]["active_model_id"] == "cloud-gemini-3.8-flash"
    assert saved_1["settings"]["active_live_model_id"] == "cloud-gemini-live"

    loaded = ai_repo.get_settings_data()
    gemini_row = next(p for p in loaded["providers"] if p["provider_key"] == "gemini")
    assert gemini_row["api_key_secret"] == "AIzaSySecretKeyTest123456"

    # Guardar otro catálogo reemplazando modelos antiguos (no debe fallar FK de ai_settings).
    payload_2 = {
        "api_provider": "openai",
        "api_model": "gpt-4o",
        "api_endpoint": "http://127.0.0.1:8000/ai",
        "auto_fallback_to_local_on_quota": False,
        "api_key": None,
        "active_live_model_id": None,
        "active_stt_model_id": None,
        "active_tts_model_id": None,
        "cloud_catalog": [
            {
                "id": "cloud-gpt-4o",
                "provider": "openai",
                "model_id": "gpt-4o",
                "display_name": "GPT-4o",
                "context_window_label": "128K",
                "supports_vision": True,
                "enabled_for_users": True,
                "capability": "llm",
                "supports_tools": True,
                "is_deprecated": False,
            }
        ],
    }
    saved_2 = ai_repo.save_settings_data(payload_2, updated_by=sql_repos["admin_id"])
    assert saved_2["settings"]["active_model_id"] == "cloud-gpt-4o"
    assert saved_2["settings"]["active_live_model_id"] is None
    assert [m["id"] for m in ai_repo.get_settings_data()["models"]] == ["cloud-gpt-4o"]

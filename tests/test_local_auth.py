"""Pruebas de flujo completo de autenticación local JWT + refresco + aprobación."""

from __future__ import annotations

from pathlib import Path
from uuid import UUID

from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
import pytest
from sqlalchemy.orm import sessionmaker

from app.core.config import load_settings
from app.core.security import reset_jwt_verifier
from app.db.models import ProfileModel
from app.db.seed import ensure_super_admin, seed_database
from app.db.sql_engine import create_sql_engine, dispose_sql_engine, session_scope
from app.main import create_app

BACKEND_ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def local_auth_client(monkeypatch, tmp_path):
    db_url = f"sqlite:///{(tmp_path / 'local_auth.db').as_posix()}"
    cfg_alembic = Config(str(BACKEND_ROOT / "alembic.ini"))
    cfg_alembic.set_main_option("script_location", str(BACKEND_ROOT / "alembic"))
    cfg_alembic.set_main_option("sqlalchemy.url", db_url)
    command.upgrade(cfg_alembic, "head")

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
    engine.dispose()

    monkeypatch.setenv("DB_PROVIDER", "sql")
    monkeypatch.setenv("AUTH_PROVIDER", "local")
    monkeypatch.setenv("DATABASE_URL", db_url)
    monkeypatch.setenv("JWT_SECRET_KEY", "z" * 48)
    monkeypatch.setenv("SUPABASE_URL", "")
    monkeypatch.setenv("SUPABASE_SECRET_KEY", "")
    monkeypatch.setenv("SUPABASE_CHECK_ON_STARTUP", "false")
    reset_jwt_verifier()
    settings = load_settings(_env_file=None)

    try:
        app = create_app(settings)
        with TestClient(app, raise_server_exceptions=False) as client:
            yield client, db_url, admin_id
    finally:
        reset_jwt_verifier()
        dispose_sql_engine()


def test_local_auth_register_login_approval_refresh_and_logout(local_auth_client):
    client, db_url, _admin_id = local_auth_client

    # 1. Registro de usuario nuevo -> status pending_approval
    reg = client.post(
        "/auth/register",
        json={
            "email": "nuevo@gmingenieros.com",
            "password": "MiPassword123!",
            "full_name": "Carlos Nuevo",
        },
    )
    assert reg.status_code == 201
    reg_body = reg.json()
    assert reg_body["profile"]["status"] == "pending_approval"
    user_token = reg_body["access_token"]
    user_refresh = reg_body["refresh_token"]

    # Duplicado retorna 409
    dup = client.post(
        "/auth/register",
        json={
            "email": "nuevo@gmingenieros.com",
            "password": "MiPassword123!",
            "full_name": "Carlos Otro",
        },
    )
    assert dup.status_code == 409

    # 2. Usuario pendiente puede leer /auth/me y enviar solicitud, pero NO /auth/verify-active
    me_res = client.get("/auth/me", headers={"Authorization": f"Bearer {user_token}"})
    assert me_res.status_code == 200
    assert me_res.json()["status"] == "pending_approval"

    verify_pending = client.get(
        "/auth/verify-active",
        headers={"Authorization": f"Bearer {user_token}"},
    )
    assert verify_pending.status_code == 403
    assert verify_pending.json()["error"]["code"] == "account_pending_approval"

    save_req = client.post(
        "/access/save",
        headers={"Authorization": f"Bearer {user_token}"},
        json={
            "email": "nuevo@gmingenieros.com",
            "full_name": "Carlos Nuevo",
            "message": "Por favor aprobar acceso",
        },
    )
    assert save_req.status_code == 200

    # 3. Login con clave inválida falla con 401
    bad_login = client.post(
        "/auth/login",
        json={"email": "admin@gmingenieros.com", "password": "wrong"},
    )
    assert bad_login.status_code == 401

    # 4. Admin inicia sesión y aprueba la solicitud de Carlos
    admin_login = client.post(
        "/auth/login",
        json={"email": "admin@gmingenieros.com", "password": "AdminPassword123!"},
    )
    assert admin_login.status_code == 200
    admin_token = admin_login.json()["access_token"]
    assert "super_admin" in admin_login.json()["profile"]["roles"]

    pending_res = client.get(
        "/access/access_requests",
        headers={"Authorization": f"Bearer {admin_token}"},
    )
    assert pending_res.status_code == 200
    req_id = pending_res.json()[0]["id_request"]

    approve_res = client.post(
        f"/access/access_requests/{req_id}/approve",
        headers={"Authorization": f"Bearer {admin_token}"},
    )
    assert approve_res.status_code == 200
    assert approve_res.json()["role"] == "viewer"

    # 5. Ahora /auth/verify-active pasa para Carlos
    verify_active = client.get(
        "/auth/verify-active",
        headers={"Authorization": f"Bearer {user_token}"},
    )
    assert verify_active.status_code == 200
    assert verify_active.json()["authenticated"] is True

    # 6. Refresh rota el token e invalida el anterior
    refreshed = client.post("/auth/refresh", json={"refresh_token": user_refresh})
    assert refreshed.status_code == 200
    new_refresh = refreshed.json()["refresh_token"]
    assert new_refresh != user_refresh

    reused_old = client.post("/auth/refresh", json={"refresh_token": user_refresh})
    assert reused_old.status_code == 401

    # 7. Logout revoca el nuevo refresh token
    logout_res = client.post("/auth/logout", json={"refresh_token": new_refresh})
    assert logout_res.status_code == 200
    after_logout = client.post("/auth/refresh", json={"refresh_token": new_refresh})
    assert after_logout.status_code == 401

    # 8. Si el perfil pasa a suspended en SQL, queda bloqueado inmediatamente
    engine = create_sql_engine(db_url)
    SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    try:
        with session_scope(session_factory=SessionLocal) as session:
            carlos = session.get(ProfileModel, str(UUID(reg_body["user"]["id"])))
            assert carlos is not None
            carlos.status = "suspended"
    finally:
        engine.dispose()

    blocked_login = client.post(
        "/auth/login",
        json={"email": "nuevo@gmingenieros.com", "password": "MiPassword123!"},
    )
    assert blocked_login.status_code == 403
    assert blocked_login.json()["error"]["code"] == "account_suspended"

    recover_res = client.post("/auth/recover", json={"email": "nuevo@gmingenieros.com"})
    assert recover_res.status_code == 501

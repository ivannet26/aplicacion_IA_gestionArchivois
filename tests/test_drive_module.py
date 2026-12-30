"""Pruebas integrales del modulo Google Drive: OAuth PKCE, gobernanza, permisos y archivos."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import json
from typing import Any
from urllib.parse import parse_qs, urlparse
from uuid import UUID

from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
import httpx
import pytest
from sqlalchemy.orm import sessionmaker

from app.core.config import load_settings
from app.core.dependencies import get_active_user
from app.core.exceptions import UnauthorizedError
from app.db.models import ProfileModel, UserModel, utc_now
from app.db.sql_engine import Base, create_sql_engine
from app.main import create_app
from app.modules.auth.schemas.loginSchemas import CurrentUserResponse, ProfileStatus
from app.modules.drive.google_client import (
    GOOGLE_DRIVE_API_BASE,
    GOOGLE_DRIVE_UPLOAD_BASE,
    GOOGLE_FOLDER_MIME,
    GOOGLE_REVOKE_URL,
    GOOGLE_TOKEN_URL,
    GOOGLE_USERINFO_URL,
    GoogleDriveClient,
)
from app.modules.drive.ports import DriveRepositoryPort, GoogleDriveClientPort
from app.modules.drive.router import get_drive_service
from app.modules.drive.service import DriveService
from app.modules.drive.sql_repository import SqlDriveRepository

ADMIN_ID = UUID("11111111-1111-1111-1111-111111111111")
USER_ID = UUID("22222222-2222-2222-2222-222222222222")


def _make_user(uid: UUID, email: str, full_name: str, roles: list[str]) -> CurrentUserResponse:
    now = datetime.now(timezone.utc)
    return CurrentUserResponse(
        id=uid,
        email=email,
        full_name=full_name,
        status=ProfileStatus.ACTIVE,
        roles=roles,
        modules=["inicio", "proyectos", "documentos", "solicitudes", "configuracion", "historial"],
        created_at=now,
        updated_at=now,
    )


def _make_drive_env(handler):
    fernet_key = Fernet.generate_key().decode("utf-8")
    cfg = load_settings(
        _env_file=None,
        app_env="test",
        db_provider="sql",
        auth_provider="local",
        database_url="sqlite:///:memory:",
        jwt_secret_key="x" * 40,
        supabase_check_on_startup=False,
        google_drive_client_id="test-client-id.apps.googleusercontent.com",
        google_drive_client_secret="test-client-secret",
        google_drive_redirect_uri="http://127.0.0.1:8000/drive/oauth/callback",
        google_drive_token_encryption_key=fernet_key,
    )
    engine = create_sql_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)

    with factory() as session:
        session.add_all(
            [
                UserModel(id=str(ADMIN_ID), email="admin@gmingenieros.com"),
                UserModel(id=str(USER_ID), email="practicante@gmingenieros.com"),
            ]
        )
        session.flush()
        session.add_all(
            [
                ProfileModel(id=str(ADMIN_ID), full_name="Admin GM", status="active"),
                ProfileModel(id=str(USER_ID), full_name="Practicante GM", status="active"),
            ]
        )
        session.commit()

    repo = SqlDriveRepository(session_factory=factory)
    client = GoogleDriveClient(cfg, transport=httpx.MockTransport(handler))
    service = DriveService(repository=repo, client=client, settings=cfg)
    app = create_app(cfg)

    admin_user = _make_user(ADMIN_ID, "admin@gmingenieros.com", "Admin GM", ["super_admin"])
    normal_user = _make_user(USER_ID, "practicante@gmingenieros.com", "Practicante GM", ["viewer"])
    actor_box = {"current": admin_user}

    app.dependency_overrides[get_drive_service] = lambda: service
    app.dependency_overrides[get_active_user] = lambda: actor_box["current"]

    return {
        "cfg": cfg,
        "engine": engine,
        "repo": repo,
        "client": client,
        "service": service,
        "app": app,
        "admin": admin_user,
        "user": normal_user,
        "actor_box": actor_box,
    }


def _seed_connected_account(
    env: dict[str, Any],
    *,
    user_id: UUID,
    scope: str,
    email: str,
    access_token: str = "access-tok",
    refresh_token: str = "refresh-tok",
    expires_delta: timedelta = timedelta(hours=1),
) -> None:
    svc: DriveService = env["service"]
    env["repo"].upsert_connection(
        user_id=str(user_id),
        scope=scope,
        data={
            "status": "connected",
            "google_email": email,
            "google_sub": f"sub-{user_id}",
            "access_token_encrypted": svc._encrypt(access_token),
            "refresh_token_encrypted": svc._encrypt(refresh_token),
            "scopes": "openid email profile https://www.googleapis.com/auth/drive",
            "token_expires_at": utc_now() + expires_delta,
            "connected_at": utc_now(),
        },
    )


def test_drive_adapters_implement_runtime_protocols():
    env = _make_drive_env(lambda _req: httpx.Response(200, json={}))
    try:
        assert isinstance(env["repo"], DriveRepositoryPort)
        assert isinstance(env["client"], GoogleDriveClientPort)
    finally:
        env["engine"].dispose()


def test_oauth_pkce_flow_encrypts_tokens_blocks_replay_and_disconnects():
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        calls.append(f"{request.method} {url}")
        if url == GOOGLE_TOKEN_URL:
            body = parse_qs(request.content.decode("utf-8"))
            assert body["grant_type"] == ["authorization_code"]
            assert body["code"] == ["auth-code-123"]
            assert len(body["code_verifier"][0]) >= 43
            return httpx.Response(
                200,
                json={
                    "access_token": "plain-access-secret",
                    "refresh_token": "plain-refresh-secret",
                    "expires_in": 3600,
                    "scope": "openid email https://www.googleapis.com/auth/drive",
                    "token_type": "Bearer",
                },
            )
        if url == GOOGLE_USERINFO_URL:
            assert request.headers["Authorization"] == "Bearer plain-access-secret"
            return httpx.Response(
                200,
                json={"sub": "google-sub-001", "email": "practicante.real@gmail.com"},
            )
        if url == GOOGLE_REVOKE_URL:
            return httpx.Response(200, json={})
        return httpx.Response(404, json={"error": {"message": f"Unexpected {url}"}})

    env = _make_drive_env(handler)
    env["actor_box"]["current"] = env["user"]
    try:
        with TestClient(env["app"]) as http:
            start = http.post("/drive/oauth/start", json={"scope": "personal"})
            assert start.status_code == 200
            start_data = start.json()
            parsed = urlparse(start_data["auth_url"])
            qs = parse_qs(parsed.query)
            assert qs["access_type"] == ["offline"]
            assert qs["prompt"] == ["consent"]
            assert qs["code_challenge_method"] == ["S256"]

            cb = http.get(
                "/drive/oauth/callback",
                params={"code": "auth-code-123", "state": start_data["state"]},
            )
            assert cb.status_code == 200
            assert "practicante.real@gmail.com" in cb.text
            assert "gm-ingenieros://drive-oauth?" in cb.text

            # Tokens almacenados cifrados (nunca en texto plano).
            raw_conn = env["repo"].get_connection(str(USER_ID), "personal")
            assert raw_conn is not None
            assert "plain-access-secret" not in raw_conn["access_token_encrypted"]
            assert "plain-refresh-secret" not in raw_conn["refresh_token_encrypted"]

            # Replay del mismo state rechazado con 401.
            replay = http.get(
                "/drive/oauth/callback",
                params={"code": "auth-code-123", "state": start_data["state"]},
            )
            assert replay.status_code == 401
            assert "invalid_oauth_state" in replay.text

            status_resp = http.get("/drive/connection", params={"scope": "personal"})
            assert status_resp.status_code == 200
            assert status_resp.json()["connected"] is True
            assert status_resp.json()["google_email"] == "practicante.real@gmail.com"

            disc = http.delete("/drive/connection", params={"scope": "personal"})
            assert disc.status_code == 200
            assert disc.json()["ok"] is True

            after = http.get("/drive/connection", params={"scope": "personal"})
            assert after.status_code == 200
            assert after.json()["connected"] is False
            assert after.json()["status"] == "disconnected"
    finally:
        env["engine"].dispose()


def test_token_auto_refresh_and_invalid_grant_marks_expired():
    mode = {"fail_refresh": False}

    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == GOOGLE_TOKEN_URL:
            if mode["fail_refresh"]:
                return httpx.Response(
                    400,
                    json={
                        "error": "invalid_grant",
                        "error_description": "Token has been expired or revoked.",
                    },
                )
            return httpx.Response(
                200,
                json={"access_token": "refreshed-tok-2", "expires_in": 3600, "token_type": "Bearer"},
            )
        return httpx.Response(404)

    env = _make_drive_env(handler)
    try:
        _seed_connected_account(
            env,
            user_id=USER_ID,
            scope="personal",
            email="u@gmail.com",
            access_token="expiring-soon",
            refresh_token="ref-1",
            expires_delta=timedelta(seconds=30),
        )
        tok, _ = asyncio.run(env["service"]._get_valid_access_token(str(USER_ID), "personal"))
        assert tok == "refreshed-tok-2"

        # Fuerza otro refresh pero ahora Google devuelve invalid_grant.
        env["repo"].upsert_connection(
            user_id=str(USER_ID),
            scope="personal",
            data={"token_expires_at": utc_now() - timedelta(seconds=10)},
        )
        mode["fail_refresh"] = True
        with pytest.raises(UnauthorizedError) as exc_info:
            asyncio.run(env["service"]._get_valid_access_token(str(USER_ID), "personal"))
        assert exc_info.value.code == "google_drive_token_expired"
        conn = env["repo"].get_connection(str(USER_ID), "personal")
        assert conn is not None and conn["status"] == "expired"
        assert "invalid_grant" in (conn["last_error"] or "")
    finally:
        env["engine"].dispose()


def test_normal_user_gets_403_on_admin_endpoints_and_corporate_oauth():
    env = _make_drive_env(lambda _req: httpx.Response(200, json={}))
    env["actor_box"]["current"] = env["user"]
    try:
        with TestClient(env["app"]) as http:
            assert http.post("/drive/oauth/start", json={"scope": "corporate"}).status_code == 403
            assert http.get("/drive/admin/settings").status_code == 403
            assert http.post("/drive/admin/sync").status_code == 403
            assert http.get("/drive/admin/root-folders").status_code == 403
            assert (
                http.post(
                    "/drive/admin/memberships",
                    json={
                        "projectId": "p1",
                        "userId": str(USER_ID),
                        "googleEmail": "a@gmail.com",
                        "role": "reader",
                    },
                ).status_code
                == 403
            )
    finally:
        env["engine"].dispose()


def test_sync_catalog_and_partial_exposure_inheritance_protection():
    shared_folders: list[tuple[str, str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if request.method == "GET" and url.startswith(f"{GOOGLE_DRIVE_API_BASE}/files"):
            q = parse_qs(urlparse(url).query).get("q", [""])[0]
            if "'root-gm' in parents" in q:
                return httpx.Response(
                    200,
                    json={
                        "files": [
                            {
                                "id": "df-proj-chagual",
                                "name": "01_CHAGUAL",
                                "mimeType": GOOGLE_FOLDER_MIME,
                            }
                        ]
                    },
                )
            if "'df-proj-chagual' in parents" in q:
                return httpx.Response(
                    200,
                    json={
                        "files": [
                            {
                                "id": "df-visible-sub",
                                "name": "Anexo_Publico",
                                "mimeType": GOOGLE_FOLDER_MIME,
                            },
                            {
                                "id": "df-hidden-sub",
                                "name": "99_Contratos_Privados",
                                "mimeType": GOOGLE_FOLDER_MIME,
                            },
                        ]
                    },
                )
            return httpx.Response(200, json={"files": []})

        if request.method == "POST" and urlparse(url).path.endswith("/permissions"):
            folder_id = urlparse(url).path.split("/files/")[1].split("/permissions")[0]
            body = json.loads(request.content.decode("utf-8"))
            shared_folders.append((folder_id, body["emailAddress"], body["role"]))
            return httpx.Response(
                200,
                json={
                    "id": f"perm-{len(shared_folders)}",
                    "role": body["role"],
                    "type": "user",
                    "emailAddress": body["emailAddress"],
                },
            )
        return httpx.Response(404, json={"error": {"message": f"Unexpected {request.method} {url}"}})

    env = _make_drive_env(handler)
    try:
        _seed_connected_account(env, user_id=ADMIN_ID, scope="corporate", email="corp@gmail.com")
        _seed_connected_account(env, user_id=USER_ID, scope="personal", email="prac@gmail.com")

        with TestClient(env["app"]) as http:
            env["repo"].save_governance_settings(
                {"corporate_root_folder_id": "root-gm", "corporate_root_folder_name": "GM"},
                updated_by=str(ADMIN_ID),
            )
            sync_res = http.post("/drive/admin/sync")
            assert sync_res.status_code == 200
            body = sync_res.json()
            assert body["projectsSynced"] == 1
            assert body["nodesSynced"] == 2
            proj_id = body["projects"][0]["id"]

            # Publicar proyecto + solo 1 subcarpeta visible (exposicion parcial).
            assert (
                http.patch(f"/drive/admin/projects/{proj_id}", json={"isVisible": True}).status_code
                == 200
            )
            nodes = http.get(f"/drive/projects/{proj_id}/nodes").json()
            pub_node = next(n for n in nodes if n["name"] == "Anexo_Publico")
            assert (
                http.patch(
                    f"/drive/admin/nodes/{pub_node['id']}/visibility",
                    json={"isVisible": True},
                ).status_code
                == 200
            )

            # Practicante solicita acceso global al proyecto (scopeFolderId=None).
            env["actor_box"]["current"] = env["user"]
            req_res = http.post(
                "/drive/requests",
                json={"projectId": proj_id, "requestedRole": "reader", "message": "Apoyo en planos"},
            )
            assert req_res.status_code == 200
            req_id = req_res.json()["id"]

            # Admin aprueba: NO debe compartir df-proj-chagual raiz, SOLO df-visible-sub.
            env["actor_box"]["current"] = env["admin"]
            approve_res = http.post(f"/drive/admin/requests/{req_id}/approve")
            assert approve_res.status_code == 200
            assert shared_folders == [("df-visible-sub", "prac@gmail.com", "reader")]
    finally:
        env["engine"].dispose()


def test_google_first_approval_rolls_back_state_on_google_500():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST" and "/permissions" in str(request.url):
            return httpx.Response(
                500,
                json={"error": {"code": 500, "message": "Google backend failure", "status": "INTERNAL"}},
            )
        return httpx.Response(404)

    env = _make_drive_env(handler)
    try:
        _seed_connected_account(env, user_id=ADMIN_ID, scope="corporate", email="corp@gmail.com")
        _seed_connected_account(env, user_id=USER_ID, scope="personal", email="prac@gmail.com")

        proj = env["repo"].upsert_catalog_project(
            drive_folder_id="df-p1",
            drive_folder_name="P1",
            published_by=str(ADMIN_ID),
        )
        env["repo"].update_catalog_project(proj["id"], {"is_visible": True}, updated_by=str(ADMIN_ID))
        req = env["repo"].create_access_request(
            {
                "project_id": proj["id"],
                "user_id": str(USER_ID),
                "google_email": "prac@gmail.com",
                "requested_role": "reader",
            }
        )

        with TestClient(env["app"]) as http:
            res = http.post(f"/drive/admin/requests/{req['id']}/approve")
            assert res.status_code == 503
            assert "Google backend failure" in res.text

        # La solicitud debe permanecer pending y sin membresia creada.
        assert env["repo"].get_access_request(req["id"])["status"] == "pending"
        assert env["repo"].list_memberships(project_id=proj["id"]) == []
    finally:
        env["engine"].dispose()


def test_membership_lifecycle_and_request_reject_and_cancel():
    perm_calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if request.method == "POST" and urlparse(url).path.endswith("/permissions"):
            perm_calls.append("POST")
            return httpx.Response(
                200, json={"id": "perm-abc", "role": "reader", "type": "user", "emailAddress": "prac@gmail.com"}
            )
        if request.method == "PATCH" and "/permissions/perm-abc" in url:
            perm_calls.append("PATCH")
            body = json.loads(request.content.decode("utf-8"))
            return httpx.Response(
                200, json={"id": "perm-abc", "role": body["role"], "type": "user", "emailAddress": "prac@gmail.com"}
            )
        if request.method == "DELETE" and "/permissions/perm-abc" in url:
            perm_calls.append("DELETE")
            return httpx.Response(204)
        return httpx.Response(404)

    env = _make_drive_env(handler)
    try:
        _seed_connected_account(env, user_id=ADMIN_ID, scope="corporate", email="corp@gmail.com")
        _seed_connected_account(env, user_id=USER_ID, scope="personal", email="prac@gmail.com")
        proj = env["repo"].upsert_catalog_project(drive_folder_id="df-life", drive_folder_name="LIFE")
        env["repo"].update_catalog_project(proj["id"], {"is_visible": True}, updated_by=str(ADMIN_ID))

        with TestClient(env["app"]) as http:
            # Usuario crea solicitud y la cancela.
            env["actor_box"]["current"] = env["user"]
            r_cancel = http.post("/drive/requests", json={"projectId": proj["id"], "requestedRole": "reader"})
            assert r_cancel.status_code == 200
            rid_cancel = r_cancel.json()["id"]
            assert http.delete(f"/drive/requests/{rid_cancel}").status_code == 200

            # Usuario crea otra y admin la rechaza con motivo.
            r_rej = http.post("/drive/requests", json={"projectId": proj["id"], "requestedRole": "writer"})
            assert r_rej.status_code == 200
            rid_rej = r_rej.json()["id"]
            env["actor_box"]["current"] = env["admin"]
            rej = http.post(f"/drive/admin/requests/{rid_rej}/reject", json={"reason": "No asignado al proyecto"})
            assert rej.status_code == 200
            assert rej.json()["status"] == "rejected"
            assert rej.json()["rejectionReason"] == "No asignado al proyecto"

            # Admin otorga membresia -> cambia rol -> revoca.
            granted = http.post(
                "/drive/admin/memberships",
                json={
                    "projectId": proj["id"],
                    "userId": str(USER_ID),
                    "googleEmail": "prac@gmail.com",
                    "role": "reader",
                },
            )
            assert granted.status_code == 200
            mem_id = granted.json()["id"]

            promoted = http.patch(f"/drive/admin/memberships/{mem_id}", json={"role": "writer"})
            assert promoted.status_code == 200
            assert promoted.json()["role"] == "writer"

            revoked = http.delete(f"/drive/admin/memberships/{mem_id}")
            assert revoked.status_code == 200
            assert revoked.json()["status"] == "revoked"
            assert perm_calls == ["POST", "PATCH", "DELETE"]
    finally:
        env["engine"].dispose()


def test_file_operations_visibility_filtering_and_audit_logs():
    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if request.method == "GET" and url.startswith(f"{GOOGLE_DRIVE_API_BASE}/files?"):
            return httpx.Response(
                200,
                json={
                    "files": [
                        {"id": "df-hidden-sub", "name": "Privada", "mimeType": GOOGLE_FOLDER_MIME},
                        {"id": "df-doc-1", "name": "Memoria.pdf", "mimeType": "application/pdf", "size": "1024"},
                    ]
                },
            )
        if request.method == "POST" and url.startswith(f"{GOOGLE_DRIVE_API_BASE}/files"):
            body = json.loads(request.content.decode("utf-8"))
            return httpx.Response(
                200,
                json={"id": "df-new-folder", "name": body["name"], "mimeType": GOOGLE_FOLDER_MIME},
            )
        if request.method == "POST" and url.startswith(f"{GOOGLE_DRIVE_UPLOAD_BASE}/files"):
            return httpx.Response(
                200,
                json={
                    "id": "df-uploaded",
                    "name": "plano.txt",
                    "mimeType": "text/plain",
                    "size": "11",
                },
            )
        if request.method == "GET" and "/files/df-uploaded" in url and "alt=media" in url:
            return httpx.Response(200, content=b"hola-drive!")
        if request.method == "GET" and "/files/df-uploaded" in url:
            return httpx.Response(
                200,
                json={"id": "df-uploaded", "name": "plano.txt", "mimeType": "text/plain", "size": "11"},
            )
        if request.method == "PATCH" and "/files/df-uploaded" in url:
            body = json.loads(request.content.decode("utf-8"))
            return httpx.Response(
                200,
                json={
                    "id": "df-uploaded",
                    "name": body.get("name", "plano_v2.txt"),
                    "mimeType": "text/plain",
                    "trashed": bool(body.get("trashed", False)),
                },
            )
        return httpx.Response(404, json={"error": {"message": f"Unexpected {request.method} {url}"}})

    env = _make_drive_env(handler)
    try:
        _seed_connected_account(env, user_id=ADMIN_ID, scope="corporate", email="corp@gmail.com")
        _seed_connected_account(env, user_id=USER_ID, scope="personal", email="prac@gmail.com")
        proj = env["repo"].upsert_catalog_project(drive_folder_id="df-proj", drive_folder_name="PROJ")
        env["repo"].update_catalog_project(proj["id"], {"is_visible": True}, updated_by=str(ADMIN_ID))
        env["repo"].upsert_catalog_node(
            project_id=proj["id"],
            drive_folder_id="df-hidden-sub",
            parent_folder_id=None,
            name="Privada",
            updated_by=str(ADMIN_ID),
        )
        env["repo"].create_membership(
            {
                "project_id": proj["id"],
                "user_id": str(USER_ID),
                "google_email": "prac@gmail.com",
                "role": "writer",
                "google_permission_id": "df-proj:perm-1",
                "granted_by": str(ADMIN_ID),
            }
        )

        env["actor_box"]["current"] = env["user"]
        with TestClient(env["app"]) as http:
            listed = http.get(f"/drive/projects/{proj['id']}/files")
            assert listed.status_code == 200
            names = [item["name"] for item in listed.json()]
            assert names == ["Memoria.pdf"]  # carpeta oculta filtrada

            # Intentar abrir carpeta oculta directamente debe dar 403.
            assert (
                http.get(f"/drive/projects/{proj['id']}/files", params={"folder_id": "df-hidden-sub"}).status_code
                == 403
            )

            folder_res = http.post(f"/drive/projects/{proj['id']}/folders", json={"name": "Anexo Nuevo"})
            assert folder_res.status_code == 200
            assert folder_res.json()["isFolder"] is True

            upload_res = http.post(
                f"/drive/projects/{proj['id']}/files/upload",
                files={"file": ("plano.txt", b"hola-drive!", "text/plain")},
            )
            assert upload_res.status_code == 200
            assert upload_res.json()["id"] == "df-uploaded"

            dl = http.get(f"/drive/projects/{proj['id']}/files/df-uploaded/download")
            assert dl.status_code == 200
            assert dl.content == b"hola-drive!"

            renamed = http.patch(
                f"/drive/projects/{proj['id']}/files/df-uploaded",
                json={"newName": "plano_v2.txt"},
            )
            assert renamed.status_code == 200
            assert renamed.json()["name"] == "plano_v2.txt"

            trashed = http.delete(f"/drive/projects/{proj['id']}/files/df-uploaded")
            assert trashed.status_code == 200
            assert trashed.json()["trashed"] is True

            audit = http.get("/drive/audit", params={"project_id": proj["id"]})
            assert audit.status_code == 200
            actions = {entry["action"] for entry in audit.json()}
            assert {
                "drive.folder_created",
                "drive.file_uploaded",
                "drive.file_downloaded",
                "drive.item_renamed",
                "drive.item_trashed",
            }.issubset(actions)
    finally:
        env["engine"].dispose()

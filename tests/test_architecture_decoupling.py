"""Pruebas de arquitectura desacoplada (Ports & Adapters, OIDC agnóstico y Composition Root)."""

from __future__ import annotations

import asyncio
import json
import time
from datetime import datetime, timezone
from typing import Any
from uuid import UUID, uuid4

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient
from jwt.algorithms import ECAlgorithm

from app.core import container
from app.core.config import get_settings, load_settings
from app.core.exceptions import ServiceUnavailableError
from app.core.security import (
    OidcJwksTokenVerifier,
    SupabaseJWTVerifier,
    TokenVerifierPort,
    VerifiedTokenClaims,
    reset_jwt_verifier,
)
from app.db.conexion import (
    DatabaseHealthCheckerPort,
    MemoryHealthChecker,
    SupabaseHealthChecker,
)
from app.main import create_app
from app.modules.access.ports import AccessRepositoryPort
from app.modules.access.repository import SupabaseAccessRepository
from app.modules.access.schemas.accessSchemas import AccessRequest
from app.modules.access.service import AccessService
from app.modules.ai_settings.ports import (
    AiProvidersClientPort,
    AiSettingsRepositoryPort,
)
from app.modules.ai_settings.providers_client import AiProvidersClient
from app.modules.ai_settings.repository import (
    InMemoryAiSettingsRepository,
    SupabaseAiSettingsRepository,
    reset_fallback_state,
)
from app.modules.ai_settings.service import AiSettingsService
from app.modules.auth.ports import AuthRepositoryPort
from app.modules.auth.repository import SupabaseAuthRepository
from app.modules.auth.schemas.loginSchemas import CurrentUserResponse, ProfileStatus
from app.modules.auth.service import AuthService
from app.modules.users.ports import UserAdminRepositoryPort
from app.modules.users.repository import SupabaseUserAdminRepository
from app.modules.users.service import UserAdminService


def test_adapters_implement_runtime_protocol_ports(settings):
    sentinel_client: Any = object()

    assert isinstance(SupabaseAuthRepository(client=sentinel_client), AuthRepositoryPort)
    assert isinstance(SupabaseUserAdminRepository(client=sentinel_client), UserAdminRepositoryPort)
    assert isinstance(SupabaseAccessRepository(client=sentinel_client), AccessRepositoryPort)
    assert isinstance(SupabaseAiSettingsRepository(client=sentinel_client), AiSettingsRepositoryPort)
    assert isinstance(InMemoryAiSettingsRepository(), AiSettingsRepositoryPort)
    assert isinstance(AiProvidersClient(), AiProvidersClientPort)

    oidc_verifier = OidcJwksTokenVerifier(
        issuer_url="https://idp.example.com",
        jwks_url="https://idp.example.com/.well-known/jwks.json",
    )
    assert isinstance(oidc_verifier, TokenVerifierPort)
    assert isinstance(SupabaseJWTVerifier(settings), TokenVerifierPort)
    assert isinstance(SupabaseHealthChecker(), DatabaseHealthCheckerPort)
    assert isinstance(MemoryHealthChecker(), DatabaseHealthCheckerPort)


def test_generic_oidc_jwks_verifier_works_with_non_supabase_provider(monkeypatch):
    private_key = ec.generate_private_key(ec.SECP256R1())
    kid = "custom-oidc-kid-1"
    public_jwk = json.loads(ECAlgorithm.to_jwk(private_key.public_key()))
    public_jwk.update({"kid": kid, "alg": "ES256", "use": "sig"})

    issuer = "https://idp.gmingenieros.com/oauth2"
    jwks_url = f"{issuer}/.well-known/jwks.json"
    audience = "gm-virtual-assistant"
    seen_headers: list[dict[str, str]] = []

    def jwks_handler(request: httpx.Request) -> httpx.Response:
        seen_headers.append(dict(request.headers))
        assert str(request.url) == jwks_url
        return httpx.Response(200, json={"keys": [public_jwk]})

    user_id = uuid4()
    now = int(time.time())
    token = jwt.encode(
        {
            "sub": str(user_id),
            "email": "arquitecto@gmingenieros.com",
            "name": "Arquitecto OIDC",
            "iat": now,
            "exp": now + 600,
            "iss": issuer,
            "aud": audience,
        },
        private_key,
        algorithm="ES256",
        headers={"kid": kid, "alg": "ES256"},
    )

    verifier = OidcJwksTokenVerifier(
        issuer_url=issuer,
        jwks_url=jwks_url,
        audience=audience,
        transport=httpx.MockTransport(jwks_handler),
    )
    claims = asyncio.run(verifier.verify_access_token(token))
    assert claims.user_id == user_id
    assert claims.email == "arquitecto@gmingenieros.com"
    assert claims.full_name_hint == "Arquitecto OIDC"
    assert seen_headers and "apikey" not in seen_headers[0]

    monkeypatch.setenv("AUTH_PROVIDER", "oidc")
    monkeypatch.setenv("AUTH_ISSUER_URL", issuer)
    monkeypatch.setenv("AUTH_JWKS_URL", jwks_url)
    monkeypatch.setenv("AUTH_AUDIENCE", audience)
    get_settings.cache_clear()
    reset_jwt_verifier()
    try:
        built = container.get_token_verifier()
        assert type(built) is OidcJwksTokenVerifier
        assert built.expected_issuer == issuer
        assert built.jwks_url == jwks_url
    finally:
        reset_jwt_verifier()


def test_container_switches_provider_via_db_provider_env(monkeypatch):
    reset_fallback_state()
    monkeypatch.setenv("DB_PROVIDER", "memory")
    get_settings.cache_clear()
    cfg = load_settings(_env_file=None)

    repo = container.get_ai_settings_repository(cfg)
    assert isinstance(repo, InMemoryAiSettingsRepository)

    with pytest.raises(ServiceUnavailableError) as exc_info:
        container.get_auth_repository(cfg)
    assert exc_info.value.code == "unsupported_db_provider"

    app = create_app(cfg)
    with TestClient(app) as client:
        ready = client.get("/health/ready")
    assert ready.status_code == 200
    assert ready.json()["status"] == "ok"
    assert ready.json()["checks"]["memory_store"]["ok"] is True

    monkeypatch.setenv("DB_PROVIDER", "supabase")
    get_settings.cache_clear()
    supa_cfg = load_settings(_env_file=None)
    assert isinstance(container.get_ai_settings_repository(supa_cfg), SupabaseAiSettingsRepository)


def test_services_work_with_custom_mysql_like_repository_implementations():
    now_iso = "2026-11-24T12:00:00+00:00"
    uid = uuid4()
    req_id = uuid4()

    class _MySqlAuthRepo:
        def get_profile_by_id(self, user_id: UUID) -> dict[str, Any] | None:
            return {
                "id": str(user_id),
                "full_name": "Ingeniero MySQL",
                "avatar_url": None,
                "status": "active",
                "approved_by": None,
                "approved_at": None,
                "created_at": now_iso,
                "updated_at": now_iso,
            }

        def update_profile_full_name(self, user_id: UUID, full_name: str) -> dict[str, Any] | None:
            return None

        def update_profile_avatar(self, user_id: UUID, avatar_url: str | None) -> dict[str, Any] | None:
            return {"avatar_url": avatar_url}

        def get_user_role_names(self, user_id: UUID) -> list[str]:
            return ["engineer"]

        def get_user_module_keys(self, user_id: UUID, role_names: list[str]) -> list[str]:
            return ["inicio", "perfil", "solicitudes"]

    class _MySqlUserAdminRepo:
        def list_users(self) -> list[dict[str, Any]]:
            return [
                {
                    "id": str(uid),
                    "full_name": "Ingeniero MySQL",
                    "email": "sql@gmingenieros.com",
                    "avatar_url": None,
                    "status": "active",
                    "roles": ["engineer"],
                    "module_keys": ["inicio", "perfil", "historial"],
                    "created_at": now_iso,
                }
            ]

        def list_roles(self) -> list[dict[str, Any]]:
            return [{"name": "engineer", "module_keys": ["inicio", "perfil"]}]

        def list_dashboard_modules(self) -> list[dict[str, Any]]:
            return [{"key": "inicio", "label": "Inicio"}]

        def set_role_modules(self, role_name: str, reviewer_id: str, module_keys: list[str]) -> None:
            return None

        def set_user_roles(self, user_id: str, reviewer_id: str, role_names: list[str]) -> None:
            return None

        def set_user_modules(self, user_id: str, reviewer_id: str, module_keys: list[str]) -> None:
            return None

        def list_access_decisions(self) -> list[dict[str, Any]]:
            return []

    class _MySqlAccessRepo:
        def save_access_request(self, user_id: str, access_request: AccessRequest) -> dict[str, Any] | None:
            return {"user_id": user_id, "status": "pending"}

        def have_a_requests(self, user_id: str) -> list[dict[str, Any]] | None:
            return None

        def list_access_request(self) -> list[dict[str, Any]] | None:
            return []

        def approve_access_request(self, request_id: UUID, reviewer_id: UUID) -> dict[str, Any]:
            return {"request_id": str(request_id), "role": "viewer"}

        def reject_access_request(self, request_id: UUID, reviewer_id: UUID, reason: str) -> dict[str, Any]:
            return {"request_id": str(request_id), "status": "rejected"}

    assert isinstance(_MySqlAuthRepo(), AuthRepositoryPort)
    assert isinstance(_MySqlUserAdminRepo(), UserAdminRepositoryPort)
    assert isinstance(_MySqlAccessRepo(), AccessRepositoryPort)

    auth_service = AuthService(repository=_MySqlAuthRepo())
    resolved = auth_service.resolve_current_user(
        VerifiedTokenClaims(
            user_id=uid,
            email="sql@gmingenieros.com",
            full_name_hint=None,
            session_id=None,
            raw_claims={},
        ),
        require_active=True,
    )
    assert resolved.full_name == "Ingeniero MySQL"
    assert resolved.roles == ["engineer"]

    admin_actor = CurrentUserResponse(
        id=uid,
        email="admin@gmingenieros.com",
        full_name="Admin",
        status=ProfileStatus.ACTIVE,
        roles=["super_admin"],
        modules=["inicio", "historial", "solicitudes", "perfil"],
        created_at=datetime.now(timezone.utc),
        updated_at=datetime.now(timezone.utc),
    )

    users_service = UserAdminService(repository=_MySqlUserAdminRepo())
    listed = users_service.list_users(admin_actor)
    assert len(listed) == 1
    assert listed[0].email == "sql@gmingenieros.com"

    access_service = AccessService(repository=_MySqlAccessRepo())
    approved = access_service.approve_access_request(admin_actor, req_id)
    assert approved.role == "viewer"

    reset_fallback_state()
    ai_service = AiSettingsService(repository=InMemoryAiSettingsRepository())
    ai_cfg = ai_service.get_settings(admin_actor)
    assert ai_cfg.api_provider == "gemini"


def test_supabase_access_repository_batches_profile_and_email_lookups():
    class _Result:
        def __init__(self, data: Any) -> None:
            self.data = data

    class _QueryStub:
        def __init__(self, data: Any) -> None:
            self._data = data

        def select(self, *_args: Any, **_kwargs: Any) -> _QueryStub:
            return self

        def eq(self, *_args: Any, **_kwargs: Any) -> _QueryStub:
            return self

        def in_(self, *_args: Any, **_kwargs: Any) -> _QueryStub:
            return self

        def order(self, *_args: Any, **_kwargs: Any) -> _QueryStub:
            return self

        def execute(self) -> _Result:
            return _Result(self._data)

    class _AuthAdminStub:
        def __init__(self) -> None:
            self.calls = 0

        def get_user_by_id(self, _uid: str) -> Any:
            self.calls += 1
            raise AssertionError("No debe llamarse Auth Admin cuando SQL ya devolvió el correo")

    class _ClientStub:
        def __init__(self) -> None:
            self.auth = type("Auth", (), {"admin": _AuthAdminStub()})()
            self.table_calls: list[str] = []
            self.rpc_calls: list[str] = []

        def table(self, name: str) -> _QueryStub:
            self.table_calls.append(name)
            if name == "profiles":
                if self.table_calls.count("profiles") == 1:
                    return _QueryStub([{"id": "u-1"}, {"id": "u-2"}])
                return _QueryStub(
                    [
                        {"id": "u-1", "full_name": "Ana"},
                        {"id": "u-2", "full_name": "Luis"},
                    ]
                )
            return _QueryStub(
                [
                    {
                        "id": "r-1",
                        "user_id": "u-1",
                        "message": "Hola 1",
                        "created_at": "2026-11-24T10:00:00+00:00",
                    },
                    {
                        "id": "r-2",
                        "user_id": "u-2",
                        "message": "Hola 2",
                        "created_at": "2026-11-24T10:05:00+00:00",
                    },
                ]
            )

        def rpc(self, fn_name: str) -> _QueryStub:
            self.rpc_calls.append(fn_name)
            return _QueryStub(
                [
                    {"id": "u-1", "email": "ana@gmingenieros.com"},
                    {"id": "u-2", "email": "luis@gmingenieros.com"},
                ]
            )

    client_stub = _ClientStub()
    repo = SupabaseAccessRepository(client=client_stub)
    rows = repo.list_access_request()

    assert [r["emailxd"] for r in rows] == [
        "ana@gmingenieros.com",
        "luis@gmingenieros.com",
    ]
    assert [r["full_name"] for r in rows] == ["Ana", "Luis"]
    assert client_stub.rpc_calls == ["admin_list_users"]
    assert client_stub.auth.admin.calls == 0

    custom_calls: list[list[str]] = []

    def _custom_email_resolver(user_ids: list[str]) -> dict[str, str]:
        custom_calls.append(user_ids)
        return {uid: f"{uid}@custom.local" for uid in user_ids}

    repo_with_custom_resolver = SupabaseAccessRepository(
        client=_ClientStub(),
        email_resolver=_custom_email_resolver,
    )
    custom_rows = repo_with_custom_resolver.list_access_request()
    assert [r["emailxd"] for r in custom_rows] == ["u-1@custom.local", "u-2@custom.local"]
    assert custom_calls == [["u-1", "u-2"]]

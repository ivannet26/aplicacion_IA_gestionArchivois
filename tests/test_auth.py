"""Pruebas de autenticación JWT y autorización basada en estado de perfil (Fase 2)."""

from __future__ import annotations

import json
import time
from typing import Any
from uuid import UUID, uuid4

import jwt
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient
from jwt import PyJWKSet
from jwt.algorithms import ECAlgorithm

from app.core.dependencies import get_auth_repository
from app.core.security import SupabaseJWTVerifier, get_jwt_verifier
from app.main import create_app

_TEST_KID = "test-es256-key-1"
_PRIVATE_KEY = ec.generate_private_key(ec.SECP256R1())
_PUBLIC_JWK = json.loads(ECAlgorithm.to_jwk(_PRIVATE_KEY.public_key()))
_PUBLIC_JWK.update({"kid": _TEST_KID, "alg": "ES256", "use": "sig"})
_JWKS_SET = PyJWKSet.from_dict({"keys": [_PUBLIC_JWK]})


def _make_token(
    settings,
    *,
    sub: str | None = None,
    email: str = "kevin@gmingenieros.com",
    exp_offset: int = 3600,
    iss: str | None = None,
    aud: str = "authenticated",
    kid: str = _TEST_KID,
    user_metadata: dict[str, Any] | None = None,
) -> str:
    now = int(time.time())
    payload = {
        "sub": sub or str(uuid4()),
        "email": email,
        "iat": now,
        "exp": now + exp_offset,
        "iss": iss or f"{settings.supabase_url}/auth/v1",
        "aud": aud,
        "user_metadata": user_metadata or {"full_name": "Kevin GM"},
    }
    return jwt.encode(
        payload,
        _PRIVATE_KEY,
        algorithm="ES256",
        headers={"kid": kid, "alg": "ES256"},
    )


class _FakeAuthRepo:
    def __init__(self, profile: dict[str, Any] | None, roles: list[str] | None = None) -> None:
        self.profile = profile
        self.roles = roles or []
        self.updated_name: str | None = None

    def get_profile_by_id(self, user_id: UUID) -> dict[str, Any] | None:
        return self.profile

    def update_profile_full_name(self, user_id: UUID, full_name: str) -> dict[str, Any] | None:
        self.updated_name = full_name
        if self.profile is not None:
            self.profile = {**self.profile, "full_name": full_name}
        return self.profile

    def get_user_role_names(self, user_id: UUID) -> list[str]:
        return self.roles

    def get_user_module_keys(self, user_id: UUID, role_names: list[str]) -> list[str]:
        return ["inicio", "perfil"]


def _sample_profile(user_id: UUID, *, status: str = "active", full_name: str = "Kevin GM") -> dict[str, Any]:
    return {
        "id": str(user_id),
        "full_name": full_name,
        "status": status,
        "approved_by": None,
        "approved_at": None,
        "created_at": "2026-11-02T17:00:00+00:00",
        "updated_at": "2026-11-02T17:00:00+00:00",
    }


def _client_with_repo(settings, repo: _FakeAuthRepo) -> TestClient:
    app = create_app(settings)
    verifier = SupabaseJWTVerifier(settings, jwks_set=_JWKS_SET)
    app.dependency_overrides[get_jwt_verifier] = lambda: verifier
    app.dependency_overrides[get_auth_repository] = lambda: repo
    return TestClient(app, raise_server_exceptions=False)


def test_missing_bearer_token_returns_401(settings):
    with _client_with_repo(settings, _FakeAuthRepo(None)) as client:
        response = client.get("/auth/me")
        assert response.status_code == 401
        assert response.json()["error"]["code"] == "missing_token"


def test_expired_token_returns_401(settings):
    user_id = uuid4()
    token = _make_token(settings, sub=str(user_id), exp_offset=-60)
    with _client_with_repo(settings, _FakeAuthRepo(_sample_profile(user_id))) as client:
        response = client.get("/auth/me", headers={"Authorization": f"Bearer {token}"})
        assert response.status_code == 401
        assert response.json()["error"]["code"] == "token_expired"


def test_invalid_issuer_or_audience_returns_401(settings):
    user_id = uuid4()
    bad_iss = _make_token(settings, sub=str(user_id), iss="https://evil.supabase.co/auth/v1")
    bad_aud = _make_token(settings, sub=str(user_id), aud="anon")

    with _client_with_repo(settings, _FakeAuthRepo(_sample_profile(user_id))) as client:
        r1 = client.get("/auth/me", headers={"Authorization": f"Bearer {bad_iss}"})
        assert r1.status_code == 401
        assert r1.json()["error"]["code"] == "invalid_token_issuer"

        r2 = client.get("/auth/me", headers={"Authorization": f"Bearer {bad_aud}"})
        assert r2.status_code == 401
        assert r2.json()["error"]["code"] == "invalid_token_audience"


def test_nonexistent_profile_returns_404(settings):
    user_id = uuid4()
    token = _make_token(settings, sub=str(user_id))
    with _client_with_repo(settings, _FakeAuthRepo(None)) as client:
        response = client.get("/auth/me", headers={"Authorization": f"Bearer {token}"})
        assert response.status_code == 404
        assert response.json()["error"]["code"] == "profile_not_found"


def test_suspended_user_is_blocked_even_with_valid_jwt(settings):
    user_id = uuid4()
    token = _make_token(settings, sub=str(user_id))
    repo = _FakeAuthRepo(_sample_profile(user_id, status="suspended"))
    with _client_with_repo(settings, repo) as client:
        response = client.get("/auth/me", headers={"Authorization": f"Bearer {token}"})
        assert response.status_code == 403
        assert response.json()["error"]["code"] == "account_suspended"


def test_rejected_user_is_blocked(settings):
    user_id = uuid4()
    token = _make_token(settings, sub=str(user_id))
    repo = _FakeAuthRepo(_sample_profile(user_id, status="rejected"))
    with _client_with_repo(settings, repo) as client:
        response = client.get("/auth/me", headers={"Authorization": f"Bearer {token}"})
        assert response.status_code == 403
        assert response.json()["error"]["code"] == "account_rejected"


def test_pending_user_can_read_me_but_not_verify_active(settings):
    user_id = uuid4()
    token = _make_token(settings, sub=str(user_id))
    repo = _FakeAuthRepo(_sample_profile(user_id, status="pending_approval"))
    with _client_with_repo(settings, repo) as client:
        r_me = client.get("/auth/me", headers={"Authorization": f"Bearer {token}"})
        assert r_me.status_code == 200
        assert r_me.json()["status"] == "pending_approval"

        r_active = client.get("/auth/verify-active", headers={"Authorization": f"Bearer {token}"})
        assert r_active.status_code == 403
        assert r_active.json()["error"]["code"] == "account_pending_approval"


def test_active_user_ignores_forged_user_metadata_roles_and_uses_db_roles(settings):
    user_id = uuid4()
    # Intento malicioso de inyectar rol super_admin en user_metadata
    token = _make_token(
        settings,
        sub=str(user_id),
        user_metadata={"full_name": "Kevin GM", "role": "super_admin", "roles": ["super_admin"]},
    )
    repo = _FakeAuthRepo(_sample_profile(user_id, status="active"), roles=["engineer"])
    with _client_with_repo(settings, repo) as client:
        response = client.get("/auth/verify-active", headers={"Authorization": f"Bearer {token}"})
        assert response.status_code == 200
        user_data = response.json()["user"]
        assert user_data["status"] == "active"
        assert user_data["roles"] == ["engineer"]


def test_google_name_hint_syncs_when_profile_has_placeholder_name(settings):
    user_id = uuid4()
    token = _make_token(
        settings,
        sub=str(user_id),
        user_metadata={"name": "Kevin Desde Google"},
    )
    repo = _FakeAuthRepo(_sample_profile(user_id, status="pending_approval", full_name="Usuario sin nombre"))
    with _client_with_repo(settings, repo) as client:
        response = client.get("/auth/me", headers={"Authorization": f"Bearer {token}"})
        assert response.status_code == 200
        assert response.json()["full_name"] == "Kevin Desde Google"
        assert repo.updated_name == "Kevin Desde Google"

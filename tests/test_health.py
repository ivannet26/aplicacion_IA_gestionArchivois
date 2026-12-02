from __future__ import annotations

import asyncio

import httpx

from app.db import conexion
from app.db.conexion import CheckResult, SupabaseHealth, check_supabase_connection
from app.modules.health import router as health_router_module
from tests.conftest import TEST_SECRET


def test_health_liveness(client):
    response = client.get("/health")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["environment"] == "test"
    assert "version" in body


def test_root(client):
    assert client.get("/").json()["health"] == "/health"


def test_readiness_ok(client, monkeypatch):
    async def fake_check(_settings):
        return SupabaseHealth(
            ok=True,
            checks={"auth": CheckResult(ok=True, status_code=200, latency_ms=5.0)},
        )

    monkeypatch.setattr(health_router_module, "check_supabase_connection", fake_check)
    response = client.get("/health/ready")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"
    assert response.json()["checks"]["supabase_auth"]["ok"] is True


def test_readiness_degraded_returns_503(client, monkeypatch):
    async def fake_check(_settings):
        return SupabaseHealth(
            ok=False,
            checks={
                "auth": CheckResult(ok=True, status_code=200),
                "secret_key": CheckResult(ok=False, status_code=401, error="clave inválida"),
            },
        )

    monkeypatch.setattr(health_router_module, "check_supabase_connection", fake_check)
    response = client.get("/health/ready")
    assert response.status_code == 503
    body = response.json()
    assert body["status"] == "degraded"
    assert body["checks"]["supabase_secret_key"]["ok"] is False


# --- check_supabase_connection con transporte simulado (sin red) ---------------


def _run(settings, handler):
    return asyncio.run(
        check_supabase_connection(settings, transport=httpx.MockTransport(handler))
    )


def test_connection_check_all_ok(settings):
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={})

    result = _run(settings, handler)
    assert result.ok
    assert set(result.checks) == {"auth", "database", "secret_key"}
    assert all(r.headers["apikey"] == TEST_SECRET for r in seen)
    # Las claves sb_secret_ no se envían como Bearer.
    assert all("authorization" not in r.headers for r in seen)
    assert {r.url.host for r in seen} == {"test-project.supabase.co"}


def test_connection_check_detects_invalid_key(settings):
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.startswith("/auth/v1/admin"):
            return httpx.Response(401, json={"message": "invalid"})
        return httpx.Response(200, json={})

    result = _run(settings, handler)
    assert not result.ok
    assert result.checks["secret_key"].error == "clave inválida o sin privilegios"
    assert result.checks["auth"].ok


def test_connection_check_handles_network_errors(settings):
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectTimeout("timeout", request=request)

    result = _run(settings, handler)
    assert not result.ok
    assert all(check.error == "timeout" for check in result.checks.values())
    assert TEST_SECRET not in repr(result)


def test_supabase_admin_client_is_singleton(monkeypatch):
    created = []

    def fake_create_client(url, key, options=None):
        created.append((url, key))
        return object()

    monkeypatch.setattr(conexion, "create_client", fake_create_client)
    conexion.reset_supabase_client()
    try:
        first = conexion.get_supabase_admin()
        second = conexion.get_supabase_admin()
    finally:
        conexion.reset_supabase_client()
    assert first is second
    assert created == [("https://test-project.supabase.co", TEST_SECRET)]

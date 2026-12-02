from __future__ import annotations

import logging

from fastapi.testclient import TestClient
from pydantic import BaseModel

from app.core.exceptions import ForbiddenError, NotFoundError
from app.core.logging import REDACTED, SecretRedactingFilter
from app.main import create_app


def _assert_error_shape(body: dict, code: str) -> None:
    assert set(body) == {"error"}
    assert set(body["error"]) == {"code", "message", "details", "request_id"}
    assert body["error"]["code"] == code
    assert body["error"]["request_id"]


def test_unknown_route_returns_uniform_404(client):
    response = client.get("/no-existe")
    assert response.status_code == 404
    _assert_error_shape(response.json(), "not_found")
    assert response.headers["X-Request-ID"] == response.json()["error"]["request_id"]


def test_method_not_allowed(client):
    response = client.post("/health")
    assert response.status_code == 405
    _assert_error_shape(response.json(), "method_not_allowed")


class _ValidationPayload(BaseModel):
    email: str
    password: str


def _app_with_test_routes(settings):
    app = create_app(settings)

    @app.get("/_test/not-found")
    async def raise_not_found():
        raise NotFoundError("Proyecto no encontrado", details={"id": "x"})

    @app.get("/_test/forbidden")
    async def raise_forbidden():
        raise ForbiddenError()

    @app.post("/_test/validate")
    async def validate(payload: _ValidationPayload):
        return payload

    @app.get("/_test/crash")
    async def crash():
        raise RuntimeError("detalle interno con sb_secret_TEST_ONLY_0123456789abcdef")

    return app


def test_app_errors_use_uniform_format(settings):
    with TestClient(_app_with_test_routes(settings), raise_server_exceptions=False) as c:
        response = c.get("/_test/not-found")
        assert response.status_code == 404
        _assert_error_shape(response.json(), "not_found")
        assert response.json()["error"]["message"] == "Proyecto no encontrado"
        assert response.json()["error"]["details"] == {"id": "x"}

        response = c.get("/_test/forbidden")
        assert response.status_code == 403
        _assert_error_shape(response.json(), "forbidden")


def test_validation_errors_do_not_echo_input(settings):
    with TestClient(_app_with_test_routes(settings), raise_server_exceptions=False) as c:
        response = c.post("/_test/validate", json={"password": "SuperSecreta123"})
        assert response.status_code == 422
        body = response.json()
        _assert_error_shape(body, "validation_error")
        assert body["error"]["details"][0]["field"] == "body.email"
        assert "SuperSecreta123" not in response.text


def test_unhandled_errors_hide_internal_details(settings):
    with TestClient(_app_with_test_routes(settings), raise_server_exceptions=False) as c:
        response = c.get("/_test/crash")
        assert response.status_code == 500
        _assert_error_shape(response.json(), "internal_error")
        assert "detalle interno" not in response.text
        assert "sb_secret_" not in response.text


def test_request_id_is_propagated_or_generated(client):
    response = client.get("/health", headers={"X-Request-ID": "electron-abc.123"})
    assert response.headers["X-Request-ID"] == "electron-abc.123"

    response = client.get("/health", headers={"X-Request-ID": "invalid id <script>"})
    assert response.headers["X-Request-ID"] != "invalid id <script>"
    assert len(response.headers["X-Request-ID"]) == 32


def test_cors_allows_only_configured_origins(client):
    preflight = {
        "Access-Control-Request-Method": "GET",
        "Access-Control-Request-Headers": "Authorization",
    }
    allowed = client.options("/health", headers={"Origin": "http://localhost:5173", **preflight})
    assert allowed.status_code == 200
    assert allowed.headers["access-control-allow-origin"] == "http://localhost:5173"

    denied = client.options("/health", headers={"Origin": "http://evil.test", **preflight})
    assert "access-control-allow-origin" not in denied.headers


def test_docs_disabled_in_production(monkeypatch):
    from app.core.config import load_settings

    monkeypatch.setenv("APP_ENV", "production")
    with TestClient(create_app(load_settings(_env_file=None))) as c:
        assert c.get("/docs").status_code == 404
        assert c.get("/openapi.json").status_code == 404


def test_log_filter_redacts_secrets():
    secret = "sb_secret_abcdefghijklmnop"
    record = logging.LogRecord("gm", logging.INFO, __file__, 1, "key=%s", (secret,), None)
    SecretRedactingFilter([secret]).filter(record)
    assert secret not in record.getMessage()
    assert REDACTED in record.getMessage()


def test_unhandled_error_log_redacts_secret(settings, capsys):
    with TestClient(_app_with_test_routes(settings), raise_server_exceptions=False) as c:
        c.get("/_test/crash")
    captured = capsys.readouterr()
    assert "sb_secret_TEST_ONLY_0123456789abcdef" not in captured.out + captured.err

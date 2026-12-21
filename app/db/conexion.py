"""Conexión con Supabase (solo backend).

- ``get_supabase_admin()`` devuelve un cliente con la clave SECRETA. Omite RLS, por lo que
  solo debe usarse en servicios del backend que ya validaron identidad y permisos.
- ``check_supabase_connection()`` verifica conectividad sin depender del esquema de la DB.
"""

from __future__ import annotations

import asyncio
import threading
import time
from dataclasses import dataclass, field
from typing import Protocol, runtime_checkable

import httpx
from sqlalchemy import text
from supabase import Client, ClientOptions, create_client

from app.core.config import Settings, get_settings
from app.core.logging import get_logger
from app.db.sql_engine import get_sql_engine

logger = get_logger("db")

_client: Client | None = None
_client_lock = threading.Lock()


def get_supabase_admin() -> Client:
    """Cliente Supabase con privilegios de servicio (singleton perezoso)."""
    global _client
    if _client is None:
        with _client_lock:
            if _client is None:
                settings = get_settings()
                _client = create_client(
                    settings.supabase_url,
                    settings.supabase_secret_key.get_secret_value(),
                    options=ClientOptions(
                        auto_refresh_token=False,
                        persist_session=False,
                        postgrest_client_timeout=settings.supabase_timeout_seconds,
                    ),
                )
                logger.info("Cliente Supabase inicializado para %s", settings.supabase_url)
    return _client


def reset_supabase_client() -> None:
    """Descarta el cliente cacheado (útil en pruebas o tras rotar claves)."""
    global _client
    with _client_lock:
        _client = None


@dataclass
class CheckResult:
    ok: bool
    status_code: int | None = None
    latency_ms: float | None = None
    error: str | None = None


@dataclass
class DatabaseHealth:
    ok: bool
    checks: dict[str, CheckResult] = field(default_factory=dict)
    provider: str = "supabase"


SupabaseHealth = DatabaseHealth


@runtime_checkable
class DatabaseHealthCheckerPort(Protocol):
    """Puerto para verificar la disponibilidad del motor de persistencia activo."""

    async def check(self, settings: Settings | None = None) -> DatabaseHealth: ...


# nombre -> ruta
_CHECKS: dict[str, str] = {
    # Servicio de autenticación (GoTrue) disponible.
    "auth": "/auth/v1/health",
    # API REST de PostgreSQL (PostgREST) disponible; independiente del esquema.
    "database": "/rest/v1/",
    # La clave configurada realmente tiene privilegios de servicio.
    "secret_key": "/auth/v1/admin/users?page=1&per_page=1",
}


async def _run_check(client: httpx.AsyncClient, base_url: str, path: str) -> CheckResult:
    start = time.perf_counter()
    try:
        response = await client.get(base_url + path)
    except httpx.TimeoutException:
        return CheckResult(ok=False, error="timeout")
    except httpx.HTTPError as exc:
        return CheckResult(ok=False, error=type(exc).__name__)
    latency = round((time.perf_counter() - start) * 1000, 1)
    ok = response.status_code == 200
    error = None
    if not ok:
        error = (
            "clave inválida o sin privilegios"
            if response.status_code in (401, 403)
            else f"respuesta HTTP {response.status_code}"
        )
    return CheckResult(ok=ok, status_code=response.status_code, latency_ms=latency, error=error)


async def check_supabase_connection(
    settings: Settings | None = None,
    *,
    transport: httpx.AsyncBaseTransport | None = None,
) -> DatabaseHealth:
    """Verifica Auth, REST/DB y privilegios de la clave en Supabase."""
    settings = settings or get_settings()
    key = settings.supabase_secret_key.get_secret_value()
    headers = {"apikey": key}
    # Las claves legacy (JWT) también deben enviarse como Bearer.
    if key.startswith("eyJ"):
        headers["Authorization"] = f"Bearer {key}"

    async with httpx.AsyncClient(
        headers=headers,
        timeout=settings.supabase_timeout_seconds,
        transport=transport,
    ) as client:
        names = list(_CHECKS)
        results = await asyncio.gather(
            *(_run_check(client, settings.supabase_url, _CHECKS[name]) for name in names)
        )

    checks = dict(zip(names, results, strict=True))
    return DatabaseHealth(
        ok=all(result.ok for result in checks.values()),
        checks=checks,
        provider="supabase",
    )


class SupabaseHealthChecker:
    """Adaptador de health check para el proveedor Supabase."""

    def __init__(self, *, transport: httpx.AsyncBaseTransport | None = None) -> None:
        self._transport = transport

    async def check(self, settings: Settings | None = None) -> DatabaseHealth:
        return await check_supabase_connection(settings, transport=self._transport)


class MemoryHealthChecker:
    """Adaptador de health check para almacenamiento en memoria."""

    async def check(self, settings: Settings | None = None) -> DatabaseHealth:
        return DatabaseHealth(
            ok=True,
            provider="memory",
            checks={"store": CheckResult(ok=True, status_code=200, latency_ms=0.0)},
        )


def _ping_sql(cfg: Settings) -> CheckResult:
    start = time.perf_counter()
    try:
        engine = get_sql_engine(cfg)
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
    except Exception as exc:
        latency = round((time.perf_counter() - start) * 1000, 1)
        return CheckResult(
            ok=False,
            latency_ms=latency,
            error=f"{type(exc).__name__}: {exc}",
        )
    latency = round((time.perf_counter() - start) * 1000, 1)
    return CheckResult(ok=True, status_code=200, latency_ms=latency)


class SqlHealthChecker:
    """Adaptador de health check para motores SQL vía SQLAlchemy."""

    async def check(self, settings: Settings | None = None) -> DatabaseHealth:
        cfg = settings or get_settings()
        result = await asyncio.to_thread(_ping_sql, cfg)
        return DatabaseHealth(
            ok=result.ok,
            provider="sql",
            checks={"database": result},
        )


async def check_database_connection(
    settings: Settings | None = None,
    *,
    transport: httpx.AsyncBaseTransport | None = None,
) -> DatabaseHealth:
    """Despacha el chequeo de salud hacia el proveedor de base de datos activo."""
    cfg = settings or get_settings()
    if cfg.db_provider == "memory":
        return await MemoryHealthChecker().check(cfg)
    if cfg.db_provider == "sql":
        return await SqlHealthChecker().check(cfg)
    return await SupabaseHealthChecker(transport=transport).check(cfg)

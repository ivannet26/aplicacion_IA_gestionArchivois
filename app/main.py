"""Punto de entrada de la API de GM Ingenieros.

Ejecutar en desarrollo (desde ``backend/``):

    .venv\\Scripts\\python -m uvicorn app.main:app --reload
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.core.config import Settings, get_settings
from app.core.exceptions import register_exception_handlers
from app.core.logging import configure_logging, get_logger
from app.core.middleware import REQUEST_ID_HEADER, RequestContextMiddleware
from app.db.conexion import check_database_connection
from app.db.sql_engine import dispose_sql_engine
from app.modules.auth.login import router as auth_router
from app.modules.health.router import router as health_router
from app.modules.access.access import router as access_router
from app.modules.ai_settings.router import router as ai_router
from app.modules.drive.router import router as drive_router
from app.modules.users.router import router as admin_router

logger = get_logger("main")


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or get_settings()
    configure_logging(settings.log_level, settings.secret_values())

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        logger.info("Iniciando %s | %s", settings.app_name, settings.public_summary())
        if settings.supabase_check_on_startup:
            result = await check_database_connection(settings)
            if result.ok:
                logger.info("Conexión con base de datos (%s) verificada", settings.db_provider)
            else:
                failed = {name: check.error for name, check in result.checks.items() if not check.ok}
                # No detenemos el arranque: /health/ready reportará el estado degradado.
                logger.error("Motor de persistencia (%s) no disponible o mal configurado: %s", settings.db_provider, failed)
        yield
        if settings.db_provider == "sql":
            dispose_sql_engine()
        logger.info("Deteniendo %s", settings.app_name)

    app = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        lifespan=lifespan,
        # En producción no se publica la documentación interactiva.
        docs_url=None if settings.is_production else "/docs",
        redoc_url=None,
        openapi_url=None if settings.is_production else "/openapi.json",
    )

    # El último middleware añadido es el más externo: RequestContext envuelve a CORS
    # para que también las respuestas preflight lleven X-Request-ID.
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", REQUEST_ID_HEADER],
        expose_headers=[REQUEST_ID_HEADER],
    )
    app.add_middleware(RequestContextMiddleware)

    register_exception_handlers(app)

    # Los endpoints usan Depends(get_settings); garantizamos que reciban esta instancia.
    app.dependency_overrides[get_settings] = lambda: settings

    app.include_router(health_router)
    app.include_router(auth_router)
    app.include_router(access_router)
    app.include_router(admin_router)
    app.include_router(ai_router)
    app.include_router(drive_router)
    @app.get("/", include_in_schema=False)
    async def root() -> dict[str, str]:
        return {"message": "API GM Ingenieros funcionando", "health": "/health"}

    return app


app = create_app()



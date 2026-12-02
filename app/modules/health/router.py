"""Endpoints de salud del servicio.

- ``GET /health``        Liveness: el proceso responde. No consulta servicios externos.
- ``GET /health/ready``  Readiness: verifica Supabase. Devuelve 503 si algo falla.
"""

from __future__ import annotations

from dataclasses import asdict
from typing import Annotated

from fastapi import APIRouter, Depends, status
from fastapi.responses import JSONResponse

from app.core.config import Settings, get_settings
from app.db.conexion import check_database_connection, check_supabase_connection
from app.modules.health.schemas import HealthResponse, ReadinessResponse

router = APIRouter(prefix="/health", tags=["health"])

SettingsDep = Annotated[Settings, Depends(get_settings)]


@router.get("", response_model=HealthResponse, summary="Liveness")
async def health(settings: SettingsDep) -> HealthResponse:
    return HealthResponse(
        status="ok",
        service=settings.app_name,
        version=settings.app_version,
        environment=settings.app_env.value,
    )


@router.get(
    "/ready",
    response_model=ReadinessResponse,
    summary="Readiness (verifica motor de persistencia activo)",
    responses={503: {"model": ReadinessResponse, "description": "Alguna dependencia no responde"}},
)
async def readiness(settings: SettingsDep) -> JSONResponse:
    if settings.db_provider == "supabase":
        result = await check_supabase_connection(settings)
    else:
        result = await check_database_connection(settings)
    prefix = result.provider
    body = ReadinessResponse(
        status="ok" if result.ok else "degraded",
        checks={f"{prefix}_{name}": asdict(check) for name, check in result.checks.items()},
    )
    return JSONResponse(
        status_code=status.HTTP_200_OK if result.ok else status.HTTP_503_SERVICE_UNAVAILABLE,
        content=body.model_dump(),
    )

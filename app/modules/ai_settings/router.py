"""Endpoints FastAPI para configuración corporativa de modelos IA Cloud."""

from __future__ import annotations

from collections.abc import AsyncIterator
import json
import time
from typing import Annotated

from fastapi import APIRouter, Depends
from fastapi.responses import StreamingResponse

from app.core.config import Settings, get_settings
from app.core.container import get_ai_settings_service as build_ai_settings_service
from app.core.dependencies import ActiveUserDep
from app.core.exceptions import AppError
from app.modules.ai_settings.schemas import (
    AiChatRequest,
    AiChatResponse,
    AiCloudSettingsResponse,
    AiSttRequest,
    AiSttResponse,
    AiTtsRequest,
    AiTtsResponse,
    CloudProvider,
    DiscoverModelsRequest,
    DiscoverModelsResponse,
    TestProxyResponse,
    UpdateAiCloudSettingsRequest,
)
from app.modules.ai_settings.service import AiSettingsService

router = APIRouter(prefix="/ai", tags=["ai"])


# Fabrica del servicio delegada al Composition Root (container.py) y sobre-escribible en pytest
def get_ai_settings_service(
    settings: Annotated[Settings, Depends(get_settings)],
) -> AiSettingsService:
    return build_ai_settings_service(settings)


AiSettingsServiceDep = Annotated[AiSettingsService, Depends(get_ai_settings_service)]


# Lee la config actual (enmascara o esconde llaves segun el rol del usuario)
@router.get("/settings", response_model=AiCloudSettingsResponse, response_model_by_alias=True)
async def get_ai_cloud_settings(
    current_user: ActiveUserDep,
    service: AiSettingsServiceDep,
) -> AiCloudSettingsResponse:
    return service.get_settings(current_user)


# Guarda catalogo, modelos activos y llaves nuevas (solo super_admin)
@router.put("/settings", response_model=AiCloudSettingsResponse, response_model_by_alias=True)
async def update_ai_cloud_settings(
    payload: UpdateAiCloudSettingsRequest,
    current_user: ActiveUserDep,
    service: AiSettingsServiceDep,
) -> AiCloudSettingsResponse:
    return service.update_settings(current_user, payload)


# Prueba la conexion real con el proveedor activo (ahora con await porque usa httpx async)
@router.post("/test-proxy", response_model=TestProxyResponse, response_model_by_alias=True)
async def test_ai_proxy_connection(
    current_user: ActiveUserDep,
    service: AiSettingsServiceDep,
) -> TestProxyResponse:
    return await service.test_proxy(current_user)


# Lista modelos disponibles para una API Key sin persistir cambios hasta que toquen Guardar
@router.post(
    "/providers/{provider}/discover",
    response_model=DiscoverModelsResponse,
    response_model_by_alias=True,
)
async def discover_ai_provider_models(
    provider: CloudProvider,
    payload: DiscoverModelsRequest,
    current_user: ActiveUserDep,
    service: AiSettingsServiceDep,
) -> DiscoverModelsResponse:
    return await service.discover_models(current_user, provider, payload)


# Envia un mensaje de chat a Capri usando la API Key cifrada del servidor
@router.post("/chat", response_model=AiChatResponse, response_model_by_alias=True)
async def send_ai_chat_message(
    payload: AiChatRequest,
    current_user: ActiveUserDep,
    service: AiSettingsServiceDep,
) -> AiChatResponse:
    return await service.chat(current_user, payload)


@router.post("/chat/stream")
async def stream_ai_chat_message(
    payload: AiChatRequest,
    current_user: ActiveUserDep,
    service: AiSettingsServiceDep,
) -> StreamingResponse:
    provider, model_id, delta_stream = service.stream_chat(current_user, payload)

    async def _sse_events() -> AsyncIterator[str]:
        started = time.perf_counter()
        yield f"data: {json.dumps({'type': 'meta', 'provider': provider, 'modelId': model_id})}\n\n"
        try:
            async for delta in delta_stream:
                yield f"data: {json.dumps({'type': 'delta', 'text': delta})}\n\n"
            latency_ms = round((time.perf_counter() - started) * 1000, 1)
            yield f"data: {json.dumps({'type': 'done', 'latencyMs': latency_ms})}\n\n"
        except AppError as exc:
            yield f"data: {json.dumps({'type': 'error', 'code': exc.code, 'message': exc.message})}\n\n"
        except Exception as exc:
            yield f"data: {json.dumps({'type': 'error', 'code': 'stream_error', 'message': f'{type(exc).__name__}: {exc}'})}\n\n"

    return StreamingResponse(
        _sse_events(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
        },
    )


# Transcribe audio del micrófono a texto en español con glosario de ingeniería (STT)
@router.post("/stt", response_model=AiSttResponse, response_model_by_alias=True)
async def transcribe_ai_speech(
    payload: AiSttRequest,
    current_user: ActiveUserDep,
    service: AiSettingsServiceDep,
) -> AiSttResponse:
    return await service.transcribe_speech(current_user, payload)


# Sintetiza texto a voz neuronal natural (TTS) devolviendo audio WAV/MP3 en Base64
@router.post("/tts", response_model=AiTtsResponse, response_model_by_alias=True)
async def synthesize_ai_speech(
    payload: AiTtsRequest,
    current_user: ActiveUserDep,
    service: AiSettingsServiceDep,
) -> AiTtsResponse:
    return await service.synthesize_speech(current_user, payload)

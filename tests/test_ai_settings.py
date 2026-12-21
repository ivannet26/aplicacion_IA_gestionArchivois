"""Pruebas unitarias del módulo de configuración corporativa IA Cloud (3 tablas)."""

from __future__ import annotations

from datetime import datetime, timezone
from uuid import uuid4
import httpx
from fastapi.testclient import TestClient
from app.main import create_app
from app.core.dependencies import get_active_user
from app.modules.ai_settings.providers_client import AiProvidersClient
from app.modules.ai_settings.repository import AiSettingsRepository, reset_fallback_state, _fallback_state
from app.modules.ai_settings.router import get_ai_settings_service
from app.modules.ai_settings.service import AiSettingsService
from app.modules.auth.schemas.loginSchemas import CurrentUserResponse, ProfileStatus


class _FailingClient:
    def table(self, _name: str):
        raise RuntimeError("Simulación sin tablas Supabase")


def _sample_user(*, is_super_admin: bool) -> CurrentUserResponse:
    now = datetime.now(timezone.utc)
    roles = ["super_admin"] if is_super_admin else ["viewer"]
    return CurrentUserResponse(
        id=uuid4(),
        email="admin@gmingenieros.com" if is_super_admin else "user@gmingenieros.com",
        full_name="Admin GM" if is_super_admin else "Usuario GM",
        status=ProfileStatus.ACTIVE,
        roles=roles,
        modules=["inicio", "configuracion", "perfil"],
        created_at=now,
        updated_at=now,
    )


def _client_for_user(
        settings,
        *,
        is_super_admin: bool,
        transport: httpx.AsyncBaseTransport | None = None,
) -> TestClient:
    app = create_app(settings)
    user = _sample_user(is_super_admin = is_super_admin)
    repo = AiSettingsRepository(client=_FailingClient(), use_memory_fallback=True)
    providers_client = AiProvidersClient(transport=transport)
    service = AiSettingsService(repository= repo, providers_client = providers_client)
    app.dependency_overrides[get_active_user] = lambda: user
    app.dependency_overrides[get_ai_settings_service] = lambda: service
    return TestClient(app, raise_server_exceptions=False)


def test_get_ai_settings_filters_hidden_models_and_hides_masks_for_non_admin(settings):
    reset_fallback_state()

    
    with _client_for_user(settings, is_super_admin=False) as client:
        response = client.get("/ai/settings")
    assert response.status_code == 200
    body = response.json()
    assert body["apiProvider"] == "gemini"
    assert body["hasApiKey"] is False
    assert body["apiKeyMasked"] is None
    assert all(p["apiKeyMasked"] is None for p in body["providers"])
    assert all(item["enabledForUsers"] is True for item in body["cloudCatalog"])


def test_put_ai_settings_requires_super_admin(settings):
    reset_fallback_state()
    payload = {
        "apiProvider": "gemini",
        "apiModel": "gemini-3.8-flash",
        "apiEndpoint": "http://127.0.0.1:8000/ai",
        "autoFallbackToLocalOnQuota": True,
        "apiKey": "AIzaSyTestSecretKey12345",
        "cloudCatalog": [
            {
                "id": "cloud-gemini-3.8-flash",
                "provider": "gemini",
                "modelId": "gemini-3.8-flash",
                "displayName": "Gemini 3.8 Flash",
                "contextWindowLabel": "1M tokens · Multimodal",
                "supportsVision": True,
                "enabledForUsers": True,
            }
        ],
    }

    with _client_for_user(settings, is_super_admin=False) as client:
        response = client.put("/ai/settings", json=payload)
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "admin_required"


def test_put_ai_settings_preserves_per_provider_keys_and_masks_them(settings):
    reset_fallback_state()
    catalog = [
        {
            "id": "cloud-gemini-3.8-flash",
            "provider": "gemini",
            "modelId": "gemini-3.8-flash",
            "displayName": "Gemini 3.8 Flash",
            "contextWindowLabel": "1M tokens · Multimodal",
            "supportsVision": True,
            "enabledForUsers": True,
        },{
            "id": "cloud-gpt-5-mini",
            "provider":"openai",
            "modelId": "gpt-5-mini",
            "displayName": "GPT-5 mini",
            "contextWindowLabel": "400k tolens - Multimodal",
            "supportsVision": True,
            "enabledForUsers": True,
        }
    ]

    transport = httpx.MockTransport(
        lambda req: httpx.Response(200, json={"id": "gpt-5-mini"})
        if req.headers.get("authorization") == "Bearer sk-OpenAiKey8888"
        else httpx.Response(401)
    )
    with _client_for_user(settings, is_super_admin=True, transport= transport) as client:
        # 1. Guardar llave de Gemini y OpenAI independientemente
        resp_1 = client.put(
            "/ai/settings",
            json={
                "apiProvider": "gemini",
                "apiModel": "gemini-3.8-flash",
                "apiEndpoint": "http://127.0.0.1:8000/ai",
                "autoFallbackToLocalOnQuota": True,
                "providerApiKeys": {
                    "gemini": "AIzaSyGeminiKey999",
                    "openai": "sk-OpenAiKey8888",
                },
                "cloudCatalog": catalog,
            },
        )
        assert resp_1.status_code == 200
        body_1 = resp_1.json()
        assert body_1["hasApiKey"] is True
        assert body_1["apiKeyMasked"].startswith("AIza")

        stored_secrets = {
            p["provider_key"]: p["api_key_secret"] for p in _fallback_state["providers"]
        }
        assert stored_secrets["gemini"].startswith("gAAAA")
        assert stored_secrets["openai"].startswith("gAAAA")

        # 2. Cambiar modelo activo a OpenAI sin reenviar llave Gemini -> ambas llaves permanecen
        resp_2 = client.put(
            "/ai/settings",
            json={
                "apiProvider": "openai",
                "apiModel": "gpt-5-mini",
                "apiEndpoint": "http://127.0.0.1:8000/ai",
                "autoFallbackToLocalOnQuota": False,
                "cloudCatalog": catalog,
            },
        )
        assert resp_2.status_code == 200
        body_2 = resp_2.json()
        assert body_2["apiProvider"] == "openai"
        assert body_2["apiKeyMasked"].startswith("sk-O")
        providers_2 = {p["providerKey"]: p for p in body_2["providers"]}
        assert providers_2["gemini"]["hasApiKey"] is True
        assert providers_2["openai"]["hasApiKey"] is True

        test_resp = client.post("/ai/test-proxy")
        assert test_resp.status_code == 200
        test_body = test_resp.json()
        assert test_body["ok"] is True
        assert test_body["provider"] == "openai"
        assert test_body["hasApiKey"] is True
        assert test_body["verificationStatus"] == "valid"

    # 3. Un usuario estándar nunca recibe la máscara ni la llave
    with _client_for_user(settings, is_super_admin=False) as user_client:
        user_resp = user_client.get("/ai/settings")
    assert user_resp.status_code == 200
    user_body = user_resp.json()
    assert user_body["hasApiKey"] is True
    assert user_body["apiKeyMasked"] is None
    assert all(p["apiKeyMasked"] is None for p in user_body["providers"])



# test verifica que el usuario sea admin, utiliza una clave borrador, no guarda la clave en db para no tener
# datos residuales.
def test_discover_models_requieres_admin_classifies_and_does_not_persist_draft_key_xd(
    settings,
):
    reset_fallback_state()

    def handler(req: httpx.Request) -> httpx.Response:
        if req.headers.get("x-goog-api-key") == "AIzaDraftKey123":
            return httpx.Response(
                200,
                json={
                    "models": [
                        {
                            "name": "models/gemini-3.8-flash",
                            "displayName": "Gemini 3.8 Flash",
                            "inputTokenLimit": 1048576,
                            "supportedGenerationMethods": ["generateContent"],
                        },
                        {
                            "name": "models/gemini-live-2.5-flash",
                            "displayName": "Gemini Live",
                            "inputTokenLimit": 1048576,
                            "supportedGenerationMethods": ["bidiGenerateContent"],
                        },
                        {
                            "name": "models/text-embedding-004",
                            "displayName": "Embedding",
                            "inputTokenLimit": 2048,
                            "supportedGenerationMethods": ["embedContent"],
                        },
                    ]
                },
            )
        return httpx.Response(401)

    transport = httpx.MockTransport(handler)

    with _client_for_user(settings, is_super_admin=False, transport=transport) as user_client:
        forbidden = user_client.post("/ai/providers/gemini/discover", json={"apiKey": "AIzaDraftKey123"})
    assert forbidden.status_code == 403

    with _client_for_user(settings, is_super_admin=True, transport=transport) as admin_client:
        resp = admin_client.post("/ai/providers/gemini/discover", json={"apiKey": "AIzaDraftKey123"})
        assert resp.status_code == 200
        body = resp.json()
        assert body["verificationStatus"] == "valid"
        by_id = {m["modelId"]: m for m in body["models"]}
        assert "text-embedding-004" not in by_id
        assert by_id["gemini-3.8-flash"]["capability"] == "llm"
        assert by_id["gemini-3.8-flash"]["alreadyEnabled"] is True
        assert by_id["gemini-live-2.5-flash"]["capability"] == "live"
        assert by_id["gemini-live-2.5-flash"]["alreadyEnabled"] is False
        settings_after = admin_client.get("/ai/settings").json()
        assert settings_after["hasApiKey"] is False


def test_ai_chat_enfornces_visibility_and_propagates_quota_429(settings):
    reset_fallback_state()

    # Simulamos un respuesta de gemini
    def handler(req:httpx.Request) -> httpx.Response:
        if "quota-model" in str(req.url):
            return httpx.Response(429)
        return httpx.Response(
            200,
            json = {"candidates": [{"content": {"parts":[{"text":"Respuesta real de Capri"}]}}]},
        )

    transport = httpx.MockTransport(handler)
    catalog = [
        {
                "id":"cloud-gemini-3.8-flash",
                "provider": "gemini",
                "modelId": "gemini-3.8-flash",
                "displayName": "Gemini 3.8 Flash",
                "contextWindowLabel": "1M tokens",
                "supportsVision": True,
                "enabledForUsers": True,
                "capability": "llm"
            },
            {
                "id": "cloud-gemini-admin-only",
                "provider": "gemini",
                "modelId": "gemini-admin-only",
                "displayName": "Solo Admin",
                "contextWindowLabel": "1M tokens",
                "supportsVision": True,
                "enabledForUsers": False,
                "capability": "llm"
            },
            {
                "id": "cloud-quota-model",
                "provider": "gemini",
                "modelId": "quota-model",
                "displayName": "Modelo sin Cuota",
                "contextWindowLabel":"1M tokens",
                "supportsVision": True,
                "enabledForUsers": True,
                "capability": "llm",
            }
    ]

    with _client_for_user(settings, is_super_admin=True, transport = transport) as admin_client:
        save_resp = admin_client.put(
            "/ai/settings",
            json = {
                "apiProvider":"gemini",
                "apiModel": "gemini-3.8-flash",
                "apiEndpoint": "http://127.0.0.1:8000/ai",
                "autoFallbackToLocalOnQuota":True,
                "apiKey": "AIzaValidGeminiKey999",
                "cloudCatalog": catalog,
            }
        )
        assert save_resp.status_code == 200


    with _client_for_user(settings, is_super_admin=False,transport=transport) as user_client:
        ok_resp = user_client.post(
            "/ai/chat",
            json ={
                "messages": [{"role": "user", "content": "Hola Capri"}]
            }
        )
        
        assert ok_resp.status_code ==200
        assert ok_resp.json()["reply"] == "Respuesta real de Capri"

        blocked = user_client.post(
            "/ai/chat",
            json= {
                "modelId": "gemini-admin-only",
                "messages": [{"role": "user", "content": "Dame acceso"}],
            },
        )
        assert blocked.status_code == 403
        assert blocked.json()["error"]["code"] == "model_not_allowed"

        quota_resp = user_client.post(
            "/ai/chat",
            json = {
                "modelId": "quota-model",
                "messages": [{"role": "user", "content": "Test cuota"}],
            }
        )

        assert quota_resp.status_code == 429
        assert quota_resp.json()["error"]["code"] == "cloud_quota_exceeded"


def test_ai_chat_surfaces_model_404_and_overloaded_503(settings):
    reset_fallback_state()

    def handler(req: httpx.Request) -> httpx.Response:
        if "deprecated-model" in str(req.url):
            return httpx.Response(404, json={"error": {"message": "Model not available to new users"}})
        if "busy-model" in str(req.url):
            return httpx.Response(503, json={"error": {"message": "High demand right now"}})
        return httpx.Response(200, json={"candidates": [{"content": {"parts": [{"text": "OK"}]}}]})

    transport = httpx.MockTransport(handler)
    catalog = [
        {
            "id": "cloud-deprecated",
            "provider": "gemini",
            "modelId": "deprecated-model",
            "displayName": "Deprecated",
            "contextWindowLabel": "1M tokens",
            "supportsVision": True,
            "enabledForUsers": True,
            "capability": "llm",
        },
        {
            "id": "cloud-busy",
            "provider": "gemini",
            "modelId": "busy-model",
            "displayName": "Busy",
            "contextWindowLabel": "1M tokens",
            "supportsVision": True,
            "enabledForUsers": True,
            "capability": "llm",
        },
    ]

    with _client_for_user(settings, is_super_admin=True, transport=transport) as admin_client:
        save_resp = admin_client.put(
            "/ai/settings",
            json={
                "apiProvider": "gemini",
                "apiModel": "deprecated-model",
                "apiEndpoint": "http://127.0.0.1:8000/ai",
                "autoFallbackToLocalOnQuota": True,
                "apiKey": "AIzaValidGeminiKey999",
                "cloudCatalog": catalog,
            },
        )
        assert save_resp.status_code == 200

    with _client_for_user(settings, is_super_admin=False, transport=transport) as user_client:
        bad_model_resp = user_client.post(
            "/ai/chat",
            json={
                "modelId": "deprecated-model",
                "messages": [{"role": "user", "content": "Hola"}],
            },
        )
        assert bad_model_resp.status_code == 400
        assert bad_model_resp.json()["error"]["code"] == "provider_model_unavailable"
        assert "Model not available to new users" in bad_model_resp.json()["error"]["message"]

        overloaded_resp = user_client.post(
            "/ai/chat",
            json={
                "modelId": "busy-model",
                "messages": [{"role": "user", "content": "Hola"}],
            },
        )
        assert overloaded_resp.status_code == 503
        assert overloaded_resp.json()["error"]["code"] == "provider_overloaded"
        assert "High demand right now" in overloaded_resp.json()["error"]["message"]


def test_ai_stt_and_tts_endpoints_with_glossary_and_pcm_to_wav_conversion(settings):
    import base64
    import json

    reset_fallback_state()
    seen_stt_prompt: list[str] = []

    def handler(req: httpx.Request) -> httpx.Response:
        url = str(req.url)
        if "tts" in url:
            raw_pcm = b"\x00\x00\xff\x7f" * 120
            return httpx.Response(
                200,
                json={
                    "candidates": [
                        {
                            "content": {
                                "parts": [
                                    {
                                        "inlineData": {
                                            "mimeType": "audio/L16;codec=pcm;rate=24000",
                                            "data": base64.b64encode(raw_pcm).decode("ascii"),
                                        }
                                    }
                                ]
                            }
                        }
                    ]
                },
            )
        body = json.loads(req.content.decode("utf-8"))
        parts = body["contents"][0]["parts"]
        seen_stt_prompt.append(parts[0]["text"])
        return httpx.Response(
            200,
            json={
                "candidates": [
                    {
                        "content": {
                            "parts": [
                                {
                                    "text": "11:00:00 Buscar expediente técnico de Huancasancos y Proyecto Chachapoyas."
                                }
                            ]
                        }
                    }
                ]
            },
        )

    transport = httpx.MockTransport(handler)
    catalog = [
        {
            "id": "cloud-gemini-3.8-flash",
            "provider": "gemini",
            "modelId": "gemini-3.8-flash",
            "displayName": "Gemini 3.8 Flash",
            "contextWindowLabel": "1M tokens",
            "supportsVision": True,
            "enabledForUsers": True,
            "capability": "llm",
        }
    ]

    with _client_for_user(settings, is_super_admin=True, transport=transport) as admin_client:
        save_resp = admin_client.put(
            "/ai/settings",
            json={
                "apiProvider": "gemini",
                "apiModel": "gemini-3.8-flash",
                "apiEndpoint": "http://127.0.0.1:8000/ai",
                "autoFallbackToLocalOnQuota": True,
                "apiKey": "AIzaValidGeminiKey999",
                "cloudCatalog": catalog,
            },
        )
        assert save_resp.status_code == 200

    with _client_for_user(settings, is_super_admin=False, transport=transport) as user_client:
        fake_audio_b64 = base64.b64encode(b"fake-webm-opus-audio-bytes-12345").decode("ascii")
        stt_resp = user_client.post(
            "/ai/stt",
            json={
                "audioBase64": fake_audio_b64,
                "mimeType": "audio/webm;codecs=opus",
                "glossaryHint": "Ayacucho, Amazonas",
            },
        )
        assert stt_resp.status_code == 200
        stt_body = stt_resp.json()
        assert stt_body["transcript"] == "Buscar expediente técnico de Huancasancos y Proyecto Chachapoyas."
        assert seen_stt_prompt and "Huancasancos" in seen_stt_prompt[0]
        assert "Ayacucho" in seen_stt_prompt[0]

        tts_resp = user_client.post(
            "/ai/tts",
            json={
                "text": "### Reporte\n**Huancasancos** y *Chachapoyas* listos.",
                "voiceProfile": "capri-es",
            },
        )
        assert tts_resp.status_code == 200
        tts_body = tts_resp.json()
        assert tts_body["mimeType"] == "audio/wav"
        assert tts_body["voiceName"] == "Kore"
        wav_bytes = base64.b64decode(tts_body["audioBase64"])
        assert wav_bytes[:4] == b"RIFF"
        assert wav_bytes[8:12] == b"WAVE"


def test_discover_models_filters_retired_and_deprecated_models(settings):
    reset_fallback_state()

    def handler(req: httpx.Request) -> httpx.Response:
        if "generativelanguage.googleapis.com" in str(req.url):
            return httpx.Response(
                200,
                json={
                    "models": [
                        {
                            "name": "models/gemini-3.8-flash",
                            "displayName": "Gemini 3.8 Flash",
                            "inputTokenLimit": 1048576,
                            "supportedGenerationMethods": ["generateContent"],
                        },
                        {
                            "name": "models/gemini-2.5-flash-preview-tts",
                            "displayName": "Gemini 2.5 Flash TTS",
                            "inputTokenLimit": 32768,
                            "supportedGenerationMethods": ["generateContent"],
                        },
                        {
                            "name": "models/gemini-1.5-pro",
                            "displayName": "Gemini 1.5 Pro",
                            "inputTokenLimit": 2097152,
                            "supportedGenerationMethods": ["generateContent"],
                        },
                        {
                            "name": "models/gemini-1.0-pro",
                            "displayName": "Gemini 1.0 Pro",
                            "inputTokenLimit": 32768,
                            "supportedGenerationMethods": ["generateContent"],
                        },
                        {
                            "name": "models/gemini-legacy-custom",
                            "displayName": "Gemini Legacy",
                            "description": "Deprecated model scheduled for removal.",
                            "inputTokenLimit": 32768,
                            "supportedGenerationMethods": ["generateContent"],
                        },
                        {
                            "name": "models/gemini-2.0-pro-exp-02-05",
                            "displayName": "Gemini 2.0 Pro Experimental",
                            "inputTokenLimit": 1048576,
                            "supportedGenerationMethods": ["generateContent"],
                        },
                    ]
                },
            )
        if "api.anthropic.com" in str(req.url):
            return httpx.Response(
                200,
                json={
                    "data": [
                        {
                            "id": "claude-sonnet-4-20250514",
                            "display_name": "Claude Sonnet 4",
                        },
                        {
                            "id": "claude-3-5-sonnet-20240620",
                            "display_name": "Claude 3.5 Sonnet",
                            "deprecated_at": "2025-10-01T00:00:00Z",
                        },
                    ]
                },
            )
        return httpx.Response(404)

    transport = httpx.MockTransport(handler)
    with _client_for_user(settings, is_super_admin=True, transport=transport) as admin_client:
        gemini_resp = admin_client.post(
            "/ai/providers/gemini/discover",
            json={"apiKey": "AIzaDraftKey123"},
        )
        assert gemini_resp.status_code == 200
        gemini_ids = {m["modelId"]: m for m in gemini_resp.json()["models"]}
        assert "gemini-3.8-flash" in gemini_ids
        assert "gemini-2.5-flash-preview-tts" in gemini_ids
        assert gemini_ids["gemini-2.5-flash-preview-tts"]["capability"] == "tts"
        assert "gemini-1.5-pro" not in gemini_ids
        assert "gemini-1.0-pro" not in gemini_ids
        assert "gemini-legacy-custom" not in gemini_ids
        assert "gemini-2.0-pro-exp-02-05" not in gemini_ids

        anthropic_resp = admin_client.post(
            "/ai/providers/anthropic/discover",
            json={"apiKey": "sk-ant-api03-testkey123456"},
        )
        assert anthropic_resp.status_code == 200
        anthropic_ids = {m["modelId"] for m in anthropic_resp.json()["models"]}
        assert "claude-sonnet-4-20250514" in anthropic_ids
        assert "claude-3-5-sonnet-20240620" not in anthropic_ids


def test_ai_tts_preserves_upstream_429_technical_details(settings):
    reset_fallback_state()

    def handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            429,
            json={
                "error": {
                    "code": 429,
                    "status": "RESOURCE_EXHAUSTED",
                    "message": "Quota exceeded for metric: generativelanguage.googleapis.com/generate_content_free_tier_requests, limit: 0",
                    "details": [{"reason": "RATE_LIMIT_EXCEEDED"}],
                }
            },
        )

    transport = httpx.MockTransport(handler)
    catalog = [
        {
            "id": "cloud-gemini-2.5-tts",
            "provider": "gemini",
            "modelId": "gemini-2.5-flash-preview-tts",
            "displayName": "Gemini 2.5 Flash TTS",
            "contextWindowLabel": "32K tokens",
            "supportsVision": False,
            "enabledForUsers": True,
            "capability": "tts",
        }
    ]

    with _client_for_user(settings, is_super_admin=True, transport=transport) as admin_client:
        save_resp = admin_client.put(
            "/ai/settings",
            json={
                "apiProvider": "gemini",
                "apiModel": "gemini-3.8-flash",
                "activeTtsModelId": "gemini-2.5-flash-preview-tts",
                "apiEndpoint": "http://127.0.0.1:8000/ai",
                "autoFallbackToLocalOnQuota": True,
                "apiKey": "AIzaValidGeminiKey999",
                "cloudCatalog": catalog,
            },
        )
        assert save_resp.status_code == 200

    with _client_for_user(settings, is_super_admin=False, transport=transport) as user_client:
        tts_resp = user_client.post(
            "/ai/tts",
            json={"text": "Hola Capri", "voiceProfile": "capri-es"},
        )
        assert tts_resp.status_code == 429
        err = tts_resp.json()["error"]
        assert err["code"] == "cloud_quota_exceeded"
        assert "HTTP 429" in err["message"]
        assert "gemini-2.5-flash-preview-tts" in err["message"]
        assert "RESOURCE_EXHAUSTED" in err["message"]
        assert "limit: 0" in err["message"]


def test_ai_chat_stream_emits_sse_meta_deltas_and_done(settings):
    reset_fallback_state()

    def handler(req: httpx.Request) -> httpx.Response:
        if "streamGenerateContent" in str(req.url):
            sse_body = (
                'data: {"candidates":[{"content":{"parts":[{"text":"Hola ingeniero, "}]}}]}\n\n'
                'data: {"candidates":[{"content":{"parts":[{"text":"listo para revisar el expediente."}]}}]}\n\n'
            )
            return httpx.Response(
                200,
                content=sse_body.encode("utf-8"),
                headers={"content-type": "text/event-stream"},
            )
        return httpx.Response(404)

    transport = httpx.MockTransport(handler)
    catalog = [
        {
            "id": "cloud-gemini-3.8-flash",
            "provider": "gemini",
            "modelId": "gemini-3.8-flash",
            "displayName": "Gemini 3.8 Flash",
            "contextWindowLabel": "1M tokens",
            "supportsVision": True,
            "enabledForUsers": True,
            "capability": "llm",
        }
    ]

    with _client_for_user(settings, is_super_admin=True, transport=transport) as admin_client:
        save_resp = admin_client.put(
            "/ai/settings",
            json={
                "apiProvider": "gemini",
                "apiModel": "gemini-3.8-flash",
                "apiEndpoint": "http://127.0.0.1:8000/ai",
                "autoFallbackToLocalOnQuota": True,
                "apiKey": "AIzaValidStreamKey123",
                "cloudCatalog": catalog,
            },
        )
        assert save_resp.status_code == 200

    with _client_for_user(settings, is_super_admin=False, transport=transport) as user_client:
        resp = user_client.post(
            "/ai/chat/stream",
            json={"messages": [{"role": "user", "content": "Hola"}]},
        )
        assert resp.status_code == 200
        assert "text/event-stream" in resp.headers["content-type"]
        lines = [line for line in resp.text.splitlines() if line.startswith("data: ")]
        import json

        events = [json.loads(line[6:]) for line in lines]
        assert events[0]["type"] == "meta"
        assert events[0]["provider"] == "gemini"
        assert events[0]["modelId"] == "gemini-3.8-flash"
        deltas = [e["text"] for e in events if e["type"] == "delta"]
        assert "".join(deltas) == "Hola ingeniero, listo para revisar el expediente."
        assert events[-1]["type"] == "done"



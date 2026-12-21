
#hola desarrollador, este archivo es un adaptador para facilitar los tests en 
#diferentes proveedores de EA.


from __future__ import annotations
import base64
from collections.abc import AsyncIterator
from dataclasses import dataclass
import io
import json
import re
import time
import wave
import httpx
from app.core.exceptions import AppError, ServiceUnavailableError
from app.modules.ai_settings.schemas import (
    ChatMessageSchema,
    CloudProvider,
    DiscoveredModelItemSchema,
    ModelCapability,
    VerificationStatus,
    VoiceProfileId,
)

from typing import Any 

"""
    resumen del funcionamiento de piezas
ProviderChatResult: resultado inmutable de una respuesta de chat (reply y latency_ms).  
_models_list_url y _format_context_window: arman la URL GET /models de cada proveedor y formatean tokens (1048576 → "1M tokens").
_classify_gemini_models / _classify_openai_models / _classify_anthropic_models: filtran modelos que no sirven (embeddings, imagen, video) y normalizan cada proveedor a list[DiscoveredModelItemSchema] con su capability (llm, live, stt, tts).
discover_models: hace el GET /models asíncrono (timeout=10s), traduce 401/403/429/errores de red a VerificationStatus y devuelve los modelos clasificados.
generate_chat: adapta messages al JSON que exige cada API, hace el POST (timeout=45s) y extrae solo el texto de respuesta.

LOS METODOS PUBLICOS QUE SE CONSUMIRAN (para que no te pierdas )
verify_connection -> valida si la api key y el modelos estan activos y responden.
discover_models() -> una llamada que trae y clasifica los modelos en los diversos tipos como llm, tts, etc
generate_chat() -> envia la conversacion al proveedor activo y devuelve un texto limpio
"""
# links de los proveedores, cambia o agrega uno en caso necesites :v
_GEMINI_BASE_URL = "https://generativelanguage.googleapis.com/v1beta"
_OPENAI_BASE_URL = "https://api.openai.com/v1"
_ANTHROPIC_BASE_URL = "https://api.anthropic.com/v1"
_ANTHROPIC_VERSION = "2023-06-01"

_DEFAULT_GM_GLOSSARY = (
    "GM Ingenieros, Capri, Huancasancos, Chachapoyas, Chagual, Puno, Anexo 11, "
    "expediente técnico, metrados, AutoLISP, DWG, partidas estructurales, "
    "valorización, memoria descriptiva, cronograma"
)
_GEMINI_VOICE_MAP: dict[str, str] = {
    "capri-es": "Kore",
    "jarvis-es": "Charon",
    "clara-es": "Aoede",
}
_OPENAI_VOICE_MAP: dict[str, str] = {
    "capri-es": "nova",
    "jarvis-es": "onyx",
    "clara-es": "shimmer",
}


@dataclass(frozen=True)
class ProviderVerificationResult:
    ok: bool
    status: VerificationStatus
    latency_ms: float
    message: str

@dataclass(frozen=True)
class ProviderDiscoveryResult:
        verification_status: VerificationStatus
        models: list[DiscoveredModelItemSchema]
        message:str

@dataclass(frozen=True)
class ProviderChatResult:
    reply: str
    latency_ms: float


@dataclass(frozen=True)
class ProviderSttResult:
    transcript: str
    model_id: str
    latency_ms: float


@dataclass(frozen=True)
class ProviderTtsResult:
    audio_base64: str
    mime_type: str
    model_id: str
    voice_name: str
    latency_ms: float

class AiProvidersClient:
    def __init__(self,*,transport: httpx.AsyncBaseTransport | None = None) -> None:
        self._transport = transport


    @staticmethod 
    def _auth_headers(provider: CloudProvider, api_key: str) -> dict[str,str]:
        if provider == "gemini":
            return{ "x-goog-api-key": api_key}
        if provider == "openai":
            return { "Authorization":f"Bearer {api_key}"}
        return {
            "x-api-key": api_key,
            "anthropic-version": _ANTHROPIC_VERSION
        }

    @staticmethod
    def _model_metadata_url(provider: CloudProvider, model_id:str) ->str:
        clean_id = model_id.strip().removeprefix("models/")
        if provider == "gemini":
            return f"{_GEMINI_BASE_URL}/models/{clean_id}"
        if provider == "openai":
            return f"{_OPENAI_BASE_URL}/models/{clean_id}"
        return f"{_ANTHROPIC_BASE_URL}/models/{clean_id}"



    # metodo para identificar a cada codigo de error posible y no usar uno que lance mensaje generico
    @staticmethod 
    def _classify_http_error(
        provider:CloudProvider,
        status_code: int,
        *,
        model_id: str |None = None,
    ) -> tuple[VerificationStatus,str]:
        label = provider.upper()
        if status_code in (401, 403):
            return "invalid", f"Api Key de {label} inválida o sin permisos."
        if status_code == 429:
            return "quota_exceeded", f"Cuota agotada, temporalmente en {label}."
        if status_code == 404 and model_id:
            return "unverified", f"El modelo '{model_id}' no existe en {label}."
        return "unverified", f"El proveedor {label} respondio HTTP {status_code}."

    async def verify_connection(
            self,
            provider:CloudProvider,
            model_id:str,
            api_key: str,
    ) -> ProviderVerificationResult:
        # verifica si la API key y el modelo responden p 
        url = self._model_metadata_url(provider, model_id)
        headers = self._auth_headers(provider, api_key)
        start = time.perf_counter()

        try:
            async with httpx.AsyncClient(timeout=5.0,
                                         transport=self._transport) as client:
                response = await client.get(url, headers=headers)
        except httpx.TimeoutException:  
            latency = round((time.perf_counter() - start) * 1000,1)
            return ProviderVerificationResult(
                ok=False,
                status="unverified",
                latency_ms= latency,
                message=f"Tiempo de espera agotado al conectar con {provider.upper()}.",
            )
        except httpx.HTTPError:
            latency = round((time.perf_counter() - start)*1000,1)
            return ProviderVerificationResult(
                ok=False,
                status="unverified",
                latency_ms=latency,
                message=f"Error de red al conectar con {provider.upper()}.",
                    )
        # latencia wa
        latency = round((time.perf_counter() - start)* 1000,1)
        if response.status_code == 200:
            return ProviderVerificationResult(
                ok=True,
                status="valid",
                latency_ms=latency,
                message=f"Conexion verificada ({provider.upper()}) - ({model_id})."
            )
        status, message = self._classify_http_error(
            provider,
            response.status_code,
            model_id=model_id,
        )
        return ProviderVerificationResult(
            ok=False,
            status= status,
            latency_ms=latency,
            message=message
        )

    @staticmethod 
    def _models_list_url(provider: CloudProvider) -> str:

        if provider == "gemini":
            return f"{_GEMINI_BASE_URL}/models"
        if provider == "openai":
            return f"{_OPENAI_BASE_URL}/models"
        return f"{_ANTHROPIC_BASE_URL}/models"

    @staticmethod
    def _format_context_window(token_limit:Any) -> str:
        if isinstance(token_limit, int) and token_limit > 0:
            if token_limit >= 1_000_000:
                return f"{round(token_limit/1_000_000,1):g}M tokens"
            if token_limit >= 1_000:
                return f"{token_limit // 1_000}K tokens"
            return f"{token_limit} tokens"
        return "Estandar"

    @staticmethod
    def _is_retired_or_deprecated_gemini(lower_id: str, entry: dict[str, Any]) -> bool:
        if bool(entry.get("deprecated")):
            return True

        meta_text = f"{entry.get('displayName') or ''} {entry.get('description') or ''}".lower()
        if any(token in meta_text for token in ("deprecated", "discontinued", "retired", "shut down", "legacy")):
            return True

        retired_tokens = (
            "gemini-1.0",
            "gemini-1.5",
            "gemini-pro-vision",
            "gemini-ultra",
            "chat-bison",
            "text-bison",
            "embedding-gecko",
        )
        return (
            lower_id == "gemini-pro"
            or "-exp" in lower_id
            or any(token in lower_id for token in retired_tokens)
        )

    @classmethod
    def _classify_gemini_models(cls, payload: dict[str, Any]) -> list[DiscoveredModelItemSchema]:
        # modelos en 'crudo'
        raw_models = payload.get("models")

        if not isinstance(raw_models, list):
            return[]

        ignored = ("embedding", "imagen", "veo", "aqa", "learnlm", "robotics", "computer-use")
        results: list[DiscoveredModelItemSchema] = []
        for entry in raw_models:
            if not isinstance(entry, dict):
                continue
            model_id = str(entry.get("name") or "").strip().removeprefix("models/")
            lower_id = model_id.lower()
            if (
                not model_id
                or any(token in lower_id for token in ignored)
                or cls._is_retired_or_deprecated_gemini(lower_id, entry)
            ):
                continue
            methods = set(entry.get("supportedGenerationMethods") or  [])
            capability: ModelCapability | None = None
            supports_vision = True
            supports_tools = True

            if "tts" in lower_id:
                capability = "tts"
                supports_vision = False
                supports_tools= False

            elif "bidiGenerateContent" in methods or "live" in lower_id:
                capability = "live"
            elif "generateContent" in methods:
                capability = "llm"

            if capability is None:
                continue

            results.append(
                DiscoveredModelItemSchema(
                    model_id = model_id,
                    display_name= str(entry.get("displayName") or model_id).strip(),
                    capability = capability,
                    context_window_label = cls._format_context_window(entry.get("inputTokenLimit")),
                    supports_vision = supports_vision,
                    supports_tools = supports_tools,
                    is_deprecated = False,
                    already_enabled = False
                    )
                )
        return results

    @staticmethod
    def _classify_openai_models(payload: dict[str, Any]) -> list[DiscoveredModelItemSchema]:
        
        
        raw_models = payload.get("data")
        if not isinstance(raw_models, list):
            return []

        ignored = (
            "embedding",
            "moderation",
            "dall-e",
            "sora",
            "babbage",
            "davinci",
            "omni-moderation",
            "gpt-3.5",
            "gpt-4-0314",
            "gpt-4-0613",
            "gpt-4-32k",
            "gpt-4-vision",
            "instruct",
        )
        llm_prefixes = ("gpt-", "o1", "o3", "o4", "chatgpt")
        results: list[DiscoveredModelItemSchema] = []

        for entry in raw_models:
            if not isinstance(entry, dict):
                continue
            model_id = str(entry.get("id") or "").strip()
            lower_id = model_id.lower()
            if not model_id or any(token in lower_id for token in ignored):
                continue

            capability: ModelCapability | None = None
            context_label = "128K tokens"
            supports_vision = True
            supports_tools = True

            if "whisper" in lower_id or "transcribe" in lower_id:
                capability = "stt"
                context_label = "Audio -> Texto"
                supports_vision = False
                supports_tools = False
            elif "tts" in lower_id:
                capability = "tts"
                context_label = "Texto -> Audio"
                supports_vision = False
                supports_tools = False
            elif "realtime" in lower_id:
                capability = "live"
                context_label = "Voz bidireccional"
            elif lower_id.startswith(llm_prefixes):
                capability = "llm"

            if capability is None:
                continue

            results.append(
                DiscoveredModelItemSchema(
                    model_id = model_id,
                    display_name = model_id,
                    capability= capability,
                    context_window_label = context_label,
                    supports_vision=supports_vision,
                    supports_tools = supports_tools,
                    is_deprecated = False,
                    already_enabled = False
                )
            )
        return results

    @staticmethod
    def _classify_anthropic_models(payload: dict[str, Any]) -> list[DiscoveredModelItemSchema]:
        raw_models = payload.get("data")
        if not isinstance(raw_models, list):
            return []

        retired_prefixes = ("claude-2", "claude-instant", "claude-3-sonnet", "claude-3-opus")
        results: list[DiscoveredModelItemSchema] = []
        for entry in raw_models:
            if not isinstance(entry, dict):
                continue
            model_id = str(entry.get("id") or "").strip()
            lower_id = model_id.lower()
            if not model_id or bool(entry.get("deprecated_at")) or lower_id.startswith(retired_prefixes):
                continue
            results.append(DiscoveredModelItemSchema (
                           model_id = model_id,
                           display_name = str(entry.get("display_name") or model_id).strip(),
                           capability = "llm",
                           context_window_label = "200K token",
                           supports_vision = True,
                           supports_tools = True,
                           is_deprecated = False,
                           already_enabled= False,
                           )
                           )
        return results

    async def discover_models(
            self,
            provider: CloudProvider,
            api_key: str,       
    ) -> ProviderDiscoveryResult: 
        # Lista y clasifica los modelos DISPONIBLES del proveedor para la API key
        url = self._models_list_url(provider)
        header = self._auth_headers(provider, api_key)

        try:
            async with httpx.AsyncClient(timeout=10.0, transport=self._transport) as client:
                response = await client.get(url,headers=header)

        except httpx.TimeoutException:
            return ProviderDiscoveryResult(
                verification_status="unverified",
                models=[],
                message=f"Tiempo de espera agotado al listar modelos de {provider.upper()}.",
            )
        except httpx.HTTPError:
            return ProviderDiscoveryResult(
                verification_status="unverified",
                models=[],
                message=f"Error de red al listar modelos de {provider.upper()}."
            )


        if response.status_code != 200:
            status, message = self._classify_http_error(provider, response.status_code)
            return ProviderDiscoveryResult(
                verification_status=status,
                models=[],
                message=message,
            )

        try:
            data = response.json()
        except ValueError:
            return ProviderDiscoveryResult(
                verification_status="unverified",
                models=[],
                message=f"Respuesta invalida al listar los modelos de {provider.upper()}."
            )

        if provider == "gemini":
            models = self._classify_gemini_models(data)
        elif provider == "openai":
            models = self._classify_openai_models(data)

        else:
            models = self._classify_anthropic_models(data)

        return ProviderDiscoveryResult(
            verification_status="valid",
            models=models,
            message=f"{len(models)} modelos detectados en {provider.upper()}.",
        )

    def _build_chat_request(
        self,
        provider: CloudProvider,
        model_id: str,
        api_key: str,
        messages: list[ChatMessageSchema],
        *,
        temperature: float,
        stream: bool,
    ) -> tuple[str, str, dict[str, str], dict[str, Any]]:
        clean_id = model_id.strip().removeprefix("models/")
        headers = {**self._auth_headers(provider, api_key), "Content-Type": "application/json"}
        system_parts = [m.content for m in messages if m.role == "system"]
        conversation = [m for m in messages if m.role != "system"]
        if provider == "gemini":
            endpoint = "streamGenerateContent?alt=sse" if stream else "generateContent"
            url = f"{_GEMINI_BASE_URL}/models/{clean_id}:{endpoint}"
            body: dict[str, Any] = {
                "contents": [
                    {
                        "role": "model" if m.role == "assistant" else "user",
                        "parts": [{"text": m.content}],
                    }
                    for m in conversation
                ],
                "generationConfig": {"temperature": temperature},
            }
            if system_parts:
                body["systemInstruction"] = {"parts": [{"text": "\n\n".join(system_parts)}]}
        elif provider == "openai":
            url = f"{_OPENAI_BASE_URL}/chat/completions"
            body = {
                "model": clean_id,
                "messages": [{"role": m.role, "content": m.content} for m in messages],
                "temperature": temperature,
            }
            if stream:
                body["stream"] = True
        else:
            url = f"{_ANTHROPIC_BASE_URL}/messages"
            body = {
                "model": clean_id,
                "max_tokens": 2048,
                "temperature": temperature,
                "messages": [{"role": m.role, "content": m.content} for m in conversation],
            }
            if system_parts:
                body["system"] = "\n\n".join(system_parts)
            if stream:
                body["stream"] = True
        return clean_id, url, headers, body

    async def generate_chat(
        self,
        provider: CloudProvider,
        model_id: str,
        api_key: str,
        messages: list[ChatMessageSchema],
        *,
        temperature: float = 0.3,
    ) -> ProviderChatResult:
        """Ejecuta una llamada de chat real contra Gemini, OpenAI o Anthropic."""
        clean_id, url, headers, body = self._build_chat_request(
            provider,
            model_id,
            api_key,
            messages,
            temperature=temperature,
            stream=False,
        )
        start = time.perf_counter()
        try:
            async with httpx.AsyncClient(timeout=45.0, transport=self._transport) as client:
                response = await client.post(url, headers=headers, json=body)
        except httpx.TimeoutException as exc:
            raise ServiceUnavailableError(
                f"El proveedor {provider.upper()} tardó demasiado en responder (timeout=45s, model='{clean_id}', {type(exc).__name__}: {exc}).",
                code="provider_timeout",
            ) from exc
        except httpx.HTTPError as exc:
            raise ServiceUnavailableError(
                f"No se pudo conectar con {provider.upper()} (model='{clean_id}', {type(exc).__name__}: {exc}).",
                code="provider_network_error",
            ) from exc
        latency = round((time.perf_counter() - start) * 1000, 1)
        self._raise_for_upstream_status(provider, clean_id, response)
        try:
            data = response.json()
        except ValueError as exc:
            raise ServiceUnavailableError(
                f"Respuesta no válida de {provider.upper()} (model='{clean_id}', {type(exc).__name__}: {exc}).",
                code="provider_invalid_response",
            ) from exc
        reply = self._extract_chat_reply(provider, data)
        return ProviderChatResult(reply=reply, latency_ms=latency)

    async def stream_chat(
        self,
        provider: CloudProvider,
        model_id: str,
        api_key: str,
        messages: list[ChatMessageSchema],
        *,
        temperature: float = 0.3,
    ) -> AsyncIterator[str]:
        """Transmite fragmentos de texto en vivo vía SSE desde Gemini, OpenAI o Anthropic."""
        clean_id, url, headers, body = self._build_chat_request(
            provider,
            model_id,
            api_key,
            messages,
            temperature=temperature,
            stream=True,
        )
        try:
            async with httpx.AsyncClient(timeout=60.0, transport=self._transport) as client:
                async with client.stream("POST", url, headers=headers, json=body) as response:
                    if response.status_code != 200:
                        await response.aread()
                        self._raise_for_upstream_status(provider, clean_id, response)

                    async for raw_line in response.aiter_lines():
                        line = raw_line.strip()
                        if not line or not line.startswith("data:"):
                            continue
                        payload_str = line[5:].strip()
                        if not payload_str or payload_str == "[DONE]":
                            continue
                        try:
                            chunk_data = json.loads(payload_str)
                        except ValueError:
                            continue
                        if not isinstance(chunk_data, dict):
                            continue

                        delta = ""
                        if provider == "gemini":
                            candidates = chunk_data.get("candidates") or []
                            parts = (
                                (candidates[0].get("content") or {}).get("parts") or []
                                if candidates
                                else []
                            )
                            delta = "".join(
                                str(p.get("text") or "")
                                for p in parts
                                if isinstance(p, dict)
                            )
                        elif provider == "openai":
                            choices = chunk_data.get("choices") or []
                            delta_obj = (
                                choices[0].get("delta") or {}
                                if choices and isinstance(choices[0], dict)
                                else {}
                            )
                            raw_delta = delta_obj.get("content")
                            delta = raw_delta if isinstance(raw_delta, str) else ""
                        else:
                            if chunk_data.get("type") == "content_block_delta":
                                delta_obj = chunk_data.get("delta") or {}
                                if isinstance(delta_obj, dict) and delta_obj.get("type") == "text_delta":
                                    raw_delta = delta_obj.get("text")
                                    delta = raw_delta if isinstance(raw_delta, str) else ""

                        if delta:
                            yield delta
        except AppError:
            raise
        except httpx.TimeoutException as exc:
            raise ServiceUnavailableError(
                f"El proveedor {provider.upper()} tardó demasiado en transmitir (timeout=60s, model='{clean_id}', {type(exc).__name__}: {exc}).",
                code="provider_timeout",
            ) from exc
        except httpx.HTTPError as exc:
            raise ServiceUnavailableError(
                f"Error de red durante streaming con {provider.upper()} (model='{clean_id}', {type(exc).__name__}: {exc}).",
                code="provider_network_error",
            ) from exc

    @staticmethod
    def _extract_upstream_error_message(response: httpx.Response) -> str | None:
        try:
            payload = response.json()
        except ValueError:
            raw_text = " ".join(response.text.split()).strip()
            return (raw_text[:500] + ("..." if len(raw_text) > 500 else "")) if raw_text else None

        if not isinstance(payload, dict):
            raw_text = " ".join(response.text.split()).strip()
            return (raw_text[:500] + ("..." if len(raw_text) > 500 else "")) if raw_text else None

        parts: list[str] = []
        err_obj = payload.get("error")
        if isinstance(err_obj, dict):
            status_val = err_obj.get("status") or err_obj.get("code")
            if status_val:
                parts.append(f"[{status_val}]")
            if isinstance(err_obj.get("message"), str) and err_obj["message"].strip():
                parts.append(err_obj["message"].strip())
            details = err_obj.get("details")
            if isinstance(details, list):
                reasons = [
                    str(item.get("reason"))
                    for item in details
                    if isinstance(item, dict) and item.get("reason")
                ]
                if reasons:
                    parts.append(f"(reasons={','.join(reasons)})")
        elif isinstance(payload.get("message"), str) and payload["message"].strip():
            parts.append(payload["message"].strip())
        elif isinstance(payload.get("detail"), str) and payload["detail"].strip():
            parts.append(payload["detail"].strip())

        if not parts:
            raw_text = " ".join(response.text.split()).strip()
            if not raw_text:
                return None
            return raw_text[:500] + ("..." if len(raw_text) > 500 else "")

        cleaned = " ".join(" ".join(parts).split())
        return cleaned[:600] + ("..." if len(cleaned) > 600 else "")

    @staticmethod
    def _extract_chat_reply(provider: CloudProvider, data: dict[str, Any]) -> str:
        if provider == "gemini":
            candidates = data.get("candidates") or []
            parts = (candidates[0].get("content") or {}).get("parts") or [] if candidates else []
            text = "".join(str(p.get("text") or "") for p in parts if isinstance(p, dict)).strip()
        elif provider == "openai":
            choices = data.get("choices") or []
            message = choices[0].get("message") or {} if choices else {}
            text = str(message.get("content") or "").strip()
        else:
            blocks = data.get("content") or []
            text = "".join(
                str(b.get("text") or "")
                for b in blocks
                if isinstance(b, dict) and b.get("type") == "text"
            ).strip()
        if not text:
            raise ServiceUnavailableError(
                f"El proveedor {provider.upper()} devolvió una respuesta vacía.",
                code="provider_empty_reply",
            )
        return text

    @staticmethod
    def _clean_transcript(raw_text: str) -> str:
        cleaned = re.sub(
            r"^\s*(?:\[\d{1,2}:\d{2}(?::\d{2})?\]|\d{1,2}:\d{2}(?::\d{2})?)\s*[-–:]?\s*",
            "",
            raw_text.strip(),
        )
        return cleaned.strip().strip('"')

    @staticmethod
    def _strip_markdown_for_tts(text: str) -> str:
        without_code = re.sub(r"```[\s\S]*?```", " ", text)
        without_inline = re.sub(r"`([^`]+)`", r"\1", without_code)
        without_headers = re.sub(r"(?m)^\s*#{1,6}\s+", "", without_inline)
        without_bullets = re.sub(r"(?m)^\s*[-*•]\s+", "", without_headers)
        without_emphasis = re.sub(r"\*{1,3}([^*]+)\*{1,3}", r"\1", without_bullets)
        collapsed = " ".join(without_emphasis.split()).strip()
        return (collapsed or text.strip())[:1800]

    @staticmethod
    def _pcm16_to_wav_base64(pcm_base64: str, sample_rate: int = 24000) -> str:
        try:
            pcm_bytes = base64.b64decode(pcm_base64)
        except Exception as exc:
            raise ServiceUnavailableError(
                "El proveedor devolvió audio PCM con codificación Base64 inválida.",
                code="provider_invalid_audio",
            ) from exc
        buffer = io.BytesIO()
        with wave.open(buffer, "wb") as wav_file:
            wav_file.setnchannels(1)
            wav_file.setsampwidth(2)
            wav_file.setframerate(sample_rate)
            wav_file.writeframes(pcm_bytes)
        return base64.b64encode(buffer.getvalue()).decode("ascii")

    async def transcribe_audio(
        self,
        provider: CloudProvider,
        model_id: str,
        api_key: str,
        audio_base64: str,
        mime_type: str,
        *,
        glossary_hint: str | None = None,
    ) -> ProviderSttResult:
        """Transcribe audio a texto en español inyectando el glosario corporativo y topónimos."""
        clean_id = model_id.strip().removeprefix("models/")
        clean_b64 = (
            audio_base64.split(",", 1)[-1].strip()
            if "," in audio_base64[:96]
            else audio_base64.strip()
        )
        clean_mime = (mime_type or "audio/webm").split(";", 1)[0].strip().lower() or "audio/webm"

        glossary = _DEFAULT_GM_GLOSSARY
        if glossary_hint and glossary_hint.strip():
            glossary = f"{glossary}, {glossary_hint.strip()}"

        start = time.perf_counter()
        if provider == "gemini":
            prompt_text = (
                "Transcribe exactamente el audio hablado en español peruano. "
                "No incluyas marcas de tiempo (como 00:00 o 11:00:00), etiquetas ni comentarios; "
                "devuelve únicamente las palabras pronunciadas. "
                f"Glosario de referencia para nombres propios y términos técnicos: {glossary}."
            )
            body: dict[str, Any] = {
                "contents": [
                    {
                        "role": "user",
                        "parts": [
                            {"text": prompt_text},
                            {"inlineData": {"mimeType": clean_mime, "data": clean_b64}},
                        ],
                    }
                ],
                "generationConfig": {"temperature": 0.0},
            }
            headers = {**self._auth_headers(provider, api_key), "Content-Type": "application/json"}
            candidate_models = [clean_id]
            if clean_id != "gemini-flash-lite-latest":
                candidate_models.append("gemini-flash-lite-latest")

            response: httpx.Response | None = None
            used_model = clean_id
            try:
                async with httpx.AsyncClient(timeout=35.0, transport=self._transport) as client:
                    for candidate in candidate_models:
                        used_model = candidate
                        url = f"{_GEMINI_BASE_URL}/models/{candidate}:generateContent"
                        response = await client.post(url, headers=headers, json=body)
                        if response.status_code not in (404, 503) or candidate == candidate_models[-1]:
                            break
            except httpx.TimeoutException as exc:
                raise ServiceUnavailableError(
                    f"GEMINI tardó demasiado en transcribir el audio (timeout=35s, model='{used_model}', {type(exc).__name__}: {exc}).",
                    code="provider_timeout",
                ) from exc
            except httpx.HTTPError as exc:
                raise ServiceUnavailableError(
                    f"No se pudo conectar con GEMINI para transcribir el audio (model='{used_model}', {type(exc).__name__}: {exc}).",
                    code="provider_network_error",
                ) from exc

            assert response is not None
            latency = round((time.perf_counter() - start) * 1000, 1)
            self._raise_for_upstream_status(provider, used_model, response)
            data = response.json()
            raw_reply = self._extract_chat_reply("gemini", data)
            transcript = self._clean_transcript(raw_reply)
            if not transcript:
                raise ServiceUnavailableError(
                    "No se detectó voz clara en el audio enviado.",
                    code="stt_empty_transcript",
                )
            return ProviderSttResult(transcript=transcript, model_id=used_model, latency_ms=latency)

        if provider == "openai":
            try:
                audio_bytes = base64.b64decode(clean_b64)
            except Exception as exc:
                raise AppError("Audio Base64 inválido.", code="invalid_audio_base64", status_code=400) from exc
            ext = "wav" if "wav" in clean_mime else "webm"
            headers = self._auth_headers("openai", api_key)
            files = {"file": (f"speech.{ext}", audio_bytes, clean_mime)}
            form_data = {
                "model": clean_id or "gpt-4o-mini-transcribe",
                "language": "es",
                "prompt": glossary,
            }
            try:
                async with httpx.AsyncClient(timeout=35.0, transport=self._transport) as client:
                    response = await client.post(
                        f"{_OPENAI_BASE_URL}/audio/transcriptions",
                        headers=headers,
                        data=form_data,
                        files=files,
                    )
            except httpx.TimeoutException as exc:
                raise ServiceUnavailableError(
                    f"OPENAI tardó demasiado en transcribir el audio (timeout=35s, model='{clean_id or 'gpt-4o-mini-transcribe'}', {type(exc).__name__}: {exc}).",
                    code="provider_timeout",
                ) from exc
            except httpx.HTTPError as exc:
                raise ServiceUnavailableError(
                    f"No se pudo conectar con OPENAI para transcribir el audio (model='{clean_id or 'gpt-4o-mini-transcribe'}', {type(exc).__name__}: {exc}).",
                    code="provider_network_error",
                ) from exc
            latency = round((time.perf_counter() - start) * 1000, 1)
            self._raise_for_upstream_status(provider, clean_id, response)
            payload = response.json()
            transcript = self._clean_transcript(str(payload.get("text") or ""))
            if not transcript:
                raise ServiceUnavailableError(
                    "No se detectó voz clara en el audio enviado.",
                    code="stt_empty_transcript",
                )
            return ProviderSttResult(transcript=transcript, model_id=clean_id, latency_ms=latency)

        raise AppError(
            f"El proveedor {provider.upper()} no soporta transcripción STT directa.",
            code="stt_provider_not_supported",
            status_code=400,
        )

    async def synthesize_speech(
        self,
        provider: CloudProvider,
        model_id: str,
        api_key: str,
        text: str,
        *,
        voice_profile: VoiceProfileId = "capri-es",
    ) -> ProviderTtsResult:
        """Sintetiza texto a voz neuronal y devuelve audio reproducible (WAV o MP3 en Base64)."""
        clean_id = model_id.strip().removeprefix("models/")
        spoken_text = self._strip_markdown_for_tts(text)
        start = time.perf_counter()

        if provider == "gemini":
            voice_name = _GEMINI_VOICE_MAP.get(voice_profile, "Kore")
            headers = {**self._auth_headers(provider, api_key), "Content-Type": "application/json"}
            body: dict[str, Any] = {
                "contents": [{"parts": [{"text": spoken_text}]}],
                "generationConfig": {
                    "responseModalities": ["AUDIO"],
                    "speechConfig": {
                        "voiceConfig": {
                            "prebuiltVoiceConfig": {"voiceName": voice_name},
                        }
                    },
                },
            }
            candidate_models = [clean_id]
            for fallback_tts in ("gemini-2.5-flash-preview-tts", "gemini-3.8-flash-lite-tts"):
                if fallback_tts not in candidate_models:
                    candidate_models.append(fallback_tts)

            response: httpx.Response | None = None
            used_model = clean_id
            try:
                async with httpx.AsyncClient(timeout=35.0, transport=self._transport) as client:
                    for candidate in candidate_models:
                        used_model = candidate
                        url = f"{_GEMINI_BASE_URL}/models/{candidate}:generateContent"
                        response = await client.post(url, headers=headers, json=body)
                        if response.status_code not in (404, 503) or candidate == candidate_models[-1]:
                            break
            except httpx.TimeoutException as exc:
                raise ServiceUnavailableError(
                    f"GEMINI tardó demasiado en generar el audio (timeout=35s, model='{used_model}', {type(exc).__name__}: {exc}).",
                    code="provider_timeout",
                ) from exc
            except httpx.HTTPError as exc:
                raise ServiceUnavailableError(
                    f"No se pudo conectar con GEMINI para sintetizar la voz (model='{used_model}', {type(exc).__name__}: {exc}).",
                    code="provider_network_error",
                ) from exc

            assert response is not None
            latency = round((time.perf_counter() - start) * 1000, 1)
            self._raise_for_upstream_status(provider, used_model, response)

            data = response.json()
            candidates = data.get("candidates") or []
            parts = (candidates[0].get("content") or {}).get("parts") or [] if candidates else []
            inline_data = next(
                (p.get("inlineData") for p in parts if isinstance(p, dict) and isinstance(p.get("inlineData"), dict)),
                None,
            )
            if not inline_data or not inline_data.get("data"):
                raise ServiceUnavailableError(
                    "GEMINI no devolvió pista de audio en la respuesta TTS.",
                    code="provider_empty_audio",
                )
            raw_b64 = str(inline_data["data"])
            raw_mime = str(inline_data.get("mimeType") or "audio/L16;codec=pcm;rate=24000")
            if raw_mime.lower().startswith(("audio/l16", "audio/pcm")):
                wav_b64 = self._pcm16_to_wav_base64(raw_b64, sample_rate=24000)
                return ProviderTtsResult(
                    audio_base64=wav_b64,
                    mime_type="audio/wav",
                    model_id=used_model,
                    voice_name=voice_name,
                    latency_ms=latency,
                )
            return ProviderTtsResult(
                audio_base64=raw_b64,
                mime_type=raw_mime.split(";", 1)[0].strip() or "audio/wav",
                model_id=used_model,
                voice_name=voice_name,
                latency_ms=latency,
            )

        if provider == "openai":
            voice_name = _OPENAI_VOICE_MAP.get(voice_profile, "nova")
            headers = {**self._auth_headers("openai", api_key), "Content-Type": "application/json"}
            body = {
                "model": clean_id or "gpt-4o-mini-tts",
                "input": spoken_text,
                "voice": voice_name,
                "response_format": "mp3",
            }
            try:
                async with httpx.AsyncClient(timeout=35.0, transport=self._transport) as client:
                    response = await client.post(
                        f"{_OPENAI_BASE_URL}/audio/speech",
                        headers=headers,
                        json=body,
                    )
            except httpx.TimeoutException as exc:
                raise ServiceUnavailableError(
                    f"OPENAI tardó demasiado en sintetizar la voz (timeout=35s, model='{clean_id or 'gpt-4o-mini-tts'}', {type(exc).__name__}: {exc}).",
                    code="provider_timeout",
                ) from exc
            except httpx.HTTPError as exc:
                raise ServiceUnavailableError(
                    f"No se pudo conectar con OPENAI para sintetizar la voz (model='{clean_id or 'gpt-4o-mini-tts'}', {type(exc).__name__}: {exc}).",
                    code="provider_network_error",
                ) from exc
            latency = round((time.perf_counter() - start) * 1000, 1)
            self._raise_for_upstream_status(provider, clean_id, response)
            audio_b64 = base64.b64encode(response.content).decode("ascii")
            return ProviderTtsResult(
                audio_base64=audio_b64,
                mime_type="audio/mpeg",
                model_id=clean_id,
                voice_name=voice_name,
                latency_ms=latency,
            )

        raise AppError(
            f"El proveedor {provider.upper()} no soporta síntesis de voz TTS.",
            code="tts_provider_not_supported",
            status_code=400,
        )

    @classmethod
    def _raise_for_upstream_status(
        cls,
        provider: CloudProvider,
        clean_id: str,
        response: httpx.Response,
    ) -> None:
        if response.status_code == 200:
            return
        detail = cls._extract_upstream_error_message(response)
        if response.status_code == 429:
            message = (
                f"Cuota agotada en {provider.upper()} (HTTP 429, model='{clean_id}'): {detail}"
                if detail
                else f"Cuota agotada en {provider.upper()} (HTTP 429, model='{clean_id}')."
            )
            raise AppError(
                message,
                code="cloud_quota_exceeded",
                status_code=429,
            )
        if response.status_code in (401, 403):
            message = (
                f"API Key de {provider.upper()} inválida o sin permisos (HTTP {response.status_code}, model='{clean_id}'): {detail}"
                if detail
                else f"API Key de {provider.upper()} inválida o sin permisos (HTTP {response.status_code}, model='{clean_id}')."
            )
            raise AppError(
                message,
                code="provider_auth_invalid",
                status_code=502,
            )
        if response.status_code in (400, 404):
            message = (
                f"{provider.upper()} rechazó el modelo '{clean_id}' (HTTP {response.status_code}): {detail}"
                if detail
                else f"El modelo '{clean_id}' no está disponible en {provider.upper()} (HTTP {response.status_code})."
            )
            raise AppError(message, code="provider_model_unavailable", status_code=400)
        if response.status_code == 503:
            message = (
                f"{provider.upper()} está saturado temporalmente (HTTP 503, model='{clean_id}'): {detail}"
                if detail
                else f"El proveedor {provider.upper()} está temporalmente saturado (HTTP 503, model='{clean_id}')."
            )
            raise ServiceUnavailableError(message, code="provider_overloaded")
        message = (
            f"El proveedor {provider.upper()} respondió HTTP {response.status_code} (model='{clean_id}'): {detail}"
            if detail
            else f"El proveedor {provider.upper()} respondió HTTP {response.status_code} (model='{clean_id}')."
        )
        raise ServiceUnavailableError(message, code="provider_upstream_error")





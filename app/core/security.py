"""Verificación agnóstica de tokens JWT mediante puertos OIDC/JWKS.

- Define ``TokenVerifierPort`` para desacoplar la capa HTTP/dependencias de un
  proveedor de identidad concreto (Supabase Auth, Auth0, Keycloak, OIDC propio).
- ``OidcJwksTokenVerifier`` obtiene y cachea claves públicas JWKS (ES256 / RS256)
  y valida firma, expiración (``exp``), emisor (``iss``) y audiencia (``aud``).
- ``SupabaseJWTVerifier`` especializa ``OidcJwksTokenVerifier`` usando las rutas y
  cabeceras por defecto de Supabase Auth.
- Nunca confía en ``user_metadata`` para roles ni permisos: solo extrae la
  identidad (``sub``, ``email``) y metadatos informativos como el nombre para
  sincronizar perfiles recién creados.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import time
from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable
from uuid import UUID

import httpx
import jwt
from jwt import PyJWKSet

from app.core.config import ConfigError, Settings, get_settings
from app.core.exceptions import ServiceUnavailableError, UnauthorizedError
from app.core.logging import get_logger

logger = get_logger("security")

_JWKS_CACHE_TTL_SECONDS = 3600.0
_DEFAULT_ALGORITHMS = ("ES256", "RS256")
_SCRYPT_N = 16384
_SCRYPT_R = 8
_SCRYPT_P = 1
_SCRYPT_DKLEN = 32
_LOCAL_JWT_ISSUER = "gm-ingenieros-api"
_LOCAL_JWT_ALGORITHM = "HS256"


def hash_password(password: str) -> str:
    """Genera un hash seguro usando scrypt con salt aleatorio de 16 bytes."""
    salt = secrets.token_bytes(16)
    derived = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=_SCRYPT_N,
        r=_SCRYPT_R,
        p=_SCRYPT_P,
        dklen=_SCRYPT_DKLEN,
    )
    salt_b64 = base64.b64encode(salt).decode("ascii")
    dk_b64 = base64.b64encode(derived).decode("ascii")
    return f"scrypt${_SCRYPT_N}${_SCRYPT_R}${_SCRYPT_P}${salt_b64}${dk_b64}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verifica una contraseña en texto plano contra un hash scrypt almacenado."""
    try:
        scheme, n_str, r_str, p_str, salt_b64, expected_b64 = stored_hash.split("$", 5)
        if scheme != "scrypt":
            return False
        salt = base64.b64decode(salt_b64.encode("ascii"), validate=True)
        expected = base64.b64decode(expected_b64.encode("ascii"), validate=True)
        derived = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=int(n_str),
            r=int(r_str),
            p=int(p_str),
            dklen=len(expected),
        )
        return hmac.compare_digest(derived, expected)
    except Exception:
        return False


def generate_refresh_token() -> str:
    """Genera un token opaco aleatorio de alta entropía para refresco de sesión."""
    return secrets.token_urlsafe(48)


def hash_refresh_token(raw_token: str) -> str:
    """Calcula el digest SHA-256 hexadecimal para almacenar tokens de refresco."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class VerifiedTokenClaims:
    """Claims de identidad verificados criptográficamente desde un token JWT."""

    user_id: UUID
    email: str | None
    full_name_hint: str | None
    session_id: str | None
    raw_claims: dict[str, Any]


@runtime_checkable
class TokenVerifierPort(Protocol):
    """Puerto de verificación de tokens de acceso independiente del proveedor IdP."""

    async def verify_access_token(self, token: str) -> VerifiedTokenClaims: ...


class OidcJwksTokenVerifier:
    """Adaptador estándar OIDC/JWKS basado en claves públicas cacheadas en memoria."""

    def __init__(
        self,
        *,
        issuer_url: str,
        jwks_url: str,
        audience: str | None = "authenticated",
        api_key: str | None = None,
        algorithms: tuple[str, ...] | list[str] | None = None,
        timeout_seconds: float = 10.0,
        jwks_set: PyJWKSet | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._issuer_url = issuer_url.rstrip("/")
        self._jwks_url = jwks_url.strip()
        self._audience = audience
        self._api_key = api_key
        self._algorithms = tuple(algorithms) if algorithms else _DEFAULT_ALGORITHMS
        self._timeout_seconds = timeout_seconds
        self._jwks_set = jwks_set
        self._jwks_fetched_at: float = time.monotonic() if jwks_set is not None else 0.0
        self._transport = transport

    @property
    def expected_issuer(self) -> str:
        return self._issuer_url

    @property
    def jwks_url(self) -> str:
        return self._jwks_url

    async def _fetch_jwks(self) -> PyJWKSet:
        headers: dict[str, str] = {}
        if self._api_key:
            headers["apikey"] = self._api_key

        try:
            async with httpx.AsyncClient(
                timeout=self._timeout_seconds,
                transport=self._transport,
            ) as client:
                response = await client.get(self._jwks_url, headers=headers)
                response.raise_for_status()
                jwks_data = response.json()
        except httpx.HTTPError as exc:
            logger.error("No se pudo obtener JWKS del proveedor OIDC: %s", type(exc).__name__)
            raise ServiceUnavailableError(
                "No se pudo verificar las claves de autenticación con el proveedor de identidad",
                code="jwks_unavailable",
            ) from None

        self._jwks_set = PyJWKSet.from_dict(jwks_data)
        self._jwks_fetched_at = time.monotonic()
        return self._jwks_set

    async def _get_signing_key(self, token: str) -> Any:
        try:
            header = jwt.get_unverified_header(token)
        except jwt.exceptions.PyJWTError:
            raise UnauthorizedError("Token de sesión malformado", code="invalid_token") from None

        kid = header.get("kid")
        alg = header.get("alg")
        if not kid or alg not in self._algorithms:
            raise UnauthorizedError(
                "Algoritmo o identificador de clave del token no soportado",
                code="invalid_token_alg",
            )

        now = time.monotonic()
        if (
            self._jwks_set is None
            or (now - self._jwks_fetched_at) > _JWKS_CACHE_TTL_SECONDS
        ):
            await self._fetch_jwks()

        assert self._jwks_set is not None
        try:
            return self._jwks_set[kid].key
        except KeyError:
            # Si la clave rotó recientemente, refrescamos el JWKS una vez.
            await self._fetch_jwks()
            try:
                return self._jwks_set[kid].key
            except KeyError:
                raise UnauthorizedError(
                    "Firma del token desconocida",
                    code="unknown_token_kid",
                ) from None

    async def verify_access_token(self, token: str) -> VerifiedTokenClaims:
        if not token or not token.strip():
            raise UnauthorizedError("Token de autenticación vacío", code="missing_token")

        cleaned = token.strip()
        signing_key = await self._get_signing_key(cleaned)

        required_claims = ["sub", "exp", "iss"]
        decode_kwargs: dict[str, Any] = {
            "key": signing_key,
            "algorithms": list(self._algorithms),
            "issuer": self.expected_issuer,
            "leeway": 30,
        }
        if self._audience is not None:
            decode_kwargs["audience"] = self._audience
            required_claims.append("aud")
        decode_kwargs["options"] = {"require": required_claims}

        try:
            payload: dict[str, Any] = jwt.decode(cleaned, **decode_kwargs)
        except jwt.ExpiredSignatureError:
            raise UnauthorizedError("Tu sesión ha expirado. Inicia sesión nuevamente.", code="token_expired") from None
        except jwt.InvalidAudienceError:
            raise UnauthorizedError("Audiencia del token inválida", code="invalid_token_audience") from None
        except jwt.InvalidIssuerError:
            raise UnauthorizedError("Emisor del token inválido", code="invalid_token_issuer") from None
        except jwt.PyJWTError:
            raise UnauthorizedError("Token de autenticación inválido", code="invalid_token") from None

        try:
            user_id = UUID(str(payload["sub"]))
        except (ValueError, KeyError):
            raise UnauthorizedError("Identificador de usuario inválido en el token", code="invalid_token_sub") from None

        email = payload.get("email") if isinstance(payload.get("email"), str) else None
        user_meta = payload.get("user_metadata") if isinstance(payload.get("user_metadata"), dict) else {}
        full_name_hint = (
            user_meta.get("full_name")
            or user_meta.get("name")
            or payload.get("name")
            or None
        )
        if isinstance(full_name_hint, str):
            full_name_hint = full_name_hint.strip() or None
        else:
            full_name_hint = None

        session_id = payload.get("session_id") if isinstance(payload.get("session_id"), str) else None

        return VerifiedTokenClaims(
            user_id=user_id,
            email=email,
            full_name_hint=full_name_hint,
            session_id=session_id,
            raw_claims=payload,
        )


class SupabaseJWTVerifier(OidcJwksTokenVerifier):
    """Adaptador concreto de verificación JWT para Supabase Auth (sobre OIDC/JWKS)."""

    def __init__(
        self,
        settings: Settings,
        *,
        jwks_set: PyJWKSet | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._settings = settings
        api_key = settings.supabase_publishable_key or settings.supabase_secret_key.get_secret_value()
        super().__init__(
            issuer_url=settings.resolved_auth_issuer_url,
            jwks_url=settings.resolved_auth_jwks_url,
            audience=settings.auth_audience,
            api_key=api_key,
            timeout_seconds=settings.supabase_timeout_seconds,
            jwks_set=jwks_set,
            transport=transport,
        )


class LocalJwtTokenVerifier:
    """Emisor y verificador JWT simétrico (HS256) para autenticación local SQL."""

    def __init__(self, settings: Settings) -> None:
        secret = (
            settings.jwt_secret_key.get_secret_value().strip()
            if settings.jwt_secret_key is not None
            else ""
        )
        if len(secret) < 32:
            raise ConfigError(
                "JWT_SECRET_KEY debe tener al menos 32 caracteres cuando AUTH_PROVIDER=local."
            )
        self._secret = secret
        self._audience = settings.auth_audience
        self._issuer = _LOCAL_JWT_ISSUER
        self._access_ttl_seconds = max(60, int(settings.jwt_access_token_minutes) * 60)

    def create_access_token(
        self,
        *,
        user_id: UUID | str,
        email: str,
        full_name: str,
        expires_minutes: int | None = None,
    ) -> tuple[str, int]:
        now = int(time.time())
        ttl = (
            max(60, int(expires_minutes) * 60)
            if expires_minutes is not None
            else self._access_ttl_seconds
        )
        expires_at = now + ttl
        payload = {
            "sub": str(user_id),
            "email": email,
            "name": full_name,
            "type": "access",
            "iss": self._issuer,
            "aud": self._audience,
            "iat": now,
            "exp": expires_at,
        }
        token = jwt.encode(payload, self._secret, algorithm=_LOCAL_JWT_ALGORITHM)
        return token, expires_at

    async def verify_access_token(self, token: str) -> VerifiedTokenClaims:
        if not token or not token.strip():
            raise UnauthorizedError("Token de autenticación vacío", code="missing_token")

        cleaned = token.strip()
        try:
            payload: dict[str, Any] = jwt.decode(
                cleaned,
                key=self._secret,
                algorithms=[_LOCAL_JWT_ALGORITHM],
                issuer=self._issuer,
                audience=self._audience,
                leeway=30,
                options={"require": ["sub", "exp", "iss", "aud"]},
            )
        except jwt.ExpiredSignatureError:
            raise UnauthorizedError(
                "Tu sesión ha expirado. Inicia sesión nuevamente.",
                code="token_expired",
            ) from None
        except jwt.InvalidAudienceError:
            raise UnauthorizedError("Audiencia del token inválida", code="invalid_token_audience") from None
        except jwt.InvalidIssuerError:
            raise UnauthorizedError("Emisor del token inválido", code="invalid_token_issuer") from None
        except jwt.PyJWTError:
            raise UnauthorizedError("Token de autenticación inválido", code="invalid_token") from None

        if payload.get("type") != "access":
            raise UnauthorizedError("Tipo de token inválido para acceso a API", code="invalid_token_type")

        try:
            user_id = UUID(str(payload["sub"]))
        except (ValueError, KeyError):
            raise UnauthorizedError("Identificador de usuario inválido en el token", code="invalid_token_sub") from None

        email = payload.get("email") if isinstance(payload.get("email"), str) else None
        name_hint = payload.get("name") if isinstance(payload.get("name"), str) else None
        return VerifiedTokenClaims(
            user_id=user_id,
            email=email,
            full_name_hint=name_hint.strip() if name_hint else None,
            session_id=None,
            raw_claims=payload,
        )


_verifier: TokenVerifierPort | None = None


def build_jwt_verifier(settings: Settings) -> TokenVerifierPort:
    """Construye el verificador JWT según ``AUTH_PROVIDER`` en configuración."""
    if settings.auth_provider == "local":
        return LocalJwtTokenVerifier(settings)
    if settings.auth_provider == "oidc":
        return OidcJwksTokenVerifier(
            issuer_url=settings.resolved_auth_issuer_url,
            jwks_url=settings.resolved_auth_jwks_url,
            audience=settings.auth_audience,
            timeout_seconds=settings.supabase_timeout_seconds,
        )
    return SupabaseJWTVerifier(settings)


def get_jwt_verifier() -> TokenVerifierPort:
    global _verifier
    if _verifier is None:
        _verifier = build_jwt_verifier(get_settings())
    return _verifier


def reset_jwt_verifier() -> None:
    global _verifier
    _verifier = None

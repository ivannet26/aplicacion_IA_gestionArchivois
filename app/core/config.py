"""Configuración centralizada del backend.

Todas las variables se leen desde el entorno (y, en desarrollo, desde
``backend/.env``). Ningún otro módulo debe leer ``os.environ`` directamente:
deben usar ``get_settings()``.
"""

from __future__ import annotations

from enum import Enum
from functools import lru_cache
from pathlib import Path
from typing import Annotated, Literal
from urllib.parse import urlparse
from cryptography.fernet import Fernet
from pydantic import AliasChoices, Field, SecretStr, ValidationError, field_validator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

DbProvider = Literal["supabase", "memory", "sql"]
AuthProvider = Literal["supabase", "oidc", "local"]

BACKEND_DIR = Path(__file__).resolve().parents[2]
ENV_FILE = BACKEND_DIR / ".env"


class Environment(str, Enum):
    DEVELOPMENT = "development"
    TEST = "test"
    PRODUCTION = "production"


class ConfigError(RuntimeError):
    """Configuración inválida o incompleta. El mensaje nunca incluye secretos."""


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=ENV_FILE,
        # utf-8-sig tolera el BOM que añaden Notepad/PowerShell en Windows.
        env_file_encoding="utf-8-sig",
        extra="ignore",
        case_sensitive=False,
    )
    ai_secrets_encryption_key: SecretStr | None = None
    

    # --- Aplicación ---
    app_name: str = "GM Ingenieros API"
    app_version: str = "0.1.0"
    app_env: Environment = Environment.DEVELOPMENT
    log_level: str = "INFO"

    # Orígenes permitidos por CORS. Acepta lista separada por comas.
    # Por defecto: servidor de desarrollo del renderer de Electron (Vite) local.
    cors_origins: Annotated[list[str], NoDecode] = Field(
        default_factory=lambda: ["http://localhost:5173", "http://127.0.0.1:5173"]
    )

    # --- Proveedores activos (Ports & Adapters) ---
    db_provider: DbProvider = "supabase"
    auth_provider: AuthProvider = "supabase"
    auth_issuer_url: str | None = None
    auth_jwks_url: str | None = None
    auth_audience: str = "authenticated"

    # --- Supabase ---
    supabase_url: str | None = None
    # Clave secreta (sb_secret o service_role legacy). SOLO backend.
    # Se acepta SUPABASE_KEY por compatibilidad con la configuración anterior.
    supabase_secret_key: SecretStr | None = Field(
        default=None,
        validation_alias=AliasChoices("SUPABASE_SECRET_KEY", "SUPABASE_KEY"),
    )
    supabase_publishable_key: str | None = None
    supabase_timeout_seconds: float = 10.0
    supabase_check_on_startup: bool = True

    # Configuracion estandar para el SQL 
    database_url: SecretStr | None = None
    sql_echo: bool = False
    sql_pool_size: int = 5
    sql_max_overflow: int = 10

    # --- Local JWT Auth ---
    jwt_secret_key: SecretStr | None = None
    jwt_access_token_minutes: int = 30
    jwt_refresh_token_days: int = 14


    # Configuraciones de drive, informacion que se manejara en el apartado de configuracion por parte del drive :v
    google_drive_client_id: str | None  =  None
    google_drive_client_secret: SecretStr | None = None
    google_drive_redirect_uri: str  = "http://127.0.0.1:8000/drive/oauth/callback" 
    google_drive_token_encryption_key: SecretStr | None = None
    google_drive_timeout_seconds: float = 15.0



    # ------------------------------------------------------------------ #
    @field_validator("log_level")
    @classmethod
    def _validate_log_level(cls, value: str) -> str:
        level = value.upper()
        if level not in {"CRITICAL", "ERROR", "WARNING", "INFO", "DEBUG"}:
            raise ValueError("LOG_LEVEL debe ser CRITICAL, ERROR, WARNING, INFO o DEBUG")
        return level

    @field_validator("cors_origins", mode="before")
    @classmethod
    def _split_origins(cls, value: object) -> object:
        if isinstance(value, str):
            return [origin.strip().rstrip("/") for origin in value.split(",") if origin.strip()]
        return value

    @field_validator("cors_origins")
    @classmethod
    def _reject_wildcard(cls, value: list[str]) -> list[str]:
        if "*" in value:
            raise ValueError("CORS_ORIGINS no admite '*'; indica los orígenes concretos")
        return value

    @field_validator("supabase_url")
    @classmethod
    def _validate_supabase_url(cls, value: str | None) -> str | None:
        if value is None or not value.strip():
            return None
        url = value.strip()
        if url.startswith(("postgres://", "postgresql://")):
            raise ValueError(
                "SUPABASE_URL debe ser la URL HTTP del proyecto "
                "(https://<ref>.supabase.co), no la cadena de conexión PostgreSQL"
            )
        parsed = urlparse(url)
        is_local = parsed.hostname in {"localhost", "127.0.0.1"}
        if parsed.scheme != "https" and not (is_local and parsed.scheme == "http"):
            raise ValueError("SUPABASE_URL debe usar https://")
        if not parsed.hostname:
            raise ValueError("SUPABASE_URL no es una URL válida")
        if parsed.path.strip("/"):
            raise ValueError(
                "SUPABASE_URL debe ser solo la URL base del proyecto, sin rutas como "
                f"'{parsed.path}'. Ejemplo: https://<ref>.supabase.co"
            )
        return f"{parsed.scheme}://{parsed.netloc}"

    @field_validator("google_drive_redirect_uri")
    @classmethod
    def validate_drive_redirect_uri(cls, value: str ) -> str:
        
        url = value.strip()
        if not url:
            raise ValueError(
                "La URL GOOGLE_DRIVE_REDIRECT no puede estar vacia."    )
        parsed = urlparse(url)


    # el NOT en el if atrapa vacios y None asi que es mejor en verificaciones que alguna comparacion
        if not parsed.hostname:
            raise ValueError(
                "URI sin hostname"
            )

    #parsed no es un String, es un objeto 'ParseResult' lo que se tiene que devolver es el url, 
    # MENSAJES PARA ERICK :v
        if parsed.scheme == "http" and parsed.hostname in {"localhost", "127.0.0.1"}:
            return url
        if parsed.scheme == "https":
            return url
        raise ValueError(
            "GOOGLE_DRIVE_REDIRECT_URI debe usar https:// (o http:// solo en localhost o 127.###, por temas de seguridad)"
        )
        

    @field_validator("supabase_secret_key")
    @classmethod
    def _validate_secret_key(cls, value: SecretStr | None) -> SecretStr | None:
        if value is None:
            return None
        key = value.get_secret_value().strip()
        if not key:
            return None
        if key.startswith("sb_publishable_"):
            raise ValueError(
                "SUPABASE_SECRET_KEY contiene una clave publicable; "
                "usa la clave secreta (sb_secret_...)"
            )
        if not (key.startswith("sb_secret_") or key.startswith("eyJ")):
            raise ValueError("SUPABASE_SECRET_KEY no tiene un formato de clave de Supabase reconocido")
        return SecretStr(key)

    @field_validator("supabase_publishable_key")
    @classmethod
    def _validate_publishable_key(cls, value: str | None) -> str | None:
        if value is None or not value.strip():
            return None
        if value.startswith("sb_secret_"):
            raise ValueError(
                "SUPABASE_PUBLISHABLE_KEY contiene una clave SECRETA. "
                "Corrígelo y rota esa clave si se compartió."
            )
        return value.strip()

      # validador del token de google drive
    @field_validator("google_drive_token_encryption_key")
    @classmethod
    def _validate_drive_encryption_key(cls, value: SecretStr | None) -> SecretStr | None:
        if value is None: 
            return None
        cleaned = value.get_secret_value().strip()
        if not cleaned:
            return None
        # verifica que sea clave Fernet
        try:
            Fernet(cleaned.encode("utf-8"))
        except (ValueError, TypeError):
            raise ValueError(
                "DRIVE KEY ENCRYPTION error, debe ser una clave Fernet valida"
            ) from None
        return SecretStr(cleaned)
    
    @field_validator("ai_secrets_encryption_key")
    @classmethod
    def _validate_ai_encryption_key(cls, value: SecretStr |  None) -> SecretStr | None:
        if value is None:
            return None
        cleaned = value.get_secret_value().strip()
        if not cleaned:
            return None
        try:
            # verifica que tenga el formato de fernet valido p de 32 bytes.
            Fernet(cleaned.encode("utf-8"))
        except (ValueError, TypeError):
            raise ValueError(
                "AI_SECRETS_ENCRYPTION_KEY debe ser una clave Fernet valida"
            ) from None
        return SecretStr(cleaned)

    @model_validator(mode="after")
    def _validate_provider_requirements(self) -> Settings:
        errors: list[str] = []
        if self.db_provider == "supabase" or self.auth_provider == "supabase":
            if not self.supabase_url:
                errors.append("SUPABASE_URL: variable obligatoria no definida")
            if self.supabase_secret_key is None:
                errors.append("SUPABASE_SECRET_KEY: variable obligatoria no definida")

        if self.db_provider == "sql":
            raw_url = (
                self.database_url.get_secret_value().strip()
                if self.database_url is not None
                else ""
            )
            if not raw_url:
                errors.append("DATABASE_URL: variable obligatoria no definida cuando DB_PROVIDER=sql")
            else:
                scheme_root = urlparse(raw_url).scheme.split("+", 1)[0].lower()
                if scheme_root not in {"sqlite", "mysql", "mssql", "postgresql"}:
                    errors.append(
                        "DATABASE_URL: esquema SQL no soportado (usa sqlite, mysql, mssql o postgresql)"
                    )

        if self.auth_provider == "local":
            raw_jwt = (
                self.jwt_secret_key.get_secret_value().strip()
                if self.jwt_secret_key is not None
                else ""
            )
            if len(raw_jwt) < 32:
                errors.append(
                    "JWT_SECRET_KEY: variable obligatoria de al menos 32 caracteres cuando AUTH_PROVIDER=local"
                )

        if errors:
            raise ValueError("\n".join(errors))
        return self

    # ------------------------------------------------------------------ #
    @property
    def is_production(self) -> bool:
        return self.app_env is Environment.PRODUCTION

    @property
    def resolved_auth_issuer_url(self) -> str:
        if self.auth_issuer_url and self.auth_issuer_url.strip():
            return self.auth_issuer_url.strip().rstrip("/")
        if not self.supabase_url:
            raise ConfigError("Falta AUTH_ISSUER_URL o SUPABASE_URL para resolver el emisor de autenticación.")
        return f"{self.supabase_url}/auth/v1"

    @property
    def resolved_auth_jwks_url(self) -> str:
        if self.auth_jwks_url and self.auth_jwks_url.strip():
            return self.auth_jwks_url.strip()
        return f"{self.resolved_auth_issuer_url}/.well-known/jwks.json"

    def secret_values(self) -> list[str]:
        """Valores que nunca deben aparecer en logs ni respuestas."""
        """Aqui agregas los 'valores' o textos que el programa a de ignorar, extrayendo su valor desde el
        secret values <- mensaje para ERICK """
        values: list[str] = []
        if self.supabase_secret_key is not None:
            values.append(self.supabase_secret_key.get_secret_value())
        if self.ai_secrets_encryption_key is not None:
            values.append(self.ai_secrets_encryption_key.get_secret_value())
        if self.database_url is not None:
            values.append(self.database_url.get_secret_value())
        if self.jwt_secret_key is not None:
            values.append(self.jwt_secret_key.get_secret_value())
        if self.google_drive_client_secret is not None:
            values.append(self.google_drive_client_secret.get_secret_value())
        if self.google_drive_token_encryption_key is not None:
            values.append(self.google_drive_token_encryption_key.get_secret_value())
        return values

    def public_summary(self) -> dict[str, object]:
        """Resumen seguro para logs de arranque.
           
        """

        return {
            "app_env": self.app_env.value,
            "app_version": self.app_version,
            "log_level": self.log_level,
            "cors_origins": self.cors_origins,
            "db_provider": self.db_provider,
            "auth_provider": self.auth_provider,
            "database_url_set": self.database_url is not None,
            "supabase_url": self.supabase_url,
            "supabase_publishable_key_set": self.supabase_publishable_key is not None,
            "google_drive_configured":bool(self.google_drive_client_id and self.google_drive_client_secret is not None)  #google verificar,
            # como si hay credenciales, bota true que es ok <- mensaje para erick 

        }


def _format_validation_error(error: ValidationError) -> str:
    lines = ["Configuración inválida del backend. Revisa backend/.env (ver .env.example):"]
    for item in error.errors():
        location = item.get("loc") or ()
        field = str(location[0]).upper() if location else "?"
        message = str(item.get("msg", "valor inválido")).removeprefix("Value error, ")
        if not location:
            for line in message.splitlines():
                lines.append(f"  - {line}")
        elif item.get("type") == "missing":
            lines.append(f"  - {field}: variable obligatoria no definida")
        else:
            lines.append(f"  - {field}: {message}")
    return "\n".join(lines)


def load_settings(**overrides: object) -> Settings:
    """Construye Settings convirtiendo errores de validación en ConfigError legible."""
    try:
        return Settings(**overrides)  # type: ignore[arg-type]
    except ValidationError as exc:
        # `from None` evita que el traceback muestre los valores de entrada.
        raise ConfigError(_format_validation_error(exc)) from None


@lru_cache
def get_settings() -> Settings:
    return load_settings()






                                                                                                                               
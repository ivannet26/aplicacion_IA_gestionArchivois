"""Configuración de logging con redacción de secretos."""

from __future__ import annotations

import logging
import sys
from collections.abc import Iterable

LOGGER_NAME = "gm"
REDACTED = "***REDACTED***"


class SecretRedactingFilter(logging.Filter):
    """Reemplaza cualquier valor secreto conocido que aparezca en un registro de log."""

    def __init__(self, secrets: Iterable[str]) -> None:
        super().__init__()
        # Ignorar valores muy cortos para no redactar texto común por accidente.
        self._secrets = [secret for secret in secrets if secret and len(secret) >= 8]

    def _redact(self, text: str) -> str:
        for secret in self._secrets:
            text = text.replace(secret, REDACTED)
        return text

    def filter(self, record: logging.LogRecord) -> bool:
        if not self._secrets:
            return True
        message = record.getMessage()
        redacted = self._redact(message)
        if redacted != message:
            record.msg = redacted
            record.args = None
        if record.exc_text:
            record.exc_text = self._redact(record.exc_text)
        return True


class _RedactingFormatter(logging.Formatter):
    """Redacta también las trazas de excepciones ya formateadas."""

    def __init__(self, fmt: str, secret_filter: SecretRedactingFilter) -> None:
        super().__init__(fmt)
        self._filter = secret_filter

    def format(self, record: logging.LogRecord) -> str:
        return self._filter._redact(super().format(record))


def configure_logging(level: str, secrets: Iterable[str] = ()) -> None:
    """Configura el logger raíz de la aplicación y los de uvicorn."""
    secret_filter = SecretRedactingFilter(secrets)
    handler = logging.StreamHandler(sys.stdout)
    handler.addFilter(secret_filter)
    handler.setFormatter(
        _RedactingFormatter("%(asctime)s %(levelname)-8s [%(name)s] %(message)s", secret_filter)
    )

    root = logging.getLogger()
    for existing in list(root.handlers):
        root.removeHandler(existing)
    root.addHandler(handler)
    root.setLevel(level)

    # Uvicorn configura sus propios handlers; los redirigimos al nuestro.
    for name in ("uvicorn", "uvicorn.error", "uvicorn.access"):
        uvicorn_logger = logging.getLogger(name)
        uvicorn_logger.handlers = []
        uvicorn_logger.propagate = True

    # Evitar que httpx registre URLs/cabeceras a nivel INFO.
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)


def get_logger(name: str) -> logging.Logger:
    return logging.getLogger(f"{LOGGER_NAME}.{name}")

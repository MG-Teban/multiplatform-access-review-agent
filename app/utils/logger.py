"""
Logging estructurado JSON — compatible con Splunk y Sentinel.
Diferencia security logs de application logs mediante el campo log_type.
"""
import logging
import sys
from typing import Any

from pythonjsonlogger import jsonlogger

from app.utils.config import settings


class SecurityFilter(logging.Filter):
    """Enriquece logs con tipo (security vs application) y entorno."""

    SECURITY_KEYWORDS = (
        "TOKEN", "ACCESO", "DENEGADO", "UNAUTHORIZED",
        "FORBIDDEN", "RBAC", "JWT", "AUTH",
    )

    def filter(self, record: logging.LogRecord) -> bool:
        msg = record.getMessage().upper()
        record.log_type = (
            "security"
            if any(kw in msg for kw in self.SECURITY_KEYWORDS)
            else "application"
        )
        record.environment = settings.environment
        record.app = settings.app_name
        return True


def setup_logging() -> None:
    """Inicializa logging JSON estructurado. Llamar una sola vez al arrancar."""
    formatter = jsonlogger.JsonFormatter(
        fmt="%(asctime)s %(name)s %(levelname)s %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%SZ",
        rename_fields={"asctime": "timestamp", "levelname": "level", "name": "logger"},
    )

    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(formatter)
    handler.addFilter(SecurityFilter())

    root = logging.getLogger()
    root.setLevel(logging.DEBUG if settings.debug else logging.INFO)
    root.handlers = [handler]

    # Silenciar loggers ruidosos de librerías externas
    for noisy in ("httpx", "httpcore", "uvicorn.access", "boto3", "botocore"):
        logging.getLogger(noisy).setLevel(logging.WARNING)


def get_logger(name: str) -> logging.Logger:
    """Retorna un logger por nombre de módulo."""
    return logging.getLogger(name)


def log_pipeline_event(
    stage: str,
    event: str,
    details: dict[str, Any],
    level: str = "info",
) -> None:
    """
    Registra un evento del pipeline de análisis.

    Args:
        stage: Etapa del pipeline (collector, normalizer, analyzer, risk, report)
        event: Descripción del evento
        details: Datos adicionales
        level: Nivel de log
    """
    pipeline_logger = logging.getLogger("pipeline")
    log_fn = getattr(pipeline_logger, level, pipeline_logger.info)
    log_fn(event, extra={"stage": stage, "log_type": "pipeline", **details})

"""
Interface base para todos los collectors.
Define el contrato que cada provider debe implementar.
Incluye retry logic y timeout handling centralizados.
"""
import asyncio
import logging
from abc import ABC, abstractmethod
from typing import Any, Optional

from app.models.user import NormalizedUser, ProviderType

logger = logging.getLogger(__name__)

# Configuración de reintentos
DEFAULT_MAX_RETRIES = 3
DEFAULT_RETRY_DELAY = 2.0   # segundos entre reintentos
DEFAULT_TIMEOUT = 30         # segundos


class CollectorError(Exception):
    """Error base para fallos en collectors."""
    def __init__(self, provider: str, message: str, error_type: str = "collector_error") -> None:
        self.provider = provider
        self.error_type = error_type
        super().__init__(f"[{provider}] {message}")


class AuthCollectorError(CollectorError):
    """Error de autenticación con el proveedor."""
    def __init__(self, provider: str, message: str) -> None:
        super().__init__(provider, message, error_type="auth_error")


class APICollectorError(CollectorError):
    """Error de llamada a la API del proveedor."""
    def __init__(self, provider: str, message: str) -> None:
        super().__init__(provider, message, error_type="api_error")


class TimeoutCollectorError(CollectorError):
    """Timeout al llamar a la API del proveedor."""
    def __init__(self, provider: str) -> None:
        super().__init__(provider, "Timeout al conectar con el proveedor.", error_type="timeout_error")


class BaseCollector(ABC):
    """
    Interfaz base que todos los collectors deben implementar.
    Provee retry logic y timeout handling para cada subclase.
    """

    def __init__(
        self,
        max_retries: int = DEFAULT_MAX_RETRIES,
        retry_delay: float = DEFAULT_RETRY_DELAY,
        timeout: int = DEFAULT_TIMEOUT,
    ) -> None:
        self._max_retries = max_retries
        self._retry_delay = retry_delay
        self._timeout = timeout

    @property
    @abstractmethod
    def provider_type(self) -> ProviderType:
        """Tipo de proveedor que implementa este collector."""
        ...

    @abstractmethod
    async def _fetch_users(self) -> list[dict[str, Any]]:
        """
        Obtiene usuarios crudos desde el proveedor.
        Retorna datos en formato nativo de la API (sin normalizar).
        Implementado por cada subclase.
        """
        ...

    async def get_users(self) -> list[NormalizedUser]:
        """
        Obtiene y normaliza usuarios del proveedor.
        Aplica retry logic y timeout handling automáticamente.

        Returns:
            Lista de NormalizedUser listos para el pipeline

        Raises:
            CollectorError: Si falla después de todos los reintentos
        """
        last_error: Optional[Exception] = None

        for attempt in range(1, self._max_retries + 1):
            try:
                logger.info(
                    "Collector %s — intento %d/%d",
                    self.provider_type.value,
                    attempt,
                    self._max_retries,
                )

                # Aplicar timeout a la llamada completa
                raw_users = await asyncio.wait_for(
                    self._fetch_users(),
                    timeout=self._timeout,
                )

                normalized = self._normalize_batch(raw_users)
                logger.info(
                    "Collector %s — %d usuarios recopilados",
                    self.provider_type.value,
                    len(normalized),
                )
                return normalized

            except asyncio.TimeoutError:
                last_error = TimeoutCollectorError(self.provider_type.value)
                logger.warning(
                    "Collector %s — timeout en intento %d/%d",
                    self.provider_type.value, attempt, self._max_retries,
                )

            except AuthCollectorError:
                # Error de auth no se reintenta — falla inmediatamente
                logger.error("Collector %s — error de autenticación, no se reintenta", self.provider_type.value)
                raise

            except Exception as exc:
                last_error = exc
                logger.warning(
                    "Collector %s — error en intento %d/%d: %s",
                    self.provider_type.value, attempt, self._max_retries, str(exc),
                )

            # Esperar antes del siguiente intento (excepto en el último)
            if attempt < self._max_retries:
                await asyncio.sleep(self._retry_delay * attempt)  # Backoff exponencial

        logger.error(
            "Collector %s — falló después de %d intentos: %s",
            self.provider_type.value, self._max_retries, str(last_error),
        )
        raise CollectorError(
            self.provider_type.value,
            f"Falló después de {self._max_retries} intentos. Último error: {last_error}",
        )

    @abstractmethod
    def _normalize_batch(self, raw_users: list[dict[str, Any]]) -> list[NormalizedUser]:
        """
        Convierte la lista de usuarios crudos a NormalizedUser.
        Implementado por cada subclase según el formato de su API.
        """
        ...

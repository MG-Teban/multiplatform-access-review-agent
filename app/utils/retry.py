"""
Retry helper centralizado con backoff exponencial.
Úsalo para cualquier llamada externa que pueda fallar transitoriamente.
"""
import asyncio
import logging
from functools import wraps
from typing import Any, Callable, Type

logger = logging.getLogger(__name__)


def async_retry(
    max_attempts: int = 3,
    delay: float = 2.0,
    exceptions: tuple[Type[Exception], ...] = (Exception,),
    backoff: float = 2.0,
):
    """
    Decorador para reintentar funciones async con backoff exponencial.

    Args:
        max_attempts: Número máximo de intentos
        delay: Delay inicial entre reintentos (segundos)
        exceptions: Tipos de excepción que disparan el reintento
        backoff: Multiplicador del delay en cada intento

    Uso:
        @async_retry(max_attempts=3, delay=1.0)
        async def call_external_api():
            ...
    """
    def decorator(func: Callable) -> Callable:
        @wraps(func)
        async def wrapper(*args, **kwargs) -> Any:
            current_delay = delay
            last_error: Exception | None = None

            for attempt in range(1, max_attempts + 1):
                try:
                    return await func(*args, **kwargs)
                except exceptions as exc:
                    last_error = exc
                    if attempt < max_attempts:
                        logger.warning(
                            "Reintento %d/%d para %s — error: %s — esperando %.1fs",
                            attempt, max_attempts, func.__name__, str(exc), current_delay,
                        )
                        await asyncio.sleep(current_delay)
                        current_delay *= backoff
                    else:
                        logger.error(
                            "Falló después de %d intentos: %s — %s",
                            max_attempts, func.__name__, str(exc),
                        )

            raise last_error  # type: ignore

        return wrapper
    return decorator

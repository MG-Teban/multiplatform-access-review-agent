"""Rutas de la API."""
from .health import router as health_router
from .reports import router as reports_router
from .review import router as review_router

__all__ = ["review_router", "reports_router", "health_router"]

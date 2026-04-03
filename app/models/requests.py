"""
Schemas Pydantic para la API.
Validación estricta de entrada en todos los endpoints.
"""
from typing import Optional

from pydantic import BaseModel, Field, field_validator

from app.models.user import ProviderType


class ReviewRequest(BaseModel):
    """Request para POST /review/run."""

    providers: list[ProviderType] = Field(
        ...,
        min_length=1,
        description="Lista de proveedores a analizar",
        examples=[["azure", "aws", "google"]],
    )
    scope: str = Field(
        default="all_users",
        description="Alcance del análisis",
        examples=["all_users"],
    )
    use_mock: bool = Field(
        default=False,
        description="Usar datos mock en lugar de APIs reales (desarrollo/testing)",
    )
    inactivity_threshold_days: int = Field(
        default=90,
        ge=1,
        le=365,
        description="Días sin login para considerar un usuario inactivo",
    )

    @field_validator("providers")
    @classmethod
    def providers_no_duplicados(cls, v: list[ProviderType]) -> list[ProviderType]:
        if len(v) != len(set(v)):
            raise ValueError("No se permiten proveedores duplicados en la lista.")
        return v


class ReviewResponse(BaseModel):
    """Respuesta inmediata de POST /review/run."""

    report_id: str
    status: str
    message: str
    providers_scanned: list[str]
    total_users_analyzed: int
    high_risk_users: int
    duration_seconds: float

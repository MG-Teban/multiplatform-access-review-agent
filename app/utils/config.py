"""
Configuración centralizada desde variables de entorno.
Nunca hardcodear credenciales — todo viene de .env o secretos del sistema.
"""
from functools import lru_cache
from typing import Optional

from pydantic import Field
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    """Configuración del Access Review Agent."""

    # ----------------------------------------------------------------
    # Aplicación
    # ----------------------------------------------------------------
    app_name: str = "MultiPlatform Access Review Agent"
    app_version: str = "1.0.0"
    environment: str = "development"
    debug: bool = False
    reports_output_dir: str = "reports"
    use_mock: bool = False  # Activar datos mock globalmente

    # ----------------------------------------------------------------
    # Seguridad
    # ----------------------------------------------------------------
    jwt_secret_key: str = Field(..., description="Clave secreta JWT (mín. 32 chars)")
    jwt_expire_minutes: int = 60
    jwt_issuer: str = "access-review-agent"
    rate_limit_per_minute: int = 30

    # ----------------------------------------------------------------
    # Azure Entra ID
    # ----------------------------------------------------------------
    azure_tenant_id: Optional[str] = None
    azure_client_id: Optional[str] = None
    azure_client_secret: Optional[str] = None

    # ----------------------------------------------------------------
    # AWS
    # ----------------------------------------------------------------
    aws_access_key_id: Optional[str] = None
    aws_secret_access_key: Optional[str] = None
    aws_region: str = "us-east-1"

    # ----------------------------------------------------------------
    # Google Workspace
    # ----------------------------------------------------------------
    google_service_account_file: Optional[str] = None
    google_admin_email: Optional[str] = None

    # ----------------------------------------------------------------
    # Integraciones
    # ----------------------------------------------------------------
    splunk_hec_url: Optional[str] = None
    splunk_hec_token: Optional[str] = None
    servicenow_instance_url: Optional[str] = None
    servicenow_username: Optional[str] = None
    servicenow_password: Optional[str] = None

    # ----------------------------------------------------------------
    # Collectors
    # ----------------------------------------------------------------
    collector_timeout_seconds: int = 30
    collector_max_retries: int = 3
    collector_retry_delay: float = 2.0
    inactivity_threshold_days: int = 90

    class Config:
        env_file = ".env"
        env_file_encoding = "utf-8"
        case_sensitive = False


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()

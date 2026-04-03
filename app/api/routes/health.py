"""GET /health — sin autenticación, para load balancers y CI/CD."""
from datetime import datetime, timezone

from fastapi import APIRouter

from app.utils.config import settings

router = APIRouter()


@router.get("/health", tags=["Monitoring"])
async def health_check() -> dict:
    """Estado del sistema y providers configurados."""
    configured = []
    if all([settings.azure_tenant_id, settings.azure_client_id, settings.azure_client_secret]):
        configured.append("azure")
    if all([settings.aws_access_key_id, settings.aws_secret_access_key]):
        configured.append("aws")
    if all([settings.google_service_account_file, settings.google_admin_email]):
        configured.append("google")

    return {
        "status": "healthy",
        "app": settings.app_name,
        "version": settings.app_version,
        "environment": settings.environment,
        "mock_mode": settings.use_mock,
        "providers_configured": configured,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }

"""
POST /review/run — ejecuta el pipeline completo de Access Review.
Orquesta: Collectors → Normalizer → Analyzer → Risk Engine → Report Engine.
"""
import asyncio
import logging
import time

from fastapi import APIRouter, HTTPException, status

from app.collectors.mock_collector import MockCollector
from app.collectors.azure_collector import AzureCollector
from app.collectors.aws_collector import AWSCollector
from app.collectors.google_collector import GoogleCollector
from app.collectors.base import CollectorError
from app.models.requests import ReviewRequest, ReviewResponse
from app.models.user import NormalizedUser, ProviderType
from app.normalizers.pipeline import normalize_users
from app.reports.generator import ReportGenerator
from app.risk.engine import RiskEngine
from app.utils.config import settings
from app.utils.logger import log_pipeline_event

logger = logging.getLogger(__name__)
router = APIRouter()

_report_generator = ReportGenerator(output_dir=settings.reports_output_dir)


@router.post(
    "/review/run",
    response_model=ReviewResponse,
    tags=["Access Review"],
    summary="Ejecutar análisis completo de accesos",
    responses={
        200: {"description": "Análisis completado exitosamente"},
        400: {"description": "Parámetros inválidos"},
        503: {"description": "Ningún provider disponible para el análisis"},
    },
)
async def run_review(request: ReviewRequest) -> ReviewResponse:
    """
    Ejecuta el pipeline completo de Access Review sobre los proveedores indicados.

    **Flujo interno:**
    1. Inicializar collectors para cada provider solicitado
    2. Recopilar usuarios en paralelo (con retry + timeout)
    3. Normalizar y enriquecer datos
    4. Analizar baseline + anomalías
    5. Calcular risk score por usuario
    6. Generar reporte JSON + CSV
    7. Retornar resumen ejecutivo

    **Ejemplo:**
    ```json
    {
      "providers": ["azure", "aws", "google"],
      "use_mock": true
    }
    ```
    """
    start_time = time.monotonic()
    use_mock = request.use_mock or settings.use_mock

    log_pipeline_event("api", "review_started", {
        "providers": [p.value for p in request.providers],
        "use_mock": use_mock,
    })

    # ------------------------------------------------------------------
    # 1. Inicializar collectors
    # ------------------------------------------------------------------
    collectors = _build_collectors(request.providers, use_mock)

    if not collectors:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=(
                "Ningún provider disponible. "
                "Configure credenciales en .env o use use_mock=true para datos de prueba."
            ),
        )

    # ------------------------------------------------------------------
    # 2. Recopilar usuarios en paralelo
    # ------------------------------------------------------------------
    all_users: list[NormalizedUser] = []

    collection_tasks = [collector.get_users() for collector in collectors]
    results = await asyncio.gather(*collection_tasks, return_exceptions=True)

    for provider, result in zip(request.providers, results):
        if isinstance(result, Exception):
            logger.error("Collector %s falló: %s", provider.value, str(result))
            # Continuar con los otros providers — no fallar todo el análisis
        else:
            all_users.extend(result)
            log_pipeline_event("collector", f"collected_{provider.value}", {
                "provider": provider.value,
                "users_count": len(result),
            })

    if not all_users:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="No se pudieron recopilar usuarios de ningún proveedor.",
        )

    logger.info("Pipeline — %d usuarios recopilados de %d providers", len(all_users), len(collectors))

    # ------------------------------------------------------------------
    # 3. Normalizer Layer
    # ------------------------------------------------------------------
    norm_results = normalize_users(all_users)
    log_pipeline_event("normalizer", "normalization_complete", {"users": len(norm_results)})

    # ------------------------------------------------------------------
    # 4 + 5. Analyzer + Risk Engine
    # ------------------------------------------------------------------
    risk_engine = RiskEngine(inactivity_threshold_days=request.inactivity_threshold_days)
    risk_results = risk_engine.evaluate_batch(norm_results)
    log_pipeline_event("risk_engine", "scoring_complete", {
        "users": len(risk_results),
        "high": sum(1 for r in risk_results if r.risk_level.value == "HIGH"),
        "medium": sum(1 for r in risk_results if r.risk_level.value == "MEDIUM"),
        "low": sum(1 for r in risk_results if r.risk_level.value == "LOW"),
    })

    # ------------------------------------------------------------------
    # 6. Report Engine
    # ------------------------------------------------------------------
    duration = time.monotonic() - start_time
    report = _report_generator.generate(
        request=request,
        users=risk_results,
        duration_seconds=duration,
    )

    log_pipeline_event("report", "report_generated", {
        "report_id": report.report_id,
        "duration_seconds": round(duration, 2),
    })

    # ------------------------------------------------------------------
    # 7. Respuesta
    # ------------------------------------------------------------------
    summary = report.summary
    return ReviewResponse(
        report_id=report.report_id,
        status="completed",
        message=f"Análisis completado. {summary.high_risk_count} usuarios HIGH risk detectados.",
        providers_scanned=[p.value for p in request.providers],
        total_users_analyzed=len(risk_results),
        high_risk_users=summary.high_risk_count if summary else 0,
        duration_seconds=round(duration, 2),
    )


def _build_collectors(providers: list[ProviderType], use_mock: bool) -> list:
    """
    Construye la lista de collectors activos según la configuración.
    Si use_mock=True, usa MockCollector para todos los providers.
    Si no, usa los collectors reales solo si tienen credenciales configuradas.
    """
    collectors = []

    for provider in providers:
        if use_mock:
            collectors.append(
                MockCollector(
                    provider=provider,
                    timeout=settings.collector_timeout_seconds,
                    max_retries=settings.collector_max_retries,
                    retry_delay=settings.collector_retry_delay,
                )
            )
            continue

        # Collectors reales — solo si están configurados
        if provider == ProviderType.AZURE:
            if all([settings.azure_tenant_id, settings.azure_client_id, settings.azure_client_secret]):
                collectors.append(AzureCollector(
                    tenant_id=settings.azure_tenant_id,
                    client_id=settings.azure_client_id,
                    client_secret=settings.azure_client_secret,
                    timeout=settings.collector_timeout_seconds,
                    max_retries=settings.collector_max_retries,
                ))
            else:
                logger.warning("Azure no configurado — provider omitido")

        elif provider == ProviderType.AWS:
            if all([settings.aws_access_key_id, settings.aws_secret_access_key]):
                collectors.append(AWSCollector(
                    access_key_id=settings.aws_access_key_id,
                    secret_access_key=settings.aws_secret_access_key,
                    region=settings.aws_region,
                    timeout=settings.collector_timeout_seconds,
                    max_retries=settings.collector_max_retries,
                ))
            else:
                logger.warning("AWS no configurado — provider omitido")

        elif provider == ProviderType.GOOGLE:
            if all([settings.google_service_account_file, settings.google_admin_email]):
                collectors.append(GoogleCollector(
                    service_account_file=settings.google_service_account_file,
                    admin_email=settings.google_admin_email,
                    timeout=settings.collector_timeout_seconds,
                    max_retries=settings.collector_max_retries,
                ))
            else:
                logger.warning("Google no configurado — provider omitido")

    return collectors

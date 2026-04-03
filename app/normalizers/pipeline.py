"""
Pipeline de normalización — orquesta los normalizers por proveedor.
Recibe una lista de NormalizedUser y retorna NormalizationResult enriquecidos.
"""
import logging

from app.models.user import NormalizedUser, ProviderType
from app.normalizers.aws_normalizer import AWSNormalizer
from app.normalizers.azure_normalizer import AzureNormalizer
from app.normalizers.base import NormalizationResult
from app.normalizers.google_normalizer import GoogleNormalizer

logger = logging.getLogger(__name__)

# Registro de normalizers por proveedor
_NORMALIZER_REGISTRY = {
    ProviderType.AZURE: AzureNormalizer(),
    ProviderType.AWS: AWSNormalizer(),
    ProviderType.GOOGLE: GoogleNormalizer(),
    ProviderType.MOCK: AzureNormalizer(),  # Mock usa el normalizer de Azure como fallback
}


def normalize_users(users: list[NormalizedUser]) -> list[NormalizationResult]:
    """
    Normaliza y enriquece una lista de usuarios usando el normalizer
    correspondiente a cada proveedor.

    Args:
        users: Lista de usuarios ya extraídos por los collectors

    Returns:
        Lista de NormalizationResult listos para el Analyzer
    """
    results: list[NormalizationResult] = []

    # Agrupar por proveedor para procesar en batch
    by_provider: dict[ProviderType, list[NormalizedUser]] = {}
    for user in users:
        by_provider.setdefault(user.provider, []).append(user)

    for provider, provider_users in by_provider.items():
        normalizer = _NORMALIZER_REGISTRY.get(provider)
        if not normalizer:
            logger.warning("Sin normalizer para proveedor %s — usuarios omitidos", provider.value)
            continue

        batch_results = normalizer.normalize_batch(provider_users)
        results.extend(batch_results)

        logger.info(
            "Normalizer [%s] — %d usuarios procesados, %d warnings totales",
            provider.value,
            len(batch_results),
            sum(len(r.warnings) for r in batch_results),
        )

    return results

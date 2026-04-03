"""Normalizer Layer — validación y enriquecimiento de usuarios."""
from .aws_normalizer import AWSNormalizer
from .azure_normalizer import AzureNormalizer
from .base import NormalizationResult
from .google_normalizer import GoogleNormalizer
from .pipeline import normalize_users

__all__ = [
    "NormalizationResult",
    "AzureNormalizer", "AWSNormalizer", "GoogleNormalizer",
    "normalize_users",
]

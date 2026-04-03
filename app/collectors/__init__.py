"""Collectors — recopilación de identidades por proveedor cloud."""
from .aws_collector import AWSCollector
from .azure_collector import AzureCollector
from .base import AuthCollectorError, BaseCollector, CollectorError
from .google_collector import GoogleCollector

__all__ = [
    "BaseCollector", "CollectorError", "AuthCollectorError",
    "AzureCollector", "AWSCollector", "GoogleCollector",
]

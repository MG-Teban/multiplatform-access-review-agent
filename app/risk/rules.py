"""
Reglas de scoring configurables del Risk Engine.
Separar las reglas del motor permite ajustar thresholds sin tocar lógica.
"""
from dataclasses import dataclass

from app.models.risk import RiskLevel


@dataclass(frozen=True)
class RiskThresholds:
    """
    Thresholds para clasificar el risk_score en niveles.
    Configurar según la política de riesgo de la organización.
    """
    high_threshold: int = 60    # >= 60 → HIGH
    medium_threshold: int = 30  # >= 30 y < 60 → MEDIUM
                                # < 30 → LOW


@dataclass(frozen=True)
class ScoringWeights:
    """
    Pesos de scoring por tipo de hallazgo.
    Estos valores se suman al risk_score del usuario.
    El score máximo teórico es 100.
    """
    # Hallazgos críticos (HIGH)
    admin_without_mfa: int = 40
    disabled_with_admin_roles: int = 35
    inactive_long: int = 30          # > 180 días
    cross_cloud_critical_access: int = 25

    # Hallazgos medios (MEDIUM)
    no_mfa: int = 25
    stale_account: int = 25          # Sin login registrado
    inactive_medium: int = 20        # > 90 días
    baseline_violation_google: int = 30
    baseline_violation_azure: int = 20
    baseline_violation_aws_groups: int = 15
    excessive_permissions: int = 20
    excessive_permissions_count: int = 15

    # Multiplicadores
    admin_role_multiplier: float = 1.3   # Multiplica score si tiene rol admin
    disabled_account_multiplier: float = 1.2  # Multiplica si cuenta deshabilitada


# Instancias por defecto — importar desde aquí
DEFAULT_THRESHOLDS = RiskThresholds()
DEFAULT_WEIGHTS = ScoringWeights()


def score_to_level(score: int, thresholds: RiskThresholds = DEFAULT_THRESHOLDS) -> RiskLevel:
    """
    Convierte un score numérico a nivel de riesgo.

    Args:
        score: Valor entre 0-100
        thresholds: Configuración de umbrales

    Returns:
        RiskLevel correspondiente
    """
    if score >= thresholds.high_threshold:
        return RiskLevel.HIGH
    elif score >= thresholds.medium_threshold:
        return RiskLevel.MEDIUM
    return RiskLevel.LOW

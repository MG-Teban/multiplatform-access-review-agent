"""
Modelos de riesgo — output del Risk Engine.
Representa el resultado del análisis de riesgo por usuario.
"""
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional

from app.models.user import NormalizedUser


class RiskLevel(str, Enum):
    """Nivel de riesgo calculado por el Risk Engine."""
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"


class FindingType(str, Enum):
    """Tipos de hallazgos detectados por el Analyzer."""
    ADMIN_ROLE = "admin_role"
    NO_MFA = "no_mfa"
    INACTIVE_USER = "inactive_user"
    EXCESSIVE_PERMISSIONS = "excessive_permissions"
    DISABLED_WITH_ACTIVE_PERMS = "disabled_with_active_permissions"
    CROSS_CLOUD_ACCESS = "cross_cloud_access"
    STALE_ACCOUNT = "stale_account"
    BASELINE_VIOLATION = "baseline_violation"


@dataclass
class Finding:
    """
    Hallazgo individual detectado durante el análisis.
    Cada finding contribuye al risk_score total del usuario.
    """
    finding_type: FindingType
    description: str
    severity: RiskLevel
    score_contribution: int          # Puntos que suma al risk_score
    recommendation: str              # Acción recomendada para remediar
    evidence: Optional[dict] = None  # Datos concretos que sustentan el hallazgo

    def to_dict(self) -> dict:
        return {
            "finding_type": self.finding_type.value,
            "description": self.description,
            "severity": self.severity.value,
            "score_contribution": self.score_contribution,
            "recommendation": self.recommendation,
            "evidence": self.evidence or {},
        }


@dataclass
class UserRiskResult:
    """
    Resultado completo del análisis de riesgo para un usuario.
    Output final del Risk Engine, consumido por el Report Engine.
    """
    user: NormalizedUser
    risk_score: int                          # 0-100
    risk_level: RiskLevel
    findings: list[Finding] = field(default_factory=list)
    recommendations: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        """Deriva recommendations de los findings si no se proporcionaron."""
        if not self.recommendations:
            self.recommendations = [f.recommendation for f in self.findings]

    def to_dict(self) -> dict:
        return {
            "user": self.user.to_dict(),
            "risk_score": self.risk_score,
            "risk_level": self.risk_level.value,
            "findings": [f.to_dict() for f in self.findings],
            "recommendations": self.recommendations,
        }

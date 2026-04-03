"""
Modelos del reporte final — output del Report Engine.
Formato audit-ready con executive summary y detalle por usuario.
"""
import uuid
from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional

from app.models.risk import RiskLevel, UserRiskResult
from app.models.user import ProviderType


def _new_report_id() -> str:
    return str(uuid.uuid4())


def _now_utc() -> datetime:
    return datetime.utcnow()


@dataclass
class ExecutiveSummary:
    """
    Resumen ejecutivo del análisis.
    Diseñado para ser presentado a stakeholders no técnicos.
    """
    total_users: int
    high_risk_count: int
    medium_risk_count: int
    low_risk_count: int
    providers_scanned: list[str]
    top_issues: list[str]                  # Problemas más frecuentes
    users_without_mfa: int = 0
    inactive_users: int = 0
    admin_users: int = 0

    @property
    def high_risk_percentage(self) -> float:
        if self.total_users == 0:
            return 0.0
        return round((self.high_risk_count / self.total_users) * 100, 1)

    def to_dict(self) -> dict:
        return {
            "total_users": self.total_users,
            "risk_distribution": {
                "high": self.high_risk_count,
                "medium": self.medium_risk_count,
                "low": self.low_risk_count,
                "high_percentage": self.high_risk_percentage,
            },
            "providers_scanned": self.providers_scanned,
            "notable_stats": {
                "users_without_mfa": self.users_without_mfa,
                "inactive_users": self.inactive_users,
                "admin_users": self.admin_users,
            },
            "top_issues": self.top_issues,
        }


@dataclass
class ReviewReport:
    """
    Reporte completo de Access Review.
    Almacenado por report_id para consulta via GET /report/{id}.
    """
    providers_requested: list[ProviderType]
    users: list[UserRiskResult]
    report_id: str = field(default_factory=_new_report_id)
    generated_at: datetime = field(default_factory=_now_utc)
    summary: Optional[ExecutiveSummary] = None
    duration_seconds: Optional[float] = None  # Tiempo total del análisis

    def __post_init__(self) -> None:
        """Calcula el executive summary automáticamente si no se proporcionó."""
        if self.summary is None and self.users:
            self.summary = self._build_summary()

    def _build_summary(self) -> ExecutiveSummary:
        """Construye el executive summary a partir de los resultados."""
        from collections import Counter

        high = sum(1 for u in self.users if u.risk_level == RiskLevel.HIGH)
        medium = sum(1 for u in self.users if u.risk_level == RiskLevel.MEDIUM)
        low = sum(1 for u in self.users if u.risk_level == RiskLevel.LOW)

        # Estadísticas adicionales
        no_mfa = sum(1 for u in self.users if not u.user.mfa_enabled)
        inactive = sum(1 for u in self.users if u.user.is_inactive())
        admins = sum(1 for u in self.users if u.user.has_admin_role())

        # Top issues — los finding_types más frecuentes
        all_finding_types = [
            f.finding_type.value
            for u in self.users
            for f in u.findings
        ]
        top_issues = [issue for issue, _ in Counter(all_finding_types).most_common(5)]

        return ExecutiveSummary(
            total_users=len(self.users),
            high_risk_count=high,
            medium_risk_count=medium,
            low_risk_count=low,
            providers_scanned=[p.value for p in self.providers_requested],
            top_issues=top_issues,
            users_without_mfa=no_mfa,
            inactive_users=inactive,
            admin_users=admins,
        )

    def to_dict(self) -> dict:
        return {
            "report_id": self.report_id,
            "generated_at": self.generated_at.isoformat(),
            "duration_seconds": self.duration_seconds,
            "summary": self.summary.to_dict() if self.summary else {},
            "users": [u.to_dict() for u in self.users],
        }

"""
Tests del Risk Engine — valida que el scoring clasifica usuarios correctamente.
"""
from datetime import datetime, timedelta

import pytest

from app.models.risk import RiskLevel
from app.models.user import AccountStatus, NormalizedUser, ProviderType
from app.normalizers.base import NormalizationResult
from app.risk.engine import RiskEngine

_NOW = datetime.utcnow()


def _make_user(**kwargs) -> NormalizedUser:
    defaults = {
        "user_id": "test-001",
        "email": "test@empresa.com",
        "display_name": "Test User",
        "provider": ProviderType.AZURE,
        "roles": [],
        "permissions": [],
        "account_status": AccountStatus.ACTIVE,
        "mfa_enabled": True,
        "last_login": _NOW - timedelta(days=5),
        "collected_at": _NOW,
    }
    defaults.update(kwargs)
    return NormalizedUser(**defaults)


def _make_norm(user: NormalizedUser, is_service_account: bool = False) -> NormalizationResult:
    return NormalizationResult(user=user, is_service_account=is_service_account)


class TestRiskEngine:
    engine = RiskEngine()

    def test_usuario_normal_es_low_risk(self):
        """Usuario activo, con MFA y login reciente → LOW."""
        user = _make_user(roles=["Reader"], mfa_enabled=True)
        result = self.engine.evaluate(_make_norm(user))
        assert result.risk_level == RiskLevel.LOW
        assert result.risk_score < 30

    def test_admin_sin_mfa_es_high_risk(self):
        """Admin sin MFA → HIGH."""
        user = _make_user(
            roles=["Global Administrator"],
            mfa_enabled=False,
        )
        result = self.engine.evaluate(_make_norm(user))
        assert result.risk_level == RiskLevel.HIGH
        assert result.risk_score >= 60

    def test_usuario_inactivo_es_high_risk(self):
        """Usuario sin login en más de 90 días → al menos MEDIUM."""
        user = _make_user(
            last_login=_NOW - timedelta(days=200),
            mfa_enabled=True,
            roles=[],
        )
        result = self.engine.evaluate(_make_norm(user))
        assert result.risk_level in (RiskLevel.MEDIUM, RiskLevel.HIGH)
        assert result.risk_score >= 30

    def test_cuenta_deshabilitada_con_admin_es_high(self):
        """Cuenta deshabilitada con roles admin → HIGH."""
        user = _make_user(
            account_status=AccountStatus.DISABLED,
            roles=["Global Administrator"],
            mfa_enabled=False,
        )
        result = self.engine.evaluate(_make_norm(user))
        assert result.risk_level == RiskLevel.HIGH

    def test_score_no_supera_100(self):
        """El risk_score nunca debe superar 100."""
        user = _make_user(
            roles=["Global Administrator", "Security Administrator"],
            mfa_enabled=False,
            account_status=AccountStatus.DISABLED,
            last_login=_NOW - timedelta(days=300),
            permissions=["p1", "p2", "p3", "p4", "p5"],
        )
        result = self.engine.evaluate(_make_norm(user))
        assert result.risk_score <= 100

    def test_service_account_no_penaliza_mfa(self):
        """Service accounts sin MFA no deben ser penalizadas."""
        user = _make_user(
            email="ci.service@empresa.com",
            mfa_enabled=False,
            roles=["CI-CD"],
        )
        result = self.engine.evaluate(_make_norm(user, is_service_account=True))
        # No debe tener finding de NO_MFA
        from app.models.risk import FindingType
        mfa_findings = [f for f in result.findings if f.finding_type == FindingType.NO_MFA]
        assert len(mfa_findings) == 0

    def test_tiene_recomendaciones_si_hay_findings(self):
        """Si hay findings, debe haber recomendaciones."""
        user = _make_user(roles=["Global Administrator"], mfa_enabled=False)
        result = self.engine.evaluate(_make_norm(user))
        assert len(result.recommendations) > 0

    def test_high_risk_tiene_accion_inmediata(self):
        """Usuarios HIGH risk deben tener recomendación de acción inmediata."""
        user = _make_user(roles=["Global Administrator"], mfa_enabled=False)
        result = self.engine.evaluate(_make_norm(user))
        assert result.risk_level == RiskLevel.HIGH
        assert any("INMEDIATA" in r.upper() for r in result.recommendations)


class TestRiskEngineAWS:
    engine = RiskEngine()

    def test_aws_admin_policy_es_high(self):
        """Usuario AWS con AdministratorAccess → HIGH."""
        user = _make_user(
            provider=ProviderType.AWS,
            roles=["Administrators"],
            permissions=["AdministratorAccess", "IAMFullAccess"],
            mfa_enabled=False,
        )
        result = self.engine.evaluate(_make_norm(user))
        assert result.risk_level == RiskLevel.HIGH

    def test_aws_readonly_es_low(self):
        """Usuario AWS con solo permisos de lectura → LOW."""
        user = _make_user(
            provider=ProviderType.AWS,
            roles=["ReadOnly"],
            permissions=["AmazonS3ReadOnlyAccess"],
            mfa_enabled=True,
        )
        result = self.engine.evaluate(_make_norm(user))
        assert result.risk_level == RiskLevel.LOW

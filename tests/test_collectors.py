"""
Tests del Mock Collector — valida que el pipeline procesa datos correctamente.
"""
import pytest

from app.collectors.mock_collector import MockCollector
from app.models.user import AccountStatus, ProviderType


class TestMockCollector:

    @pytest.mark.asyncio
    async def test_azure_mock_retorna_usuarios(self):
        collector = MockCollector(provider=ProviderType.AZURE)
        users = await collector.get_users()
        assert len(users) > 0
        assert all(u.provider == ProviderType.AZURE for u in users)

    @pytest.mark.asyncio
    async def test_aws_mock_retorna_usuarios(self):
        collector = MockCollector(provider=ProviderType.AWS)
        users = await collector.get_users()
        assert len(users) > 0
        assert all(u.provider == ProviderType.AWS for u in users)

    @pytest.mark.asyncio
    async def test_google_mock_retorna_usuarios(self):
        collector = MockCollector(provider=ProviderType.GOOGLE)
        users = await collector.get_users()
        assert len(users) > 0
        assert all(u.provider == ProviderType.GOOGLE for u in users)

    @pytest.mark.asyncio
    async def test_usuarios_tienen_campos_obligatorios(self):
        """Todos los usuarios deben tener user_id, email y account_status."""
        collector = MockCollector(provider=ProviderType.AZURE)
        users = await collector.get_users()
        for user in users:
            assert user.user_id
            assert user.email
            assert isinstance(user.account_status, AccountStatus)

    @pytest.mark.asyncio
    async def test_existe_usuario_admin_en_azure(self):
        """El mock de Azure debe incluir al menos un admin para testear scoring."""
        collector = MockCollector(provider=ProviderType.AZURE)
        users = await collector.get_users()
        admins = [u for u in users if u.has_admin_role()]
        assert len(admins) > 0, "El mock de Azure debe tener al menos un usuario admin"

    @pytest.mark.asyncio
    async def test_existe_usuario_deshabilitado(self):
        """El mock debe incluir cuentas deshabilitadas para testear ese escenario."""
        collector = MockCollector(provider=ProviderType.AZURE)
        users = await collector.get_users()
        disabled = [u for u in users if u.account_status == AccountStatus.DISABLED]
        assert len(disabled) > 0

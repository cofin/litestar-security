"""Run persistent account contracts against both async SQL integrations."""

from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from os import getenv
from pathlib import Path
from secrets import token_hex

import pytest
from advanced_alchemy.config import SQLAlchemyAsyncConfig
from httpx import ASGITransport, AsyncClient
from litestar import Litestar
from litestar.config.csrf import CSRFConfig
from litestar.middleware.csrf import generate_csrf_token
from litestar.middleware.session.client_side import CookieBackendConfig
from sqlalchemy import insert
from sqlalchemy.orm import DeclarativeBase
from sqlspec.adapters.aiosqlite import AiosqliteConfig
from sqlspec.adapters.asyncpg import AsyncpgConfig

from litestar_security import SecurityConfig, SecurityPlugin
from litestar_security.accounts import (
    AESGCMSecretProtector,
    Argon2PasswordHasher,
    LocalAuth,
    LocalAuthSecrets,
    PurposeTokenCodec,
    RateLimitPolicy,
    RegistrationCommand,
    RegistrationStatus,
    SecretProtectorKey,
    SecurityEvent,
    SessionBindingConfig,
    TokenPurpose,
    VerificationStatus,
)
from litestar_security.accounts.advanced_alchemy import (
    AdvancedAlchemySecurityBackend,
    SQLAccountColumns,
    SQLAlchemySecurityAccountMixin,
)
from litestar_security.accounts.sqlspec import SQLSpecSecurityBackend
from litestar_security.context import CredentialRestrictions, ResourcePermission
from litestar_security.testing import (
    assert_local_account_store_conformance,
    assert_rate_limiter_conformance,
    assert_session_registry_conformance,
    assert_websocket_connect_token_store_conformance,
)
from litestar_security.websocket import WebSocketConnectAuthorization
from tests.conftest import FIXED_NOW


@pytest.fixture(params=["sqlspec-sqlite", "alchemy-sqlite", "sqlspec-postgres", "alchemy-postgres"])
async def sql_backends(request: pytest.FixtureRequest, tmp_path: Path):
    integration, dialect = request.param.split("-")
    dsn = getenv("LITESTAR_SECURITY_TEST_POSTGRES_DSN")
    if dialect == "postgres" and not dsn:
        pytest.skip("Set LITESTAR_SECURITY_TEST_POSTGRES_DSN for PostgreSQL conformance")
    sqlite_path = tmp_path / "security.sqlite3"
    prefix = f"test_{token_hex(6)}_"
    protector = AESGCMSecretProtector(active_key=SecretProtectorKey("test", b"k" * 32))
    backends = []
    if integration == "sqlspec":
        config = (
            AiosqliteConfig(connection_config={"database": sqlite_path})
            if dialect == "sqlite"
            else AsyncpgConfig(connection_config={"dsn": dsn})
        )
    else:
        url = (
            f"sqlite+aiosqlite:///{sqlite_path}"
            if dialect == "sqlite"
            else dsn.replace("postgresql://", "postgresql+asyncpg://", 1)
        )
        config = SQLAlchemyAsyncConfig(connection_string=url)

    async def make(suffix: str, clock: Callable[[], datetime] = lambda: FIXED_NOW, **options):
        adapter = SQLSpecSecurityBackend if integration == "sqlspec" else AdvancedAlchemySecurityBackend
        backend = adapter(
            config, table_prefix=f"{prefix}{suffix}_", notification_protector=protector, clock=clock, **options
        )
        await backend.create_schema()
        backends.append(backend)
        return backend

    try:
        yield make
    finally:
        for backend in backends:
            await backend.drop_schema(include_account=True)
        if integration == "sqlspec":
            await config.close_pool()
        else:
            await config.get_engine().dispose()


async def test_account_and_session_contracts(sql_backends) -> None:
    primary = await sql_backends("main")
    isolated = await sql_backends("isolated")
    adapters = iter([primary, isolated])
    await assert_local_account_store_conformance(lambda: next(adapters))

    sessions = iter([primary, isolated])
    await assert_session_registry_conformance(lambda: next(sessions))


async def test_connect_tokens_and_rate_limiter_contracts(sql_backends) -> None:
    backend = await sql_backends("tokens")
    await assert_websocket_connect_token_store_conformance(lambda: backend.websocket_connect_tokens)
    await assert_rate_limiter_conformance(
        lambda limit: backend.rate_limiter({"conformance.rate_limit": RateLimitPolicy(limit, timedelta(seconds=60))})
    )

    credential_expiry = FIXED_NOW + timedelta(hours=1)
    record = WebSocketConnectAuthorization(
        connect_token_id="aWlpaWlpaWlpaWlpaWlpaQ",  # noqa: S106 - lookup identifier
        digest=b"d" * 32,
        subject_id="alice",
        security_epoch=1,
        route_name="stream",
        origin="https://example.com",
        restrictions=CredentialRestrictions(
            scopes=frozenset({"read"}),
            roles=frozenset(),
            resources=frozenset({ResourcePermission("streams", frozenset({"read"}))}),
        ),
        policy_fingerprint="stream-policy",
        issued_at=FIXED_NOW,
        expires_at=FIXED_NOW + timedelta(seconds=30),
        credential_expires_at=credential_expiry,
    )
    await backend.websocket_connect_tokens.create(record)
    with pytest.raises(ValueError, match="duplicate"):
        await backend.websocket_connect_tokens.create(record)
    assert (
        await backend.websocket_connect_tokens.consume(
            connect_token_id=record.connect_token_id, digest=record.digest, now=FIXED_NOW
        )
        == record
    )


async def test_persistent_local_auth_login_and_logout(sql_backends) -> None:
    def now() -> datetime:
        return datetime.now(timezone.utc)

    backend = await sql_backends("auth", now)
    password = "long-password-for-database-test"  # noqa: S105
    hasher = Argon2PasswordHasher()
    password_hash = await hasher.hash(password)
    for name in ("alice", "bob"):
        result = await backend.register(
            RegistrationCommand(f"{name}@example.com", name.title()),
            password_hash,
            invitation_digest=None,
            verification=None,
            now=now(),
            event=SecurityEvent(f"test-registration-{name}", now(), "registration", "created"),
        )
        assert result.status is RegistrationStatus.CREATED
    local_auth = LocalAuth.session(
        accounts=backend,
        secrets=LocalAuthSecrets.session(purpose_token_pepper=b"p" * 32),
        binding=SessionBindingConfig(pepper=b"b" * 32),
        rate_limiter=backend.rate_limiter(),
        password_hasher=hasher,
    )
    csrf_secret = token_hex()
    app = Litestar(
        csrf_config=CSRFConfig(secret=csrf_secret),
        middleware=[CookieBackendConfig(secret=b"c" * 16, secure=True).middleware],
        openapi_config=None,
        plugins=[SecurityPlugin(SecurityConfig(local_auth=local_auth))],
    )
    # Keep the app and the database pool on the same event loop.
    async with AsyncClient(transport=ASGITransport(app), base_url="https://testserver") as client:
        token = generate_csrf_token(csrf_secret)
        client.cookies.set("csrftoken", token)
        headers = {"x-csrftoken": token}
        response = await client.post(
            "/auth/login", headers=headers, json={"identifier": "alice@example.com", "password": password}
        )
        assert response.status_code == 200, response.text
        account_id = response.json()["account_id"]
        assert len(await backend.list_for_account(account_id)) == 1
        response = await client.post(
            "/auth/login", headers=headers, json={"identifier": "bob@example.com", "password": password}
        )
        assert response.status_code == 200, response.text
        replacement_account = response.json()["account_id"]
        assert replacement_account != account_id
        assert not await backend.list_for_account(account_id)
        assert len(await backend.list_for_account(replacement_account)) == 1
        response = await client.post("/auth/logout", headers=headers)
        assert response.status_code == 200, response.text
        assert not await backend.list_for_account(replacement_account)


async def test_configured_user_projection_and_durable_outbox(sql_backends) -> None:
    columns = SQLAccountColumns(account_id="id", normalized_identifier="email", display_name="name", uuid_ids=True)
    backend = await sql_backends(
        "mapped", user_columns=columns, to_user=lambda row: (row["name"], "password_hash" in row)
    )
    destination = "alice@example.com"
    event = SecurityEvent("register-mapped-user", FIXED_NOW, "registration", "created")
    delivery = PurposeTokenCodec(b"p" * 32).issue(
        TokenPurpose.VERIFICATION,
        now=FIXED_NOW,
        lifetime=timedelta(minutes=5),
        template="email-verify",
        destination=destination,
    )
    result = await backend.register(
        RegistrationCommand(destination, "Alice"),
        "encoded-hash",
        invitation_digest=None,
        verification=delivery,
        now=FIXED_NOW,
        event=event,
    )
    assert result.account is not None
    account_id = result.account.account_id
    assert (await backend.find_for_login(destination)).user == ("Alice", False)
    assert await backend.get_by_id(account_id) == result.account
    await backend.issue_absent()
    assert await backend.pending_notifications() == ((delivery.issue.token_id, delivery.notification),)
    with pytest.raises(ValueError, match="Duplicate purpose-token identifier"):
        await backend.register(
            RegistrationCommand("second@example.com"),
            "encoded-hash",
            invitation_digest=None,
            verification=delivery,
            now=FIXED_NOW,
            event=event,
        )
    assert await backend.find_for_login("second@example.com") is None
    await backend.acknowledge_notification(delivery.issue.token_id)
    assert await backend.pending_notifications() == ()
    consumed = await backend.consume_and_verify(
        delivery.issue.token_id, delivery.issue.digest, now=FIXED_NOW, event=event
    )
    assert consumed.status is VerificationStatus.CONSUMED


@pytest.mark.parametrize("dialect", ["sqlite", "postgres"])
async def test_alchemy_mixin_defaults_project_as_booleans(dialect: str, tmp_path: Path) -> None:
    dsn = getenv("LITESTAR_SECURITY_TEST_POSTGRES_DSN")
    if dialect == "postgres" and not dsn:
        pytest.skip("Set LITESTAR_SECURITY_TEST_POSTGRES_DSN for PostgreSQL conformance")
    url = (
        f"sqlite+aiosqlite:///{tmp_path / 'mixin.sqlite3'}"
        if dialect == "sqlite"
        else dsn.replace("postgresql://", "postgresql+asyncpg://", 1)
    )
    config = SQLAlchemyAsyncConfig(connection_string=url)

    class Base(DeclarativeBase):
        pass

    class User(SQLAlchemySecurityAccountMixin, Base):
        __tablename__ = f"test_user_{token_hex(6)}"

    engine = config.get_engine()
    try:
        async with engine.begin() as connection:
            await connection.run_sync(Base.metadata.create_all)
            await connection.execute(insert(User).values(account_id="alice", normalized_identifier="alice@example.com"))
        backend = AdvancedAlchemySecurityBackend(config, user_table=User.__tablename__)
        account = await backend.get_by_id("alice")
        assert account is not None
        assert account.active is True
        assert account.verified is False
    finally:
        async with engine.begin() as connection:
            await connection.run_sync(Base.metadata.drop_all)
        await engine.dispose()

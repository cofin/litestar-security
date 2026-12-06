"""Run persistent account contracts against both async SQL integrations."""

from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from os import getenv
from pathlib import Path
from secrets import token_hex

import pytest
from advanced_alchemy.config import SQLAlchemyAsyncConfig, SQLAlchemySyncConfig
from httpx import ASGITransport, AsyncClient
from litestar import Litestar
from litestar.config.csrf import CSRFConfig
from litestar.exceptions import ImproperlyConfiguredException
from litestar.middleware.csrf import generate_csrf_token
from litestar.middleware.session.client_side import CookieBackendConfig
from sqlalchemy import event, insert
from sqlalchemy.orm import DeclarativeBase
from sqlspec.adapters.aiosqlite import AiosqliteConfig
from sqlspec.adapters.asyncpg import AsyncpgConfig
from sqlspec.adapters.sqlite import SqliteConfig

from litestar_security import SecurityConfig, SecurityPlugin
from litestar_security.accounts import (
    AESGCMSecretProtector,
    Argon2PasswordHasher,
    CreateSessionCommand,
    LocalAuth,
    LocalAuthSecrets,
    LoginMethod,
    PasswordChangeStatus,
    PurposeTokenCodec,
    RateLimitAttempt,
    RateLimitPolicy,
    RegistrationCommand,
    RegistrationStatus,
    RevokeLoginMethodStatus,
    SecretProtectorKey,
    SecurityEvent,
    SessionBindingConfig,
    TokenPurpose,
    VerificationStatus,
    advanced_alchemy,
    sqlspec,
)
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
        adapter = sqlspec.SecurityBackend if integration == "sqlspec" else advanced_alchemy.SecurityBackend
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
    """Exercise LocalAuth login, rebind, and logout on the same event loop as the DB pool."""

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
    assert sqlspec.AccountColumns is advanced_alchemy.AccountColumns
    columns = sqlspec.AccountColumns(account_id="id", normalized_identifier="email", display_name="name", uuid_ids=True)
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

    class User(advanced_alchemy.AccountMixin, Base):
        __tablename__ = f"test_user_{token_hex(6)}"

    engine = config.get_engine()
    try:
        async with engine.begin() as connection:
            await connection.run_sync(Base.metadata.create_all)
            await connection.execute(insert(User).values(account_id="alice", normalized_identifier="alice@example.com"))
        backend = advanced_alchemy.SecurityBackend(config, user_table=User.__tablename__)
        account = await backend.get_by_id("alice")
        assert account is not None
        assert account.active is True
        assert account.verified is False
    finally:
        async with engine.begin() as connection:
            await connection.run_sync(Base.metadata.drop_all)
        await engine.dispose()


async def test_uuid_ids_non_uuid_lookups_return_absent_outcomes(sql_backends) -> None:
    columns = sqlspec.AccountColumns(account_id="id", normalized_identifier="email", display_name="name", uuid_ids=True)
    backend = await sql_backends("uuid_absent", user_columns=columns)
    event_record = SecurityEvent("uuid-absent", FIXED_NOW, "account", "ok")

    assert await backend.get_by_id("not-a-uuid") is None
    assert await backend.current_epoch("not-a-uuid") is None
    assert await backend.get_password_state("not-a-uuid") is None
    assert await backend.compare_and_replace_password("not-a-uuid", "old", "new", event=event_record) is False
    assert (
        await backend.replace_password_and_bump_epoch("not-a-uuid", "new", expected_epoch=1, event=event_record)
    ).status is PasswordChangeStatus.NOT_FOUND
    assert await backend.list_methods("not-a-uuid") == ()
    assert (await backend.revoke_login_method("not-a-uuid", "m1", event=event_record)).status is (
        RevokeLoginMethodStatus.NOT_FOUND
    )
    assert await backend.list_for_account("not-a-uuid") == ()
    assert await backend.revoke_session_for_account("not-a-uuid", "s1", event=event_record) is False
    assert await backend.revoke_sessions_for_account("not-a-uuid", event=event_record) == 0
    assert await backend.revoke_other_sessions("not-a-uuid", "s1", event=event_record) == 0


async def test_sql_backend_lifecycle_methods_and_outbox_cleanup(sql_backends) -> None:
    current = [FIXED_NOW]
    columns = sqlspec.AccountColumns(account_id="id", normalized_identifier="email", display_name="name", uuid_ids=True)
    backend = await sql_backends("uuid_ops", clock=lambda: current[0], user_columns=columns)
    event_record = SecurityEvent("uuid-ops", FIXED_NOW, "account", "ok")

    registered = await backend.register(
        RegistrationCommand("uuid-user@example.com", "UUID User"),
        "encoded-hash",
        invitation_digest=None,
        verification=None,
        now=FIXED_NOW,
        event=event_record,
    )
    assert registered.account is not None
    account_id = registered.account.account_id

    method_one = LoginMethod("m1", "password", FIXED_NOW, "Password")
    method_two = LoginMethod("m2", "passkey", FIXED_NOW + timedelta(seconds=1), "Key")
    await backend.register_login_method(account_id, method_one, event=event_record)
    await backend.register_login_method(account_id, method_two, event=event_record)
    assert await backend.list_methods(account_id) == (method_one, method_two)
    assert (await backend.revoke_login_method(account_id, "m2", event=event_record)).status is (
        RevokeLoginMethodStatus.REVOKED
    )
    assert await backend.list_methods(account_id) == (method_one,)

    session_id = "c3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3M"
    binding_id = "sb_aWlpaWlpaWlpaWlpaWlpaQ"
    session = await backend.create(
        CreateSessionCommand(
            session_id=session_id,
            binding_id=binding_id,
            binding_digest=b"b" * 32,
            account_id=account_id,
            security_epoch=1,
            created_at=FIXED_NOW,
            authenticated_at=FIXED_NOW,
            expires_at=FIXED_NOW + timedelta(minutes=10),
        ),
        event=event_record,
    )
    touched = await backend.touch(session.session_id, now=FIXED_NOW + timedelta(minutes=2))
    assert touched is not None
    assert touched.last_seen_at == FIXED_NOW + timedelta(minutes=2)
    not_regressed = await backend.touch(session.session_id, now=FIXED_NOW + timedelta(minutes=1))
    assert not_regressed is not None
    assert not_regressed.last_seen_at == FIXED_NOW + timedelta(minutes=2)
    assert await backend.revoke_sessions_for_account(account_id, event=event_record) == 1
    assert await backend.list_for_account(account_id) == ()

    delivery = PurposeTokenCodec(b"p" * 32).issue(
        TokenPurpose.VERIFICATION,
        now=FIXED_NOW,
        lifetime=timedelta(minutes=5),
        template="verify",
        destination="uuid-user@example.com",
        maximum_attempts=1,
    )
    issue, notification = delivery.bind(account_id)
    await backend.issue(issue, notification, event=event_record)
    assert len(await backend.pending_notifications()) == 1
    burned = await backend.consume_and_verify(issue.token_id, b"x" * 32, now=FIXED_NOW, event=event_record)
    assert burned.status is VerificationStatus.INVALID
    assert await backend.pending_notifications() == ()

    limiter = backend.rate_limiter({"dual.op": RateLimitPolicy(limit=1, window=timedelta(seconds=60))})
    assert (await limiter.acquire(RateLimitAttempt("dual.op", client_key="c1", subject_digest="s1"))).allowed is True
    denied = await limiter.acquire(RateLimitAttempt("dual.op", client_key="c2", subject_digest="s1"))
    assert denied.allowed is False
    assert denied.retry_after is not None
    assert denied.retry_after >= 1

    expired_session_id = "ZWVlZWVlZWVlZWVlZWVlZWVlZWVlZWVlZWVlZWVlZWU"
    expired_binding_id = "sb_ampqampqampqampqampqag"
    await backend.create(
        CreateSessionCommand(
            session_id=expired_session_id,
            binding_id=expired_binding_id,
            binding_digest=b"e" * 32,
            account_id=account_id,
            security_epoch=1,
            created_at=FIXED_NOW,
            authenticated_at=FIXED_NOW,
            expires_at=FIXED_NOW + timedelta(seconds=30),
        ),
        event=event_record,
    )
    current[0] = FIXED_NOW + timedelta(minutes=5)
    assert await backend.touch(expired_session_id, now=current[0]) is None
    await backend.purge_expired()
    assert await backend.get(expired_session_id) is None


async def test_sql_backend_validation_and_sqlite_begin_listener(tmp_path: Path) -> None:
    sqlite_path = tmp_path / "listener.sqlite3"
    with pytest.raises(TypeError, match="asynchronous SQLite and PostgreSQL"):
        sqlspec.SecurityBackend(SqliteConfig(connection_config={"database": str(sqlite_path)}))  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="asynchronous SQLite and PostgreSQL"):
        advanced_alchemy.SecurityBackend(SQLAlchemySyncConfig(connection_string=f"sqlite:///{sqlite_path}"))  # type: ignore[arg-type]

    aa_config = SQLAlchemyAsyncConfig(connection_string=f"sqlite+aiosqlite:///{sqlite_path}")
    engine = aa_config.get_engine()

    @event.listens_for(engine.sync_engine, "begin")
    def _do_begin(conn) -> None:
        conn.exec_driver_sql("BEGIN")

    try:
        with pytest.raises(ValueError, match="Invalid security schema identifier"):
            advanced_alchemy.SecurityBackend(aa_config, table_prefix="a" * 45)
        with pytest.raises(ValueError, match="Invalid security schema identifier"):
            advanced_alchemy.SecurityBackend(aa_config, user_table="")

        backend = advanced_alchemy.SecurityBackend(
            aa_config,
            table_prefix="listener_",
            notification_protector=AESGCMSecretProtector(active_key=SecretProtectorKey("k", b"k" * 32)),
            clock=lambda: FIXED_NOW,
        )
        assert not any("listener_account" in stmt for stmt in backend.schema_statements(include_account=False))
        await backend.create_schema()
        with pytest.raises(ImproperlyConfiguredException, match="RateLimitPolicy"):
            backend.rate_limiter({"bad.op": "not-a-policy"})  # type: ignore[dict-item]
        await backend.issue_absent()
        assert await backend.pending_notifications() == ()
        await backend.drop_schema(include_account=False)
        await backend.drop_schema(include_account=True)
    finally:
        await engine.dispose()

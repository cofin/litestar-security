"""Shared rate-limit and WebSocket connect-token stores."""

from collections.abc import Callable, Mapping
from datetime import datetime
from hashlib import sha256
from hmac import compare_digest
from json import dumps, loads
from math import ceil
from typing import cast

from litestar.exceptions import ImproperlyConfiguredException

from litestar_security.accounts._internal import aware_utc_time, strict_text
from litestar_security.accounts._rate_limits import (
    DEFAULT_RATE_LIMIT_POLICIES,
    RateLimitAttempt,
    RateLimitDecision,
    RateLimitPolicy,
)
from litestar_security.accounts._sql.core import Connection, Row, date, first, timestamp
from litestar_security.accounts._sql.sessions import Sessions
from litestar_security.accounts._sql.storage import UserT
from litestar_security.context import CredentialRestrictions, ResourcePermission
from litestar_security.websocket import WebSocketConnectAuthorization

__all__ = ("Backend", "SQLConnectTokenStore", "SQLRateLimiter")


class SQLConnectTokenStore:
    """Persist one-time WebSocket handshake tokens across worker processes."""

    def __init__(self, connection: Connection, table: str, row_lock: str) -> None:
        self._connection = connection
        self._table = table
        self._row_lock = row_lock

    async def create(self, record: WebSocketConnectAuthorization) -> None:
        """Persist one new digest-only token record."""
        credential_expires = record.credential_expires_at
        table = self._table
        async with self._connection(write=True) as execute:
            inserted = await execute(
                f"""INSERT INTO {table} (
                    connect_token_id, digest, subject_id, security_epoch, route_name, origin, restrictions,
                    policy_fingerprint, issued_at, expires_at, credential_expires_at)
                    VALUES (:token_id, :digest, :subject_id, :epoch, :route_name, :origin, :restrictions,
                            :policy_fingerprint, :issued_at, :expires_at, :credential_expires_at)
                    ON CONFLICT (connect_token_id) DO NOTHING RETURNING connect_token_id""",  # noqa: S608 - validated identifier
                token_id=record.connect_token_id,
                digest=record.digest,
                subject_id=record.subject_id,
                epoch=record.security_epoch,
                route_name=record.route_name,
                origin=record.origin,
                restrictions=self._encode_restrictions(record.restrictions),
                policy_fingerprint=record.policy_fingerprint,
                issued_at=timestamp(record.issued_at),
                expires_at=timestamp(record.expires_at),
                credential_expires_at=None if credential_expires is None else timestamp(credential_expires),
            )
            if not inserted:
                message = "Cannot create a duplicate WebSocket connect token"
                raise ValueError(message)

    async def consume(
        self, *, connect_token_id: str, digest: bytes, now: datetime
    ) -> WebSocketConnectAuthorization | None:
        """Atomically consume a matching live token and remove expired records."""
        checked_at = aware_utc_time(now)
        table = self._table
        async with self._connection(write=True) as execute:
            row = first(
                await execute(
                    f"SELECT * FROM {table} WHERE connect_token_id = :token_id{self._row_lock}",  # noqa: S608 - validated identifier
                    token_id=connect_token_id,
                )
            )
            if row is None:
                return None
            expired = date(row, "expires_at") <= checked_at
            matched = compare_digest(cast("bytes", row["digest"]), digest)
            if expired or matched:
                await execute(f"DELETE FROM {table} WHERE connect_token_id = :token_id", token_id=connect_token_id)  # noqa: S608 - validated identifier
            return None if expired or not matched else self._connect_authorization(row)

    @staticmethod
    def _encode_restrictions(value: CredentialRestrictions) -> str:
        resources = None if value.resources is None else sorted((p.resource, sorted(p.scopes)) for p in value.resources)
        return dumps({
            "scopes": None if value.scopes is None else sorted(value.scopes),
            "roles": None if value.roles is None else sorted(value.roles),
            "capabilities": None if value.capabilities is None else sorted(value.capabilities),
            "tenant_ids": None if value.tenant_ids is None else sorted(value.tenant_ids),
            "resources": resources,
        })

    @staticmethod
    def _connect_authorization(row: Row) -> WebSocketConnectAuthorization:
        data = loads(str(row["restrictions"]))
        resources = data["resources"]
        restrictions = CredentialRestrictions(
            scopes=None if data["scopes"] is None else frozenset(data["scopes"]),
            roles=None if data["roles"] is None else frozenset(data["roles"]),
            capabilities=None if data["capabilities"] is None else frozenset(data["capabilities"]),
            tenant_ids=None if data["tenant_ids"] is None else frozenset(data["tenant_ids"]),
            resources=None
            if resources is None
            else frozenset(ResourcePermission(resource, frozenset(scopes)) for resource, scopes in resources),
        )
        credential_expires = row["credential_expires_at"]
        return WebSocketConnectAuthorization(
            connect_token_id=str(row["connect_token_id"]),
            digest=cast("bytes", row["digest"]),
            subject_id=str(row["subject_id"]),
            security_epoch=cast("int", row["security_epoch"]),
            route_name=str(row["route_name"]),
            origin=str(row["origin"]),
            restrictions=restrictions,
            policy_fingerprint=str(row["policy_fingerprint"]),
            issued_at=date(row, "issued_at"),
            expires_at=date(row, "expires_at"),
            credential_expires_at=None if credential_expires is None else date(row, "credential_expires_at"),
        )


class SQLRateLimiter:
    """Apply fixed-window counters with atomic SQL upserts."""

    def __init__(
        self, connection: Connection, table: str, clock: Callable[[], datetime], policies: Mapping[str, RateLimitPolicy]
    ) -> None:
        normalized = dict(policies)
        if any(not strict_text(name) or policy.__class__ is not RateLimitPolicy for name, policy in normalized.items()):
            message = "Rate limit policies must map operation names to RateLimitPolicy values"
            raise ImproperlyConfiguredException(detail=message)
        self._connection = connection
        self._table = table
        self._clock = clock
        self._policies = normalized

    async def acquire(self, request: RateLimitAttempt) -> RateLimitDecision:
        """Charge every present bucket in one durable transaction."""
        policy = self._policies.get(request.operation)
        if policy is None:
            return RateLimitDecision(allowed=True)
        keys = [("c", request.client_key), ("s", request.subject_digest)]
        if all(value is None for _, value in keys):
            return RateLimitDecision(allowed=True)
        elapsed = aware_utc_time(self._clock()).timestamp()
        window = int(policy.window.total_seconds())
        window_end = (int(elapsed // window) + 1) * window
        table = self._table
        allowed = True
        async with self._connection(write=True) as execute:
            for kind, value in keys:
                if value is None:
                    continue
                bucket = sha256(dumps([request.operation, window, kind, value]).encode()).hexdigest()
                used = (
                    await execute(
                        f"""INSERT INTO {table} (bucket, window_end, used) VALUES (:bucket, :window_end, :cost)
                        ON CONFLICT (bucket, window_end) DO UPDATE SET used =
                            CASE WHEN {table}.used > :limit THEN {table}.used ELSE {table}.used + :cost END
                        RETURNING used""",  # noqa: S608 - validated identifier
                        bucket=bucket,
                        window_end=window_end,
                        cost=request.cost,
                        limit=policy.limit,
                    )
                )[0]
                allowed = cast("int", used["used"]) <= policy.limit and allowed
        return (
            RateLimitDecision(allowed=True)
            if allowed
            else RateLimitDecision(allowed=False, retry_after=max(1, ceil(window_end - elapsed)))
        )


class Backend(Sessions[UserT]):
    """Combine account compliance with dedicated connect-token and limiter views."""

    @property
    def websocket_connect_tokens(self) -> SQLConnectTokenStore:
        """Build a connect-token store over this backend's pool and tables."""
        return SQLConnectTokenStore(self._connection, self._tables.connect_token, self._row_lock)

    def rate_limiter(self, policies: Mapping[str, RateLimitPolicy] = DEFAULT_RATE_LIMIT_POLICIES) -> SQLRateLimiter:
        """Build a distributed limiter over this backend's counter table."""
        return SQLRateLimiter(self._connection, self._tables.rate_limit, self._clock, policies)

    async def purge_expired(self) -> None:
        """Remove expired sessions, purpose tokens, deliveries, counters, and connect tokens."""
        now = self._clock()
        tables = self._tables
        async with self._connection(write=True) as execute:
            for table in (tables.session, tables.purpose_token, tables.notification, tables.connect_token):
                await execute(f"DELETE FROM {table} WHERE expires_at <= :now", now=timestamp(now))  # noqa: S608 - validated identifier
            await execute(f"DELETE FROM {tables.rate_limit} WHERE window_end <= :now", now=int(now.timestamp()))  # noqa: S608 - validated identifier

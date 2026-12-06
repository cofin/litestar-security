"""Transaction and outbox contracts shared by the SQL account adapters."""

from abc import ABC, abstractmethod
from collections.abc import Callable, Mapping
from contextlib import AbstractAsyncContextManager
from datetime import datetime
from json import dumps, loads
from typing import Generic, TypeVar, cast
from uuid import UUID, uuid4

from litestar_security.accounts._internal import utc_now
from litestar_security.accounts._mfa import ProtectedSecret, SecretProtector
from litestar_security.accounts._purpose_tokens import NotificationCommand, TokenIssue
from litestar_security.accounts._records import SecurityEvent
from litestar_security.accounts._sql.core import (
    AccountColumns,
    Dialect,
    Execute,
    Tables,
    date,
    identifier,
    schema,
    timestamp,
)

__all__ = ("Storage",)


UserT = TypeVar("UserT")


class Storage(ABC, Generic[UserT]):
    """Define the shared SQL schema, connection lifecycle, and durable outbox."""

    def __init__(  # noqa: PLR0913 - explicit integration options
        self,
        dialect: Dialect,
        *,
        table_prefix: str = "litestar_security_",
        user_table: str | None = None,
        session_table: str | None = None,
        user_columns: AccountColumns | None = None,
        to_user: Callable[[Mapping[str, object]], UserT | None] | None = None,
        notification_protector: SecretProtector | None = None,
        clock: Callable[[], datetime] = utc_now,
    ) -> None:
        self._dialect: Dialect = dialect
        self._tables = Tables.resolve(table_prefix, user_table, session_table)
        self._columns = user_columns or AccountColumns()
        self._to_user = to_user
        self._protector = notification_protector
        self._clock = clock
        self._row_lock = " FOR UPDATE" if dialect == "postgresql" else ""

    @abstractmethod
    def _connection(self, *, write: bool = False) -> AbstractAsyncContextManager[Execute]:
        """Lease a connection with a transaction for all writes."""

    def schema_statements(self, *, include_account: bool = True) -> tuple[str, ...]:
        """Return DDL for the configured dialect and table names."""
        return schema(self._tables, self._columns, self._dialect, include_account=include_account)

    async def create_schema(self, *, include_account: bool = True) -> None:
        """Create missing security tables. Pass False for an app-owned account table."""
        async with self._connection(write=True) as execute:
            for statement in self.schema_statements(include_account=include_account):
                await execute(statement)

    async def drop_schema(self, *, include_account: bool = False) -> None:
        """Drop adapter-owned tables, including the account table if requested."""
        tables = self._tables.names if include_account else self._tables.names[1:]
        async with self._connection(write=True) as execute:
            for table in reversed(tables):
                await execute(f"DROP TABLE IF EXISTS {table}")

    def _column(self, name: str) -> str:
        return identifier(str(getattr(self._columns, name)))

    def _try_account_parameter(self, account_id: str) -> str | UUID | None:
        if not self._columns.uuid_ids:
            return account_id
        try:
            value = UUID(account_id)
        except ValueError:
            return None
        return value if self._dialect == "postgresql" else value.hex

    def _account_parameter(self, account_id: str) -> str | UUID:
        if not self._columns.uuid_ids:
            return account_id
        value = UUID(account_id)
        return value if self._dialect == "postgresql" else value.hex

    def _account_id(self, value: object) -> str:
        return str(UUID(str(value))) if self._columns.uuid_ids else str(value)

    async def _event(self, execute: Execute, event: SecurityEvent) -> None:
        payload = dumps({
            "operation": event.operation,
            "outcome": event.outcome,
            "account_id": event.account_id,
            "principal_id": event.principal_id,
            "mechanism": event.mechanism,
            "session_id": event.session_id,
            "family_id": event.family_id,
            "correlation": dict(event.correlation),
        })
        await execute(
            f"""INSERT INTO {self._tables.audit} (row_id, event_id, occurred_at, payload)
                VALUES (:row_id, :event_id, :at, :payload)""",  # noqa: S608 - identifiers are validated
            row_id=str(uuid4()),
            event_id=event.event_id,
            at=timestamp(event.occurred_at),
            payload=payload,
        )

    def _notification_aad(self, token_id: str, expires: datetime) -> bytes:
        return dumps([
            "litestar-security/sql-notification/v1",
            self._tables.notification,
            token_id,
            timestamp(expires),
        ]).encode()

    async def _issue(
        self, execute: Execute, issue: TokenIssue, notification: NotificationCommand, event: SecurityEvent
    ) -> None:
        protector = self._protector
        if protector is None:
            message = "A notification protector is required for SQL purpose-token delivery"
            raise ValueError(message)
        payload = dumps({
            "template": notification.template,
            "destination": notification.destination,
            "token": notification.token,
            "return_url": notification.return_url,
        }).encode()
        protected = await protector.protect(
            payload, associated_data=self._notification_aad(issue.token_id, notification.expires_at)
        )
        inserted = await execute(
            f"""INSERT INTO {self._tables.purpose_token}
                (token_id, digest, purpose, account_id, expires_at, maximum_attempts, issued_security_epoch)
                VALUES (:token_id, :digest, :purpose, :account_id, :expires_at, :maximum_attempts, :epoch)
                ON CONFLICT (token_id) DO NOTHING RETURNING token_id""",  # noqa: S608 - validated identifier
            token_id=issue.token_id,
            digest=issue.digest,
            purpose=issue.purpose.value,
            account_id=issue.account_id,
            expires_at=timestamp(issue.expires_at),
            maximum_attempts=issue.maximum_attempts,
            epoch=issue.issued_security_epoch,
        )
        if not inserted:
            message = "Duplicate purpose-token identifier"
            raise ValueError(message)
        await execute(
            f"""INSERT INTO {self._tables.notification} (token_id, expires_at, key_version, ciphertext)
                VALUES (:token_id, :expires_at, :key_version, :ciphertext)""",  # noqa: S608 - validated identifier
            token_id=issue.token_id,
            expires_at=timestamp(notification.expires_at),
            key_version=protected.key_version,
            ciphertext=protected.ciphertext,
        )
        await self._event(execute, event)

    async def pending_notifications(self, *, limit: int = 100) -> tuple[tuple[str, NotificationCommand], ...]:
        """Read a batch of unexpired deliveries for an application outbox worker."""
        if limit < 1:
            message = "Notification batch size must be positive"
            raise ValueError(message)
        protector = self._protector
        if protector is None:
            message = "A notification protector is required to read the SQL outbox"
            raise ValueError(message)
        async with self._connection() as execute:
            rows = await execute(
                f"""SELECT token_id, expires_at, ciphertext, key_version FROM {self._tables.notification}
                    WHERE expires_at > :now ORDER BY expires_at, token_id LIMIT :limit""",  # noqa: S608 - validated identifier
                now=timestamp(self._clock()),
                limit=limit,
            )
        notifications: list[tuple[str, NotificationCommand]] = []
        for row in rows:
            token_id = str(row["token_id"])
            expires = date(row, "expires_at")
            envelope = ProtectedSecret(cast("bytes", row["ciphertext"]), str(row["key_version"]))
            raw = await protector.unprotect(envelope, associated_data=self._notification_aad(token_id, expires))
            notifications.append((token_id, NotificationCommand(expires_at=expires, **loads(raw))))
        return tuple(notifications)

    async def acknowledge_notification(self, token_id: str) -> None:
        """Remove a successfully delivered outbox entry."""
        async with self._connection(write=True) as execute:
            await execute(
                f"DELETE FROM {self._tables.notification} WHERE token_id = :token_id",  # noqa: S608 - validated identifier
                token_id=token_id,
            )

"""Shared SQL types, identifier checks, and schema statements."""

from collections.abc import Mapping
from contextlib import AbstractAsyncContextManager
from dataclasses import dataclass, fields
from datetime import datetime
from re import fullmatch
from typing import Literal, Protocol
from uuid import UUID

from litestar_security.accounts._internal import aware_utc_time

__all__ = (
    "AccountColumns",
    "Connection",
    "Execute",
    "Tables",
    "boolean",
    "date",
    "first",
    "identifier",
    "schema",
    "timestamp",
)


Dialect = Literal["postgresql", "sqlite"]
Row = dict[str, object]
SQLValue = str | int | bytes | bool | UUID | None


class Execute(Protocol):
    """Run one SQL statement with bound values and return its result rows."""

    async def __call__(self, statement: str, **parameters: SQLValue) -> list[Row]: ...


class Connection(Protocol):
    """Lease a SQL connection and optionally open a write transaction."""

    def __call__(self, *, write: bool = False) -> AbstractAsyncContextManager[Execute]: ...


def identifier(name: str) -> str:
    """Quote one validated SQL table, index or column identifier."""
    if fullmatch(r"[A-Za-z_][A-Za-z_0-9]{0,62}", name) is None:
        message = f"Invalid security schema identifier {name!r}"
        raise ValueError(message)
    return f'"{name}"'


def timestamp(value: datetime) -> str:
    """Return a portable UTC value that sorts at microsecond precision."""
    return aware_utc_time(value).isoformat(timespec="microseconds")


def date(row: Mapping[str, object], key: str) -> datetime:
    """Decode a timestamp stored by this adapter."""
    return datetime.fromisoformat(str(row[key]))


def first(rows: list[Row]) -> Row | None:
    """Read the first row of a unique-key lookup or mutation."""
    return rows[0] if rows else None


def boolean(value: object) -> bool:
    """Decode a native PostgreSQL boolean or a SQLite integer boolean."""
    if isinstance(value, bool):
        return value
    if type(value) is int and value in (0, 1):
        return bool(value)
    message = "Invalid SQL boolean value"
    raise ValueError(message)


@dataclass(frozen=True, slots=True)
class AccountColumns:
    """Names of the security columns on an app-owned account table."""

    account_id: str = "account_id"
    normalized_identifier: str = "normalized_identifier"
    display_name: str = "display_name"
    active: str = "active"
    verified: str = "verified"
    security_epoch: str = "security_epoch"
    password_hash: str = "password_hash"  # noqa: S105 - column name
    uuid_ids: bool = False

    def __post_init__(self) -> None:
        """Validate all configured SQL column names."""
        names = [getattr(self, field.name) for field in fields(self) if field.name != "uuid_ids"]
        for name in names:
            identifier(name)
        if len({name.lower() for name in names}) != len(names):
            message = "Security account columns must have distinct names"
            raise ValueError(message)


_INDEX_SUFFIXES = (
    "session_owner_idx",
    "purpose_digest_idx",
    "notification_expiry_idx",
    "rate_limit_expiry_idx",
    "connect_token_expiry_idx",
)


@dataclass(frozen=True, slots=True)
class Tables:
    """Resolved names shared by the two optional integrations."""

    prefix: str
    account: str
    session: str
    login_method: str
    purpose_token: str
    notification: str
    audit: str
    rate_limit: str
    connect_token: str

    @classmethod
    def resolve(cls, prefix: str, account: str | None, session: str | None) -> "Tables":
        """Build and validate the complete SQL namespace."""
        for suffix in _INDEX_SUFFIXES:
            identifier(f"{prefix}{suffix}")
        tables = cls(
            prefix=prefix,
            account=identifier(account if account is not None else f"{prefix}account"),
            session=identifier(session if session is not None else f"{prefix}session"),
            login_method=identifier(f"{prefix}login_method"),
            purpose_token=identifier(f"{prefix}purpose_token"),
            notification=identifier(f"{prefix}notification"),
            audit=identifier(f"{prefix}audit"),
            rate_limit=identifier(f"{prefix}rate_limit"),
            connect_token=identifier(f"{prefix}connect_token"),
        )
        names = tables.names
        if len({name.lower() for name in names}) != len(names):
            message = "Security tables must have distinct names"
            raise ValueError(message)
        return tables

    @property
    def names(self) -> tuple[str, ...]:
        return (
            self.account,
            self.session,
            self.login_method,
            self.purpose_token,
            self.notification,
            self.audit,
            self.rate_limit,
            self.connect_token,
        )


def _index(prefix: str, suffix: str, table: str, columns: str) -> str:
    return f"CREATE INDEX IF NOT EXISTS {identifier(prefix + suffix)} ON {table} ({columns})"


def schema(tables: Tables, columns: AccountColumns, dialect: Dialect, *, include_account: bool) -> tuple[str, ...]:
    """Render the migrations shared by the two integrations."""
    account_id = "UUID" if columns.uuid_ids and dialect == "postgresql" else "TEXT"
    blob = "BYTEA" if dialect == "postgresql" else "BLOB"
    account_columns = (
        f"{identifier(columns.account_id)} {account_id} PRIMARY KEY,"
        f"{identifier(columns.normalized_identifier)} TEXT NOT NULL UNIQUE,"
        f"{identifier(columns.display_name)} TEXT,"
        f"{identifier(columns.active)} BOOLEAN NOT NULL,"
        f"{identifier(columns.verified)} BOOLEAN NOT NULL,"
        f"{identifier(columns.security_epoch)} BIGINT NOT NULL CHECK ({identifier(columns.security_epoch)} >= 0),"
        f"{identifier(columns.password_hash)} TEXT"
    )
    account = (f"CREATE TABLE IF NOT EXISTS {tables.account} ({account_columns})",) if include_account else ()
    return (
        *account,
        f"""CREATE TABLE IF NOT EXISTS {tables.session} (
            session_id TEXT PRIMARY KEY, binding_id TEXT NOT NULL, binding_digest {blob} NOT NULL,
            account_id {account_id} NOT NULL, security_epoch BIGINT NOT NULL, created_at TEXT NOT NULL,
            authenticated_at TEXT NOT NULL, last_seen_at TEXT NOT NULL, expires_at TEXT NOT NULL,
            display_metadata TEXT NOT NULL
        )""",
        _index(tables.prefix, "session_owner_idx", tables.session, "account_id, expires_at"),
        f"""CREATE TABLE IF NOT EXISTS {tables.login_method} (
            account_id {account_id} NOT NULL, method_id TEXT NOT NULL, kind TEXT NOT NULL,
            created_at TEXT NOT NULL, display_name TEXT, PRIMARY KEY (account_id, method_id)
        )""",
        f"""CREATE TABLE IF NOT EXISTS {tables.purpose_token} (
            token_id TEXT PRIMARY KEY, digest {blob} NOT NULL, purpose TEXT NOT NULL, account_id TEXT NOT NULL,
            expires_at TEXT NOT NULL, maximum_attempts INTEGER NOT NULL, issued_security_epoch BIGINT,
            attempts INTEGER NOT NULL DEFAULT 0, used BOOLEAN NOT NULL DEFAULT FALSE
        )""",
        _index(tables.prefix, "purpose_digest_idx", tables.purpose_token, "purpose, digest"),
        f"""CREATE TABLE IF NOT EXISTS {tables.notification} (
            token_id TEXT PRIMARY KEY, expires_at TEXT NOT NULL, key_version TEXT NOT NULL, ciphertext {blob} NOT NULL
        )""",
        _index(tables.prefix, "notification_expiry_idx", tables.notification, "expires_at"),
        f"""CREATE TABLE IF NOT EXISTS {tables.audit} (
            row_id TEXT PRIMARY KEY, event_id TEXT NOT NULL, occurred_at TEXT NOT NULL, payload TEXT NOT NULL
        )""",
        f"""CREATE TABLE IF NOT EXISTS {tables.rate_limit} (
            bucket TEXT NOT NULL, window_end BIGINT NOT NULL, used BIGINT NOT NULL,
            PRIMARY KEY (bucket, window_end)
        )""",
        _index(tables.prefix, "rate_limit_expiry_idx", tables.rate_limit, "window_end"),
        f"""CREATE TABLE IF NOT EXISTS {tables.connect_token} (
            connect_token_id TEXT PRIMARY KEY, digest {blob} NOT NULL, subject_id TEXT NOT NULL,
            security_epoch BIGINT NOT NULL, route_name TEXT NOT NULL, origin TEXT NOT NULL,
            restrictions TEXT NOT NULL, policy_fingerprint TEXT NOT NULL, issued_at TEXT NOT NULL,
            expires_at TEXT NOT NULL, credential_expires_at TEXT
        )""",
        _index(tables.prefix, "connect_token_expiry_idx", tables.connect_token, "expires_at"),
    )

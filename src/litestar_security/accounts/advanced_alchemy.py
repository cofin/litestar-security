"""Optional Advanced Alchemy persistence for local authentication."""

from collections.abc import AsyncGenerator, Callable, Mapping
from contextlib import asynccontextmanager
from datetime import datetime
from typing import cast

from advanced_alchemy.config import SQLAlchemyAsyncConfig
from anyio import CancelScope
from sqlalchemy import BigInteger, Text, false, text, true
from sqlalchemy.orm import Mapped, mapped_column

from litestar_security.accounts._internal import utc_now
from litestar_security.accounts._mfa import SecretProtector
from litestar_security.accounts._sql.backend import Backend
from litestar_security.accounts._sql.core import AccountColumns, Execute, Row, SQLValue
from litestar_security.accounts._sql.storage import UserT

__all__ = ("AccountColumns", "AccountMixin", "SecurityBackend")


class AccountMixin:
    """Provide the default security columns on an app-owned mapped user model."""

    account_id: Mapped[str] = mapped_column(Text, primary_key=True)
    normalized_identifier: Mapped[str] = mapped_column(Text, unique=True)
    display_name: Mapped[str | None] = mapped_column(Text)
    active: Mapped[bool] = mapped_column(server_default=true())
    verified: Mapped[bool] = mapped_column(server_default=false())
    security_epoch: Mapped[int] = mapped_column(BigInteger, server_default="1")
    password_hash: Mapped[str | None] = mapped_column(Text)


class SecurityBackend(Backend[UserT]):
    """Persist local auth using an application-owned Advanced Alchemy config."""

    def __init__(  # noqa: PLR0913 - explicit SQL backend configuration
        self,
        config: SQLAlchemyAsyncConfig,
        *,
        table_prefix: str = "litestar_security_",
        user_table: str | None = None,
        session_table: str | None = None,
        user_columns: AccountColumns | None = None,
        to_user: Callable[[Mapping[str, object]], UserT | None] | None = None,
        notification_protector: SecretProtector | None = None,
        clock: Callable[[], datetime] = utc_now,
    ) -> None:
        """Select the async engine dialect and a security table layout."""
        if not isinstance(cast("object", config), SQLAlchemyAsyncConfig):
            message = "The Advanced Alchemy security backend supports asynchronous SQLite and PostgreSQL engines"
            raise TypeError(message)
        self._engine = config.get_engine()
        dialect = self._engine.dialect.name
        if dialect not in ("sqlite", "postgresql"):
            message = "The Advanced Alchemy security backend supports asynchronous SQLite and PostgreSQL engines"
            raise ValueError(message)
        super().__init__(
            "sqlite" if dialect == "sqlite" else "postgresql",
            table_prefix=table_prefix,
            user_table=user_table,
            session_table=session_table,
            user_columns=user_columns,
            to_user=to_user,
            notification_protector=notification_protector,
            clock=clock,
        )

    @asynccontextmanager
    async def _connection(self, *, write: bool = False) -> AsyncGenerator[Execute]:
        async with self._engine.connect() as connection:

            async def execute(statement: str, **parameters: SQLValue) -> list[Row]:
                result = await connection.execute(text(statement), parameters)
                return [dict(row) for row in result.mappings()] if result.returns_rows else []

            if not write:
                yield execute
                return
            await connection.begin()
            if self._dialect == "sqlite":
                raw = await connection.get_raw_connection()
                if not getattr(raw.driver_connection, "in_transaction", False):
                    await connection.exec_driver_sql("BEGIN IMMEDIATE")
            try:
                yield execute
                await connection.commit()
            except BaseException:
                with CancelScope(shield=True):
                    await connection.rollback()
                raise

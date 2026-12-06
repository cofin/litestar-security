"""Optional SQLSpec persistence for local authentication."""

from collections.abc import AsyncGenerator, Callable, Mapping
from contextlib import asynccontextmanager
from datetime import datetime
from typing import TYPE_CHECKING, Any, cast

from anyio import CancelScope
from sqlspec.config import AsyncDatabaseConfig

from litestar_security.accounts._internal import utc_now
from litestar_security.accounts._mfa import SecretProtector
from litestar_security.accounts._sql.backend import Backend
from litestar_security.accounts._sql.core import AccountColumns, Execute, Row, SQLValue
from litestar_security.accounts._sql.storage import UserT

if TYPE_CHECKING:
    from sqlspec.adapters.aiosqlite import AiosqliteDriver
    from sqlspec.driver import AsyncDriverAdapterBase

__all__ = ("AccountColumns", "SecurityBackend")


class SecurityBackend(Backend[UserT]):
    """Persist local auth using an application-owned SQLSpec async config."""

    def __init__(  # noqa: PLR0913 - explicit SQL backend configuration
        self,
        config: AsyncDatabaseConfig[Any, Any, Any],
        *,
        table_prefix: str = "litestar_security_",
        user_table: str | None = None,
        session_table: str | None = None,
        user_columns: AccountColumns | None = None,
        to_user: Callable[[Mapping[str, object]], UserT | None] | None = None,
        notification_protector: SecretProtector | None = None,
        clock: Callable[[], datetime] = utc_now,
    ) -> None:
        """Select a SQLite or PostgreSQL SQLSpec driver and a security table layout."""
        if not isinstance(cast("object", config), AsyncDatabaseConfig):
            message = "The SQLSpec security backend supports asynchronous SQLite and PostgreSQL configs"
            raise TypeError(message)
        name = getattr(config.driver_type, "dialect", None)
        if name not in ("sqlite", "postgres", "postgresql"):
            message = "The SQLSpec security backend supports asynchronous SQLite and PostgreSQL configs"
            raise ValueError(message)
        self._config = config
        super().__init__(
            "sqlite" if name == "sqlite" else "postgresql",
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
        async with self._config.provide_session() as session:
            driver = cast("AsyncDriverAdapterBase", session)

            async def execute(statement: str, **parameters: SQLValue) -> list[Row]:
                result = await driver.execute(statement, parameters)
                return result.all()

            if not write:
                yield execute
                return
            if self._dialect == "sqlite":
                await cast("AiosqliteDriver", driver).begin("IMMEDIATE")
            else:
                await driver.begin()
            try:
                yield execute
                await driver.commit()
            except BaseException:
                with CancelScope(shield=True):
                    await driver.rollback()
                raise

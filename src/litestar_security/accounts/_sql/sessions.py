"""Persistent, account-scoped native session registry."""

from datetime import datetime
from json import dumps, loads
from typing import cast

from litestar_security.accounts._records import SecurityEvent
from litestar_security.accounts._sessions import CreateSessionCommand, UserAuthSession
from litestar_security.accounts._sql.accounts import Accounts
from litestar_security.accounts._sql.core import Execute, Row, date, first, timestamp
from litestar_security.accounts._sql.storage import UserT

__all__ = ("Sessions",)


class Sessions(Accounts[UserT]):
    """Store authenticated native sessions and coordinate account revocations."""

    def _session(self, row: Row) -> UserAuthSession:
        return UserAuthSession(
            session_id=str(row["session_id"]),
            binding_id=str(row["binding_id"]),
            binding_digest=cast("bytes", row["binding_digest"]),
            account_id=self._account_id(row["account_id"]),
            security_epoch=cast("int", row["security_epoch"]),
            created_at=date(row, "created_at"),
            authenticated_at=date(row, "authenticated_at"),
            last_seen_at=date(row, "last_seen_at"),
            expires_at=date(row, "expires_at"),
            display_metadata=loads(str(row["display_metadata"])),
        )

    async def _create_session(
        self, execute: Execute, command: CreateSessionCommand, event: SecurityEvent
    ) -> UserAuthSession:
        record = UserAuthSession(
            session_id=command.session_id,
            binding_id=command.binding_id,
            binding_digest=command.binding_digest,
            account_id=command.account_id,
            security_epoch=command.security_epoch,
            created_at=command.created_at,
            authenticated_at=command.authenticated_at,
            last_seen_at=command.created_at,
            expires_at=command.expires_at,
            display_metadata=command.display_metadata,
        )
        inserted = await execute(
            f"""INSERT INTO {self._tables.session}
                (session_id, binding_id, binding_digest, account_id, security_epoch, created_at,
                 authenticated_at, last_seen_at, expires_at, display_metadata)
                VALUES (:session_id, :binding_id, :binding_digest, :account_id, :epoch, :created_at,
                        :authenticated_at, :last_seen_at, :expires_at, :metadata)
                ON CONFLICT (session_id) DO NOTHING RETURNING session_id""",  # noqa: S608 - validated identifier
            session_id=record.session_id,
            binding_id=record.binding_id,
            binding_digest=record.binding_digest,
            account_id=self._account_parameter(record.account_id),
            epoch=record.security_epoch,
            created_at=timestamp(record.created_at),
            authenticated_at=timestamp(record.authenticated_at),
            last_seen_at=timestamp(record.last_seen_at),
            expires_at=timestamp(record.expires_at),
            metadata=dumps(dict(record.display_metadata)),
        )
        if not inserted:
            message = "Duplicate session identifier"
            raise ValueError(message)
        await self._event(execute, event)
        return record

    async def create(self, command: CreateSessionCommand, *, event: SecurityEvent) -> UserAuthSession:
        """Create one session and its event atomically."""
        self._account_parameter(command.account_id)
        async with self._connection(write=True) as execute:
            await self._account_row(execute, command.account_id, lock=True)
            return await self._create_session(execute, command, event)

    async def get(self, session_id: str) -> UserAuthSession | None:
        """Resolve an unexpired session."""
        async with self._connection() as execute:
            row = first(
                await execute(
                    f"SELECT * FROM {self._tables.session} WHERE session_id = :session_id AND expires_at > :now",  # noqa: S608 - validated identifier
                    session_id=session_id,
                    now=timestamp(self._clock()),
                )
            )
            return None if row is None else self._session(row)

    async def list_for_account(self, account_id: str) -> tuple[UserAuthSession, ...]:
        """List current sessions for one account."""
        parameter = self._try_account_parameter(account_id)
        if parameter is None:
            return ()
        async with self._connection() as execute:
            rows = await execute(
                f"""SELECT * FROM {self._tables.session} WHERE account_id = :account_id AND expires_at > :now
                    ORDER BY created_at, session_id""",  # noqa: S608 - validated identifier
                account_id=parameter,
                now=timestamp(self._clock()),
            )
            return tuple(self._session(row) for row in rows)

    async def touch(self, session_id: str, *, now: datetime) -> UserAuthSession | None:
        """Update the last observation without moving it backwards."""
        async with self._connection(write=True) as execute:
            row = first(
                await execute(
                    f"""UPDATE {self._tables.session}
                    SET last_seen_at = CASE WHEN last_seen_at < :seen THEN :seen ELSE last_seen_at END
                    WHERE session_id = :session_id AND expires_at > :now RETURNING *""",  # noqa: S608 - validated identifier
                    session_id=session_id,
                    seen=timestamp(now),
                    now=timestamp(max(now, self._clock())),
                )
            )
            return None if row is None else self._session(row)

    async def revoke_session_for_account(self, account_id: str, session_id: str, *, event: SecurityEvent) -> bool:
        """Revoke an active session only when owned by the account."""
        return bool(await self._revoke_sessions(account_id, event, only=session_id))

    async def revoke_sessions_for_account(self, account_id: str, *, event: SecurityEvent) -> int:
        """Revoke every active session for the account."""
        return await self._revoke_sessions(account_id, event)

    async def revoke_other_sessions(self, account_id: str, session_id: str, *, event: SecurityEvent) -> int:
        """Revoke active sessions while retaining the current session."""
        return await self._revoke_sessions(account_id, event, except_id=session_id)

    async def _revoke_sessions(
        self, account_id: str, event: SecurityEvent, *, only: str | None = None, except_id: str | None = None
    ) -> int:
        parameter = self._try_account_parameter(account_id)
        if parameter is None:
            return 0
        parameters: dict[str, str] = {}
        clause = ""
        if only is not None:
            clause = "AND session_id = :only"
            parameters["only"] = only
        if except_id is not None:
            clause = "AND session_id <> :except_id"
            parameters["except_id"] = except_id
        async with self._connection(write=True) as execute:
            await self._account_row(execute, account_id, lock=True)
            rows = await execute(
                f"""DELETE FROM {self._tables.session} WHERE account_id = :account_id AND expires_at > :now
                    {clause} RETURNING session_id""",  # noqa: S608 - validated identifier and fixed clauses
                account_id=parameter,
                now=timestamp(self._clock()),
                **parameters,
            )
            if rows:
                await self._event(execute, event)
            return len(rows)

    async def rebind(
        self, prior_session_id: str, command: CreateSessionCommand, *, event: SecurityEvent
    ) -> UserAuthSession | None:
        """Replace a prior browser session with a newly authenticated session."""
        self._account_parameter(command.account_id)
        async with self._connection(write=True) as execute:
            await self._account_row(execute, command.account_id, lock=True)
            row = first(
                await execute(
                    f"DELETE FROM {self._tables.session} WHERE session_id = :session_id RETURNING session_id",  # noqa: S608 - validated identifier
                    session_id=prior_session_id,
                )
            )
            if row is None:
                return None
            if prior_session_id == command.session_id:
                message = "Session rebind must use a new identifier"
                raise ValueError(message)
            return await self._create_session(execute, command, event)

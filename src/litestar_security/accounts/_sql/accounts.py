"""Atomic SQL account, login-method, and purpose-token storage."""

from contextlib import suppress
from datetime import datetime, timedelta
from hmac import compare_digest
from secrets import token_bytes
from typing import Literal, cast
from uuid import uuid4

from litestar_security.accounts._internal import MAXIMUM_SECURITY_EPOCH, aware_utc_time
from litestar_security.accounts._purpose_tokens import (
    NotificationCommand,
    PurposeTokenCodec,
    PurposeTokenDelivery,
    RegistrationCommand,
    TokenIssue,
)
from litestar_security.accounts._records import (
    LocalAccountState,
    LoginMethod,
    PasswordChangeOutcome,
    PasswordChangeStatus,
    PasswordCredentialState,
    PasswordResetOutcome,
    PasswordResetStatus,
    RegistrationOutcome,
    RegistrationStatus,
    RevokeLoginMethodOutcome,
    RevokeLoginMethodStatus,
    SecurityEvent,
    TokenPurpose,
    VerificationOutcome,
    VerificationStatus,
)
from litestar_security.accounts._sql.core import Execute, Row, boolean, date, first, timestamp
from litestar_security.accounts._sql.storage import Storage, UserT

__all__ = ("Accounts",)


TokenFailure = Literal["invalid", "expired", "used"]


class _RollbackProbeError(Exception):
    """Exit a timing probe without committing records."""


class Accounts(Storage[UserT]):
    """Implement the SQL-backed local account capabilities."""

    def _account(self, row: Row) -> LocalAccountState[UserT]:
        columns = self._columns
        to_user = self._to_user
        return LocalAccountState(
            account_id=self._account_id(row[columns.account_id]),
            normalized_identifier=cast("str", row[columns.normalized_identifier]),
            display_name=cast("str | None", row[columns.display_name]),
            active=boolean(row[columns.active]),
            verified=boolean(row[columns.verified]),
            security_epoch=cast("int", row[columns.security_epoch]),
            user=None if to_user is None else to_user({k: v for k, v in row.items() if k != columns.password_hash}),
        )

    async def _account_row(self, execute: Execute, account_id: str, *, lock: bool = False) -> Row | None:
        parameter = self._try_account_parameter(account_id)
        if parameter is None:
            return None
        clause = self._row_lock if lock else ""
        return first(
            await execute(
                f"SELECT * FROM {self._tables.account} WHERE {self._column('account_id')} = :account_id{clause}",  # noqa: S608 - identifiers are validated
                account_id=parameter,
            )
        )

    async def find_for_login(self, normalized_identifier: str) -> LocalAccountState[UserT] | None:
        """Resolve a login identifier using the configured account table."""
        async with self._connection() as execute:
            row = first(
                await execute(
                    f"SELECT * FROM {self._tables.account} WHERE {self._column('normalized_identifier')} = :lookup",  # noqa: S608 - identifiers are validated
                    lookup=normalized_identifier,
                )
            )
            return None if row is None else self._account(row)

    async def get_by_id(self, account_id: str) -> LocalAccountState[UserT] | None:
        """Resolve a stable account ID."""
        async with self._connection() as execute:
            row = await self._account_row(execute, account_id)
            return None if row is None else self._account(row)

    async def current_epoch(self, account_id: str) -> int | None:
        """Read the authoritative security epoch."""
        parameter = self._try_account_parameter(account_id)
        if parameter is None:
            return None
        async with self._connection() as execute:
            row = first(
                await execute(
                    f"""SELECT {self._column("security_epoch")} FROM {self._tables.account}
                    WHERE {self._column("account_id")} = :account_id""",  # noqa: S608 - identifiers are validated
                    account_id=parameter,
                )
            )
            return None if row is None else cast("int", row[self._columns.security_epoch])

    async def get_password_state(self, account_id: str) -> PasswordCredentialState | None:
        """Read the hash and account state in one snapshot."""
        async with self._connection() as execute:
            row = await self._account_row(execute, account_id)
        columns = self._columns
        if row is None or row[columns.password_hash] is None:
            return None
        return PasswordCredentialState(
            password_hash=cast("str", row[columns.password_hash]),
            security_epoch=cast("int", row[columns.security_epoch]),
            active=boolean(row[columns.active]),
            verified=boolean(row[columns.verified]),
        )

    async def compare_and_replace_password(
        self, account_id: str, expected_hash: str, password_hash: str, *, event: SecurityEvent
    ) -> bool:
        """Replace only an unchanged password hash."""
        parameter = self._try_account_parameter(account_id)
        if parameter is None:
            return False
        password = self._column("password_hash")
        async with self._connection(write=True) as execute:
            changed = await execute(
                f"""UPDATE {self._tables.account} SET {password} = :new_hash
                    WHERE {self._column("account_id")} = :account_id AND {password} = :expected_hash
                    RETURNING {self._column("account_id")}""",  # noqa: S608 - identifiers are validated
                account_id=parameter,
                new_hash=password_hash,
                expected_hash=expected_hash,
            )
            if changed:
                await self._event(execute, event)
            return bool(changed)

    async def replace_password_and_bump_epoch(
        self, account_id: str, password_hash: str, *, expected_epoch: int, event: SecurityEvent
    ) -> PasswordChangeOutcome:
        """Replace a password and advance the same account's matching epoch."""
        async with self._connection(write=True) as execute:
            row = await self._account_row(execute, account_id, lock=True)
            if row is None:
                return PasswordChangeOutcome(PasswordChangeStatus.NOT_FOUND)
            if row[self._columns.security_epoch] != expected_epoch:
                return PasswordChangeOutcome(PasswordChangeStatus.CONFLICT)
            if expected_epoch == MAXIMUM_SECURITY_EPOCH:
                return PasswordChangeOutcome(PasswordChangeStatus.EPOCH_EXHAUSTED)
            next_epoch = expected_epoch + 1
            await self._write_password(execute, account_id, password_hash, next_epoch)
            await self._event(execute, event)
            return PasswordChangeOutcome(PasswordChangeStatus.CHANGED, next_epoch)

    async def _write_password(self, execute: Execute, account_id: str, password_hash: str, epoch: int) -> None:
        await execute(
            f"""UPDATE {self._tables.account}
                SET {self._column("password_hash")} = :new_hash, {self._column("security_epoch")} = :epoch
                WHERE {self._column("account_id")} = :account_id""",  # noqa: S608 - identifiers are validated
            account_id=self._account_parameter(account_id),
            new_hash=password_hash,
            epoch=epoch,
        )

    async def list_methods(self, account_id: str) -> tuple[LoginMethod, ...]:
        """Return the account's viable login methods."""
        parameter = self._try_account_parameter(account_id)
        if parameter is None:
            return ()
        async with self._connection() as execute:
            rows = await execute(
                f"""SELECT method_id, kind, created_at, display_name FROM {self._tables.login_method}
                    WHERE account_id = :account_id ORDER BY created_at, method_id""",  # noqa: S608 - validated identifier
                account_id=parameter,
            )
        return tuple(
            LoginMethod(
                str(row["method_id"]),
                str(row["kind"]),
                date(row, "created_at"),
                cast("str | None", row["display_name"]),
            )
            for row in rows
        )

    async def register_login_method(self, account_id: str, method: LoginMethod, *, event: SecurityEvent) -> None:
        """Record one viable method under its owning account's write lock."""
        account = self._account_parameter(account_id)
        async with self._connection(write=True) as execute:
            if await self._account_row(execute, account_id, lock=True) is None:
                message = "Cannot add a login method to an absent account"
                raise ValueError(message)
            await execute(
                f"""INSERT INTO {self._tables.login_method} (account_id, method_id, kind, created_at, display_name)
                    VALUES (:account_id, :method_id, :kind, :created_at, :display_name)
                    ON CONFLICT (account_id, method_id) DO UPDATE SET
                    kind = EXCLUDED.kind, created_at = EXCLUDED.created_at, display_name = EXCLUDED.display_name""",  # noqa: S608 - validated identifier
                account_id=account,
                method_id=method.method_id,
                kind=method.kind,
                created_at=timestamp(method.created_at),
                display_name=method.display_name,
            )
            await self._event(execute, event)

    async def revoke_login_method(
        self, account_id: str, method_id: str, *, require_remaining: bool = True, event: SecurityEvent
    ) -> RevokeLoginMethodOutcome:
        """Revoke an owned method while guarding the last viable method."""
        async with self._connection(write=True) as execute:
            if await self._account_row(execute, account_id, lock=True) is None:
                return RevokeLoginMethodOutcome(RevokeLoginMethodStatus.NOT_FOUND)
            account = self._account_parameter(account_id)
            methods = await execute(
                f"SELECT method_id FROM {self._tables.login_method} WHERE account_id = :account_id",  # noqa: S608 - validated identifier
                account_id=account,
            )
            if all(row["method_id"] != method_id for row in methods):
                return RevokeLoginMethodOutcome(RevokeLoginMethodStatus.NOT_FOUND)
            if require_remaining and len(methods) == 1:
                return RevokeLoginMethodOutcome(RevokeLoginMethodStatus.FINAL_METHOD)
            await execute(
                f"DELETE FROM {self._tables.login_method} WHERE account_id = :account_id AND method_id = :method_id",  # noqa: S608 - validated identifier
                account_id=account,
                method_id=method_id,
            )
            await self._event(execute, event)
            return RevokeLoginMethodOutcome(RevokeLoginMethodStatus.REVOKED)

    async def register(  # noqa: PLR0913 - mirrors the public atomic registration port
        self,
        command: RegistrationCommand,
        password_hash: str,
        *,
        invitation_digest: bytes | None,
        verification: PurposeTokenDelivery | None,
        now: datetime,
        event: SecurityEvent,
    ) -> RegistrationOutcome[UserT]:
        """Write the account, invitation, verification, and outbox atomically."""
        async with self._connection(write=True) as execute:
            if await self._duplicate_identifier(execute, command.normalized_identifier):
                return RegistrationOutcome(RegistrationStatus.DUPLICATE)
            invitation = None
            if invitation_digest is not None:
                invitation = first(
                    await execute(
                        f"""SELECT token_id FROM {self._tables.purpose_token}
                        WHERE purpose = :purpose AND digest = :digest AND NOT used AND expires_at > :now
                        ORDER BY token_id LIMIT 1{self._row_lock}""",  # noqa: S608 - validated identifier
                        purpose=TokenPurpose.INVITATION.value,
                        digest=invitation_digest,
                        now=timestamp(now),
                    )
                )
                if invitation is None:
                    return RegistrationOutcome(RegistrationStatus.INVALID_INVITATION)
            row = await self._insert_account(execute, command, password_hash, verified=verification is None)
            if row is None:
                return RegistrationOutcome(RegistrationStatus.DUPLICATE)
            account = self._account(row)
            if invitation is not None:
                await self._mark_token_used(execute, str(invitation["token_id"]))
            if verification is None:
                await self._event(execute, event)
            else:
                issue, notification = verification.bind(account.account_id)
                await self._issue(execute, issue, notification, event)
            return RegistrationOutcome(RegistrationStatus.CREATED, account)

    async def _duplicate_identifier(self, execute: Execute, normalized_identifier: str) -> bool:
        rows = await execute(
            f"""SELECT 1 FROM {self._tables.account}
                WHERE {self._column("normalized_identifier")} = :normalized_identifier""",  # noqa: S608 - identifiers are validated
            normalized_identifier=normalized_identifier,
        )
        return bool(rows)

    async def _insert_account(
        self, execute: Execute, command: RegistrationCommand, password_hash: str, *, verified: bool
    ) -> Row | None:
        columns = ", ".join(
            self._column(name)
            for name in (
                "account_id",
                "normalized_identifier",
                "display_name",
                "active",
                "verified",
                "security_epoch",
                "password_hash",
            )
        )
        return first(
            await execute(
                f"""INSERT INTO {self._tables.account} ({columns})
                VALUES (:account_id, :normalized_identifier, :display_name, TRUE, :verified, 1, :password_hash)
                ON CONFLICT ({self._column("normalized_identifier")}) DO NOTHING RETURNING *""",  # noqa: S608 - identifiers are validated
                account_id=self._account_parameter(str(uuid4())),
                normalized_identifier=command.normalized_identifier,
                display_name=command.display_name,
                verified=verified,
                password_hash=password_hash,
            )
        )

    async def issue(self, issue: TokenIssue, notification: NotificationCommand, *, event: SecurityEvent) -> None:
        """Persist the digest, event, and encrypted delivery in one transaction."""
        async with self._connection(write=True) as execute:
            await self._issue(execute, issue, notification, event)

    async def issue_absent(self) -> None:
        """Perform the issuance work in a transaction that rolls back."""
        now = self._clock()
        delivery = PurposeTokenCodec(token_bytes(32)).issue(
            TokenPurpose.VERIFICATION,
            now=now,
            lifetime=timedelta(minutes=5),
            template="probe",
            destination="probe@example.invalid",
        )
        issue, notification = delivery.bind(str(uuid4()))
        event = SecurityEvent(str(uuid4()), now, "probe", "discarded")
        with suppress(_RollbackProbeError):
            async with self._connection(write=True) as execute:
                await self._issue(execute, issue, notification, event)
                raise _RollbackProbeError

    async def _token(
        self, execute: Execute, token_id: str, digest: bytes, now: datetime, purpose: TokenPurpose
    ) -> Row | TokenFailure:
        checked_at = aware_utc_time(now)
        row = first(
            await execute(
                f"""SELECT * FROM {self._tables.purpose_token}
                    WHERE token_id = :token_id AND purpose = :purpose{self._row_lock}""",  # noqa: S608 - validated identifier
                token_id=token_id,
                purpose=purpose.value,
            )
        )
        if row is None:
            return "invalid"
        if row["used"]:
            return "used"
        if date(row, "expires_at") <= checked_at:
            return "expired"
        if not compare_digest(cast("bytes", row["digest"]), digest):
            updated = first(
                await execute(
                    f"""UPDATE {self._tables.purpose_token}
                        SET attempts = attempts + 1, used = (attempts + 1 >= maximum_attempts)
                        WHERE token_id = :token_id RETURNING used""",  # noqa: S608 - validated identifier
                    token_id=token_id,
                )
            )
            if updated is not None and boolean(updated["used"]):
                await execute(
                    f"DELETE FROM {self._tables.notification} WHERE token_id = :token_id",  # noqa: S608 - validated identifier
                    token_id=token_id,
                )
            return "invalid"
        return row

    async def _mark_token_used(self, execute: Execute, token_id: str) -> None:
        await execute(
            f"UPDATE {self._tables.purpose_token} SET used = TRUE WHERE token_id = :token_id",  # noqa: S608 - validated identifier
            token_id=token_id,
        )
        await execute(
            f"DELETE FROM {self._tables.notification} WHERE token_id = :token_id",  # noqa: S608 - validated identifier
            token_id=token_id,
        )

    async def consume_and_verify(
        self, token_id: str, digest: bytes, *, now: datetime, event: SecurityEvent
    ) -> VerificationOutcome:
        """Consume a current verification token and mark the account verified."""
        async with self._connection(write=True) as execute:
            token = await self._token(execute, token_id, digest, now, TokenPurpose.VERIFICATION)
            if isinstance(token, str):
                return VerificationOutcome(VerificationStatus(token))
            account_id = str(token["account_id"])
            parameter = self._try_account_parameter(account_id)
            if parameter is None:
                return VerificationOutcome(VerificationStatus.INVALID)
            changed = first(
                await execute(
                    f"""UPDATE {self._tables.account} SET {self._column("verified")} = TRUE
                    WHERE {self._column("account_id")} = :account_id RETURNING {self._column("security_epoch")}""",  # noqa: S608 - identifiers are validated
                    account_id=parameter,
                )
            )
            if changed is None:
                return VerificationOutcome(VerificationStatus.INVALID)
            await self._mark_token_used(execute, token_id)
            await self._event(execute, event)
            return VerificationOutcome(
                VerificationStatus.CONSUMED, account_id, cast("int", changed[self._columns.security_epoch])
            )

    async def consume_and_reset(
        self, token_id: str, digest: bytes, new_password_hash: str, *, now: datetime, event: SecurityEvent
    ) -> PasswordResetOutcome:
        """Change the password only at the epoch authorized by a live recovery token."""
        async with self._connection(write=True) as execute:
            token = await self._token(execute, token_id, digest, now, TokenPurpose.RECOVERY)
            if isinstance(token, str):
                return PasswordResetOutcome(PasswordResetStatus(token))
            account_id = str(token["account_id"])
            account = await self._account_row(execute, account_id, lock=True)
            if account is None or account[self._columns.security_epoch] != token["issued_security_epoch"]:
                return PasswordResetOutcome(PasswordResetStatus.CONFLICT)
            epoch = cast("int", account[self._columns.security_epoch])
            if epoch == MAXIMUM_SECURITY_EPOCH:
                return PasswordResetOutcome(PasswordResetStatus.EPOCH_EXHAUSTED)
            await self._write_password(execute, account_id, new_password_hash, epoch + 1)
            await self._mark_token_used(execute, token_id)
            await self._event(execute, event)
            return PasswordResetOutcome(PasswordResetStatus.RESET, account_id, epoch + 1)

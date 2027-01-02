"""Persistence and capability protocols implemented by applications."""

from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from inspect import iscoroutinefunction
from typing import TYPE_CHECKING, Generic, Protocol, TypeAlias, TypeVar, runtime_checkable

from litestar.exceptions import ImproperlyConfiguredException

from litestar_security.accounts._internal import strict_text, valid_security_epoch
from litestar_security.accounts._purpose_tokens import NotificationCommand, RegistrationCommand
from litestar_security.accounts._records import (
    CredentialKind,
    CredentialState,
    LocalAccountState,
    PasswordChangeOutcome,
    RegistrationMode,
    RegistrationOutcome,
    RevokeLoginMethodOutcome,
    SecurityEvent,
    VerificationOutcome,
)
from litestar_security.authentication import InvalidCredentials, VerificationUnavailable

if TYPE_CHECKING:
    from collections.abc import Sequence
    from datetime import datetime

    from litestar_security.accounts._passwords import PasswordPolicy

__all__ = (
    "AccountStore",
    "CredentialStore",
    "InvitationStore",
    "NotifyCallback",
    "RegistrationPolicy",
    "SecurityEpochValidator",
    "is_async_callback",
)

UserT = TypeVar("UserT")
NotifyCallback: TypeAlias = Callable[[NotificationCommand], Awaitable[None]]


def is_async_callback(value: object) -> bool:
    """Return whether ``value`` is an async function or callable object with an async ``__call__``.

    Intended for startup validation of callbacks such as ``on_notify``,
    ``on_login``, ``on_register``, and ``on_oauth_link`` instead of per-call
    ``inspect.isawaitable`` checks.
    """
    return iscoroutinefunction(value) or (
        callable(value) and iscoroutinefunction(getattr(value, "__call__", None))  # noqa: B004
    )


@dataclass(frozen=True, slots=True)
class RegistrationPolicy:
    """Explicit self-service registration policy."""

    mode: RegistrationMode
    require_verification: bool = True
    password_policy: "PasswordPolicy | None" = None

    @classmethod
    def disabled(cls) -> "RegistrationPolicy":
        """Disable self-service registration.

        Returns:
            A policy that generates no registration route.
        """
        return cls(mode=RegistrationMode.DISABLED)

    @classmethod
    def public(
        cls, *, require_verification: bool = True, password_policy: "PasswordPolicy | None" = None
    ) -> "RegistrationPolicy":
        """Enable public self-service registration.

        Args:
            require_verification: Issue a verification token with the account and
                leave the account unverified until that token is consumed.
            password_policy: Optional password policy override for self-service registration.

        Returns:
            A policy that generates an open registration route.
        """
        return cls(
            mode=RegistrationMode.PUBLIC, require_verification=require_verification, password_policy=password_policy
        )

    @classmethod
    def invite_only(
        cls, *, require_verification: bool = True, password_policy: "PasswordPolicy | None" = None
    ) -> "RegistrationPolicy":
        """Require an atomic invitation consume during registration.

        Args:
            require_verification: Issue a verification token with the account and
                leave the account unverified until that token is consumed.
            password_policy: Optional password policy override for invitation registration.

        Returns:
            A policy whose registration route additionally requires an invitation token.
        """
        return cls(
            mode=RegistrationMode.INVITE_ONLY,
            require_verification=require_verification,
            password_policy=password_policy,
        )


@runtime_checkable
class AccountStore(Protocol[UserT]):
    """Consolidated durable persistence port for local account state and epochs."""

    async def find_for_login(self, normalized_identifier: str) -> LocalAccountState[UserT] | None:
        """Find an account through an already-normalized identifier.

        Args:
            normalized_identifier: The identifier as normalized by the configured normalizer.

        Returns:
            The account projection, or ``None`` when no account matches.
        """
        ...  # pragma: no cover

    async def get_by_id(self, account_id: str) -> LocalAccountState[UserT] | None:
        """Resolve an account by its stable security identifier.

        Args:
            account_id: The stable account identifier carried on credentials.

        Returns:
            The account projection, or ``None`` when the account no longer exists.
        """
        ...  # pragma: no cover

    async def current_epoch(self, account_id: str) -> int | None:
        """Return the authoritative current security epoch or ``None`` if absent.

        Args:
            account_id: The account whose epoch to read.

        Returns:
            The current epoch, or ``None`` when the account does not exist.
        """
        ...  # pragma: no cover

    async def create_account(
        self, command: RegistrationCommand, *, verified: bool, now: "datetime", event: SecurityEvent
    ) -> RegistrationOutcome[UserT]:
        """Atomically create an account and commit its audit event.

        Args:
            command: The normalized identifier and display name to register.
            verified: Initial account verification status.
            now: The commit timestamp.
            event: The audit event to commit with account creation.

        Returns:
            The outcome carrying the created account projection on success.
        """
        ...  # pragma: no cover

    async def mark_verified(self, account_id: str, *, now: "datetime", event: SecurityEvent) -> VerificationOutcome:
        """Atomically mark an account verified and commit its audit event.

        Args:
            account_id: The account to mark verified.
            now: The commit timestamp.
            event: The audit event to commit with verification.

        Returns:
            The verification outcome carrying the account ID and epoch when consumed.
        """
        ...  # pragma: no cover

    async def bump_epoch(self, account_id: str, *, expected_epoch: int, event: SecurityEvent) -> PasswordChangeOutcome:
        """Atomically increment the security epoch when ``expected_epoch`` matches.

        Args:
            account_id: The account whose epoch to advance.
            expected_epoch: The epoch expected to be stored before incrementing.
            event: The audit event to commit with the epoch increment.

        Returns:
            The outcome carrying the new epoch only when the increment committed.
        """
        ...  # pragma: no cover


@runtime_checkable
class CredentialStore(Protocol):
    """Consolidated durable persistence port for account credentials."""

    async def get(self, account_id: str, kind: CredentialKind, credential_id: str) -> CredentialState | None:
        """Load one credential owned by ``account_id``."""
        ...  # pragma: no cover

    async def get_by_id(self, kind: CredentialKind, credential_id: str) -> CredentialState | None:
        """Resolve one credential by ``(kind, credential_id)`` without an account ID.

        Used when ``credential_id`` is unique within ``kind`` (such as OAuth
        ``provider_account_id``, passkey IDs, or TOTP IDs).
        """
        ...  # pragma: no cover

    async def get_by_lookup(self, kind: CredentialKind, lookup_key: str) -> CredentialState | None:
        """Resolve one credential by its globally unique ``lookup_key`` within ``kind``."""
        ...  # pragma: no cover

    async def list_for_account(
        self, account_id: str, *, kind: CredentialKind | None = None
    ) -> "Sequence[CredentialState]":
        """List credentials owned by ``account_id``, optionally filtered by ``kind``."""
        ...  # pragma: no cover

    async def create(
        self,
        record: CredentialState,
        *,
        event: SecurityEvent,
        replace_existing: bool = False,
        additional: "Sequence[CredentialState]" = (),
        replace_additional: bool = False,
    ) -> bool:
        """Atomically create ``record`` alongside optional ``additional`` credentials.

        Args:
            record: Primary credential record to persist.
            event: Audit event committed atomically with the write.
            replace_existing: When ``False``, refuse duplicate
                ``(record.account_id, record.kind, record.credential_id)``.
            additional: Additional credential records written in the same
                atomic operation (for example, a recovery-code set created with
                TOTP activation).
            replace_additional: When ``True``, atomically replace existing
                records matching each additional entry's
                ``(account_id, kind, credential_id)`` while preserving
                ``replace_existing`` semantics on ``record``. When ``False``,
                refuse duplicates for additional entries as well.

        Returns:
            ``True`` when all records committed, ``False`` on conflict.
        """
        ...  # pragma: no cover

    async def compare_and_update(
        self,
        account_id: str,
        kind: CredentialKind,
        credential_id: str,
        *,
        expected_version: int,
        updated: CredentialState,
        event: SecurityEvent | None = None,
    ) -> bool:
        """Atomically replace a credential only when its version matches ``expected_version``."""
        ...  # pragma: no cover

    async def remove(
        self,
        account_id: str,
        kind: CredentialKind,
        credential_id: str,
        *,
        require_remaining: bool = True,
        event: SecurityEvent,
    ) -> RevokeLoginMethodOutcome:
        """Atomically remove one credential while enforcing the final-method invariant.

        When ``require_remaining=True``, implementers must refuse deletion with
        ``RevokeLoginMethodOutcome(RevokeLoginMethodStatus.FINAL_METHOD)`` if
        zero other credentials owned by ``account_id`` have
        ``kind in VIABLE_LOGIN_KINDS``.
        """
        ...  # pragma: no cover


@runtime_checkable
class InvitationStore(Protocol):
    """Durable single-use invitation digest consumption and rollback port."""

    async def consume(self, invitation_digest: bytes, *, now: "datetime", event: SecurityEvent) -> bool:
        """Atomically consume an unconsumed, unexpired invitation digest.

        Args:
            invitation_digest: Keyed digest of the presented invitation token.
            now: Timestamp used to evaluate expiry.
            event: Audit event committed with consumption.

        Returns:
            ``True`` when consumed, ``False`` when absent, expired, or already used.
        """
        ...  # pragma: no cover

    async def release(self, invitation_digest: bytes) -> None:
        """Release a previously consumed invitation digest during compensating rollback."""
        ...  # pragma: no cover


@dataclass(frozen=True, slots=True)
class SecurityEpochValidator(Generic[UserT]):
    """Validate one presented epoch against authoritative application state."""

    store: AccountStore[UserT] = field(repr=False)

    def __post_init__(self) -> None:
        """Require the unified account store capability."""
        if not isinstance(object.__getattribute__(self, "store"), AccountStore):
            msg = "Security epoch validator store must implement AccountStore"
            raise ImproperlyConfiguredException(detail=msg)

    async def validate(
        self, account_id: str, presented_epoch: int
    ) -> InvalidCredentials | VerificationUnavailable | None:
        """Return ``None`` only when the exact current epoch matches.

        Args:
            account_id: The account named by the presented credential.
            presented_epoch: The epoch the credential was issued at.

        Returns:
            ``None`` when the credential is still current, ``InvalidCredentials``
            when the epoch has moved on, and ``VerificationUnavailable`` when the
            store could not be read.
        """
        if not strict_text(account_id) or not valid_security_epoch(presented_epoch):
            return InvalidCredentials()
        try:
            current_epoch = await self.store.current_epoch(account_id)
        except Exception:  # noqa: BLE001
            return VerificationUnavailable()
        if not valid_security_epoch(current_epoch) or current_epoch != presented_epoch:
            return InvalidCredentials()
        return None

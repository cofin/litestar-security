"""Registration and verification-token lifecycle services."""

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from logging import getLogger
from typing import TYPE_CHECKING, Generic, TypeVar

from litestar.exceptions import ImproperlyConfiguredException
from litestar.stores.base import Store

from litestar_security._store import _SecurityStore, coerce_store
from litestar_security.accounts._internal import aware_utc_time, new_event_id, strict_text, utc_now
from litestar_security.accounts._operations import (
    OUTCOME_CREATED,
    OUTCOME_VERIFIED,
    REGISTRATION,
    VERIFICATION_CONSUME,
    VERIFICATION_RESEND,
)
from litestar_security.accounts._passwords import PasswordHasher, PasswordPolicy, PasswordPolicyDecision
from litestar_security.accounts._purpose_tokens import (
    DEFAULT_TOKEN_ATTEMPTS,
    PurposeTokenCodec,
    PurposeTokenDelivery,
    RegistrationCommand,
)
from litestar_security.accounts._rate_limits import RateLimited, RateLimitGuard, validate_rate_limits
from litestar_security.accounts._records import (
    InvalidInvitation,
    LifecycleAccepted,
    LifecycleRejected,
    RegistrationMode,
    RegistrationStatus,
    TokenPurpose,
    VerificationOutcome,
    VerificationStatus,
    lifecycle_event,
    normalize_identifier,
)
from litestar_security.accounts._recovery import (
    VerificationTokenRecord,
    build_password_credential,
    check_identifier_rate_limit,
    consume_store_token,
    encode_verification_record,
    safe_notify,
    validate_lifecycle_configuration,
)
from litestar_security.accounts._stores import (
    AccountStore,
    CredentialStore,
    InvitationStore,
    NotifyCallback,
    RegistrationPolicy,
    is_async_callback,
)
from litestar_security.authentication import VerificationUnavailable
from litestar_security.workers import run_shielded

if TYPE_CHECKING:
    from collections.abc import Callable


__all__ = ("RegistrationService", "VerificationTokenService")

UserT = TypeVar("UserT")
_VERIFICATION_TOKEN_LIFETIME = timedelta(hours=24)
_VERIFY_NAMESPACE = "verify"
_LOGGER = getLogger(__name__)


@dataclass(frozen=True, slots=True)
class RegistrationService(Generic[UserT]):
    """Apply policy and commit one enumeration-resistant registration."""

    accounts: AccountStore[UserT] = field(repr=False)
    credentials: CredentialStore = field(repr=False)
    store: Store | _SecurityStore = field(repr=False)
    tokens: PurposeTokenCodec = field(repr=False)
    hasher: PasswordHasher = field(repr=False)
    registration: RegistrationPolicy
    invitations: InvitationStore | None = field(default=None, repr=False)
    on_notify: NotifyCallback | None = field(default=None, repr=False)
    password_policy: PasswordPolicy = field(default_factory=PasswordPolicy)
    verification_lifetime: timedelta = _VERIFICATION_TOKEN_LIFETIME
    verification_attempts: int = DEFAULT_TOKEN_ATTEMPTS
    verification_return_url: str | None = None
    clock: "Callable[[], datetime]" = field(default=utc_now, repr=False, compare=False)
    normalizer: "Callable[[str], str]" = field(default=normalize_identifier, repr=False, compare=False)
    event_ids: "Callable[[], str]" = field(default=new_event_id, repr=False, compare=False)
    rate_limits: RateLimitGuard | None = field(default=None, repr=False, compare=False)
    _store: _SecurityStore = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        """Validate the selected registration policy and injected boundaries."""
        validate_rate_limits(self.rate_limits, name="Registration service")
        if not isinstance(object.__getattribute__(self, "accounts"), AccountStore):
            msg = "Registration service accounts must implement AccountStore"
            raise ImproperlyConfiguredException(detail=msg)
        if not isinstance(object.__getattribute__(self, "credentials"), CredentialStore):
            msg = "Registration service credentials must implement CredentialStore"
            raise ImproperlyConfiguredException(detail=msg)
        if object.__getattribute__(self, "tokens").__class__ is not PurposeTokenCodec:
            msg = "Registration service tokens must be PurposeTokenCodec"
            raise ImproperlyConfiguredException(detail=msg)
        if not isinstance(object.__getattribute__(self, "hasher"), PasswordHasher):
            msg = "Registration service hasher must implement PasswordHasher"
            raise ImproperlyConfiguredException(detail=msg)
        if self.registration.__class__ is not RegistrationPolicy or self.registration.mode is RegistrationMode.DISABLED:
            msg = "Registration service requires an enabled RegistrationPolicy"
            raise ImproperlyConfiguredException(detail=msg)
        invitations_value: object = object.__getattribute__(self, "invitations")
        if self.registration.mode is RegistrationMode.INVITE_ONLY and not isinstance(
            invitations_value, InvitationStore
        ):
            msg = "Invite-only registration service requires an InvitationStore"
            raise ImproperlyConfiguredException(detail=msg)
        if invitations_value is not None and not isinstance(invitations_value, InvitationStore):
            msg = "Registration service invitations must implement InvitationStore"
            raise ImproperlyConfiguredException(detail=msg)
        on_notify_value: object = object.__getattribute__(self, "on_notify")
        if on_notify_value is not None and not is_async_callback(on_notify_value):
            msg = "Registration service on_notify must be an async callback"
            raise ImproperlyConfiguredException(detail=msg)
        validate_lifecycle_configuration(
            lifetime=self.verification_lifetime,
            attempts=self.verification_attempts,
            return_url=self.verification_return_url,
            clock=self.clock,
            normalizer=self.normalizer,
            event_ids=self.event_ids,
            name="Registration service",
        )
        object.__setattr__(
            self, "_store", coerce_store(self.store, clock=self.clock, label="Registration service store")
        )

    async def register(  # noqa: C901, PLR0911, PLR0912
        self,
        identifier: str,
        password: str,
        *,
        display_name: str | None = None,
        invitation_token: str | None = None,
        now: datetime | None = None,
        client_key: str | None = None,
    ) -> (
        LifecycleAccepted
        | InvalidInvitation
        | LifecycleRejected
        | PasswordPolicyDecision
        | RateLimited
        | VerificationUnavailable
    ):
        """Hash and commit one candidate registration across unified durable stores.

        Under ``INVITE_ONLY``, a duplicate signup releases the claimed invitation
        under a shielded cancel scope so the invitation remains usable by another
        identifier without creating credentials or notifying.

        Args:
            identifier: The submitted identifier, normalized before use.
            password: The submitted password, checked against policy first.
            display_name: An optional human-readable name to store.
            invitation_token: The invitation to consume under an invite-only
                policy, or ``None`` under a public one.
            now: Override the clock, for tests and replayable registration.
            client_key: The caller identity for the rate-limit client bucket.

        Returns:
            The same acceptance whether or not the identifier was taken, a policy
            violation, an invitation rejection, ``RateLimited`` when the budget is
            spent, or ``VerificationUnavailable`` when a dependency failed.
        """
        try:
            occurred_at = aware_utc_time(self.clock() if now is None else now)
            normalized_identifier = self.normalizer(identifier)
        except (TypeError, UnicodeError, ValueError):
            return LifecycleRejected()
        if not strict_text(normalized_identifier):
            return LifecycleRejected()
        limited = await self._check_rate_limit(normalized_identifier, client_key)
        if limited is not None:
            return limited
        try:
            password_result = self.password_policy.check(password, normalized_identifier=normalized_identifier)
        except Exception:  # noqa: BLE001
            return VerificationUnavailable()
        if not password_result.accepted:
            return password_result
        invitation_digest: bytes | None = None
        invitation_claimed = False
        invitations = self.invitations
        if self.registration.mode is RegistrationMode.INVITE_ONLY:
            invitation = self.tokens.proof(invitation_token, expected_purpose=TokenPurpose.INVITATION)
            if invitation is None:
                return InvalidInvitation()
            invitation_digest = invitation.digest
        try:
            password_hash = await self.hasher.hash(password)
            if invitation_digest is not None:
                if invitations is None:
                    return VerificationUnavailable()
                claimed = await invitations.consume(
                    invitation_digest,
                    now=occurred_at,
                    event=lifecycle_event(self.event_ids, occurred_at, operation=REGISTRATION, outcome=OUTCOME_CREATED),
                )
                if not claimed:
                    return InvalidInvitation()
                invitation_claimed = True
            outcome = await self.accounts.create_account(
                RegistrationCommand(normalized_identifier=normalized_identifier, display_name=display_name),
                verified=not self.registration.require_verification,
                now=occurred_at,
                event=lifecycle_event(self.event_ids, occurred_at, operation=REGISTRATION, outcome=OUTCOME_CREATED),
            )
        except Exception:  # noqa: BLE001
            if invitation_claimed and invitations is not None and invitation_digest is not None:
                await _shielded_release_invitation(invitations, invitation_digest)
            return VerificationUnavailable()
        if outcome.status is RegistrationStatus.DUPLICATE:
            if invitation_claimed and invitations is not None and invitation_digest is not None:
                await _shielded_release_invitation(invitations, invitation_digest)
            return LifecycleAccepted()
        if outcome.status is RegistrationStatus.INVALID_INVITATION:
            if invitation_claimed and invitations is not None and invitation_digest is not None:
                await _shielded_release_invitation(invitations, invitation_digest)
            return InvalidInvitation()
        account = outcome.account
        if account is None:
            return VerificationUnavailable()
        try:
            created = await self.credentials.create(
                build_password_credential(account.account_id, password_hash, occurred_at),
                event=lifecycle_event(
                    self.event_ids,
                    occurred_at,
                    operation=REGISTRATION,
                    outcome=OUTCOME_CREATED,
                    account_id=account.account_id,
                ),
            )
        except Exception:  # noqa: BLE001
            return VerificationUnavailable()
        if not created:
            return VerificationUnavailable()
        if self.registration.require_verification:
            await self._issue_and_notify_verification(normalized_identifier, account.account_id, occurred_at)
        return LifecycleAccepted()

    async def _issue_and_notify_verification(
        self, normalized_identifier: str, account_id: str, occurred_at: datetime
    ) -> None:
        try:
            verification = self._verification_plan(normalized_identifier, occurred_at)
            if verification is None:
                return
            payload = encode_verification_record(verification.issue, account_id)
            stored = await self._store.put(
                _VERIFY_NAMESPACE, verification.issue.token_id, payload, ttl=self.verification_lifetime, overwrite=False
            )
            if stored:
                await safe_notify(self.on_notify, verification.notification)
        except Exception:  # noqa: BLE001
            _LOGGER.error("Verification token request failed")  # noqa: TRY400

    async def _check_rate_limit(
        self, normalized_identifier: str, client_key: str | None
    ) -> "RateLimited | VerificationUnavailable | None":
        rate_limits = self.rate_limits
        if rate_limits is None:
            return None
        return await rate_limits.check(REGISTRATION, client_key=client_key, identifier=normalized_identifier)

    def _verification_plan(self, destination: str, occurred_at: datetime) -> PurposeTokenDelivery | None:
        if not self.registration.require_verification:
            return None
        return self.tokens.issue(
            TokenPurpose.VERIFICATION,
            now=occurred_at,
            lifetime=self.verification_lifetime,
            template="local.verify",
            destination=destination,
            return_url=self.verification_return_url,
            maximum_attempts=self.verification_attempts,
        )


@dataclass(frozen=True, slots=True)
class VerificationTokenService(Generic[UserT]):
    """Issue generic verification resends and consume confirmations via a Litestar ``Store``."""

    accounts: AccountStore[UserT] = field(repr=False)
    store: Store | _SecurityStore = field(repr=False)
    tokens: PurposeTokenCodec = field(repr=False)
    on_notify: NotifyCallback | None = field(default=None, repr=False)
    lifetime: timedelta = _VERIFICATION_TOKEN_LIFETIME
    maximum_attempts: int = DEFAULT_TOKEN_ATTEMPTS
    return_url: str | None = None
    clock: "Callable[[], datetime]" = field(default=utc_now, repr=False, compare=False)
    normalizer: "Callable[[str], str]" = field(default=normalize_identifier, repr=False, compare=False)
    event_ids: "Callable[[], str]" = field(default=new_event_id, repr=False, compare=False)
    rate_limits: RateLimitGuard | None = field(default=None, repr=False, compare=False)
    _store: _SecurityStore = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        """Validate account store, security store, token codec, callback, and hooks."""
        validate_rate_limits(self.rate_limits, name="Verification token service")
        if not isinstance(object.__getattribute__(self, "accounts"), AccountStore):
            msg = "Verification token accounts must implement AccountStore"
            raise ImproperlyConfiguredException(detail=msg)
        if object.__getattribute__(self, "tokens").__class__ is not PurposeTokenCodec:
            msg = "Verification token codec must be PurposeTokenCodec"
            raise ImproperlyConfiguredException(detail=msg)
        on_notify_value: object = object.__getattribute__(self, "on_notify")
        if on_notify_value is not None and not is_async_callback(on_notify_value):
            msg = "Verification token on_notify must be an async callback"
            raise ImproperlyConfiguredException(detail=msg)
        validate_lifecycle_configuration(
            lifetime=self.lifetime,
            attempts=self.maximum_attempts,
            return_url=self.return_url,
            clock=self.clock,
            normalizer=self.normalizer,
            event_ids=self.event_ids,
            name="Verification token service",
        )
        object.__setattr__(self, "_store", coerce_store(self.store, clock=self.clock, label="Verification token store"))

    async def resend(
        self, identifier: str, *, now: datetime | None = None, client_key: str | None = None
    ) -> LifecycleAccepted | RateLimited | VerificationUnavailable:
        """Always return the shared response after one token-HMAC work class.

        Eligible accounts store a short-lived ``"verify"`` entry in
        :attr:`store` and invoke :attr:`on_notify`. Absent or ineligible
        identifiers issue a matching ``store.get`` probe without mutating
        state or sending notifications.

        Args:
            identifier: The submitted identifier.
            now: Override the clock, for tests and replayable requests.
            client_key: The caller identity for the rate-limit client bucket.

        Returns:
            The same acceptance for every identifier, ``RateLimited`` when the
            budget is spent, or ``VerificationUnavailable`` when rate limiting failed.
        """
        limited = await check_identifier_rate_limit(
            self.rate_limits,
            operation=VERIFICATION_RESEND,
            identifier=identifier,
            normalizer=self.normalizer,
            client_key=client_key,
        )
        if limited is not None:
            return limited
        try:
            occurred_at = aware_utc_time(self.clock() if now is None else now)
            normalized_identifier = self.normalizer(identifier)
            issued = self.tokens.issue(
                TokenPurpose.VERIFICATION,
                now=occurred_at,
                lifetime=self.lifetime,
                template="local.verify",
                destination=normalized_identifier,
                return_url=self.return_url,
                maximum_attempts=self.maximum_attempts,
            )
            account = await self.accounts.find_for_login(normalized_identifier) if normalized_identifier else None
            if account is not None and account.active and not account.verified:
                issue, notification = issued.bind(account.account_id)
                payload = encode_verification_record(issue, account.account_id)
                stored = await self._store.put(
                    _VERIFY_NAMESPACE, issue.token_id, payload, ttl=self.lifetime, overwrite=False
                )
                if stored:
                    await safe_notify(self.on_notify, notification)
            else:
                await self._store.get(_VERIFY_NAMESPACE, issued.issue.token_id)
        except Exception:  # noqa: BLE001
            _LOGGER.error("Verification token request failed")  # noqa: TRY400
        return LifecycleAccepted()

    async def consume(
        self, token: object, *, now: datetime | None = None, client_key: str | None = None
    ) -> "VerificationOutcome | RateLimited | VerificationUnavailable":
        """Verify purpose locally, pop the ``"verify"`` entry, and mark verified.

        The budget is keyed on the client bucket only: the route consumes a
        token, and digesting tokens into a subject bucket would turn the limiter
        backend into a record of attempted tokens.

        Args:
            token: The presented verification token.
            now: Override the clock, for tests and replayable consumption.
            client_key: The caller identity for the rate-limit client bucket.

        Returns:
            The consumption outcome, ``RateLimited`` when the budget is spent, or
            ``VerificationUnavailable`` when a dependency failed. Expired, used,
            and unknown tokens are not distinguished.
        """
        rate_limits = self.rate_limits
        if rate_limits is not None:
            limited = await rate_limits.check(VERIFICATION_CONSUME, client_key=client_key)
            if limited is not None:
                return limited
        proof = self.tokens.proof(token, expected_purpose=TokenPurpose.VERIFICATION)
        if proof is None:
            return VerificationOutcome(VerificationStatus.INVALID)
        try:
            occurred_at = aware_utc_time(self.clock() if now is None else now)
            record = await consume_store_token(
                self._store,
                namespace=_VERIFY_NAMESPACE,
                proof=proof,
                record_type=VerificationTokenRecord,
                occurred_at=occurred_at,
            )
            if record is None:
                return VerificationOutcome(VerificationStatus.INVALID)
            return await self.accounts.mark_verified(
                record.account_id,
                now=occurred_at,
                event=lifecycle_event(
                    self.event_ids,
                    occurred_at,
                    operation=VERIFICATION_CONSUME,
                    outcome=OUTCOME_VERIFIED,
                    account_id=record.account_id,
                ),
            )
        except Exception:  # noqa: BLE001
            return VerificationUnavailable()


async def _shielded_release_invitation(invitations: InvitationStore, invitation_digest: bytes) -> None:
    async def _release() -> None:
        try:
            await invitations.release(invitation_digest)
        except Exception:  # noqa: BLE001
            _LOGGER.error("Invitation release failed")  # noqa: TRY400

    await run_shielded(_release())

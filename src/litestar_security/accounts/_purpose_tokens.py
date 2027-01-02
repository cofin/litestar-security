"""Purpose-bound one-time token issuing, delivery, and verification."""

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from secrets import token_bytes
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

from litestar.exceptions import ImproperlyConfiguredException

from litestar_security._internal import FrozenDict
from litestar_security._tokens import OpaqueTokenCodec, OpaqueTokenGenerationError
from litestar_security.accounts._internal import (
    ASCII_CONTROL_LIMIT,
    DIGEST_BYTES,
    LOOKUP_BYTES,
    MINIMUM_PEPPER_BYTES,
    SECRET_BYTES,
    aware_utc_time,
    strict_context_text,
    strict_text,
    valid_identifier,
    valid_security_epoch,
)
from litestar_security.accounts._records import TokenPurpose

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping


__all__ = (
    "NotificationCommand",
    "PendingTokenIssue",
    "PurposeTokenCodec",
    "PurposeTokenDelivery",
    "PurposeTokenGenerationError",
    "PurposeTokenProof",
    "RegistrationCommand",
    "TokenIssue",
)

DEFAULT_TOKEN_ATTEMPTS = 5
MAXIMUM_TOKEN_ATTEMPTS = 100
_DOMAIN_PREFIX = "litestar-security:purpose-token:"
_DOMAIN_SUFFIX = ":v1\x00"
_ID_SEPARATOR = "_"
_FIELD_SEPARATOR = "."


@dataclass(frozen=True, slots=True)
class PendingTokenIssue:
    """Account-unbound hashed token material for one atomic registration."""

    token_id: str
    digest: bytes = field(repr=False)
    purpose: TokenPurpose
    expires_at: "datetime"
    maximum_attempts: int

    def __post_init__(self) -> None:
        """Validate secret-safe storage material and bounded attempt policy."""
        _validate_pending_token_issue(self)

    def bind(self, account_id: str, *, security_epoch: int | None = None) -> "TokenIssue":
        """Bind this material to an application-allocated account ID.

        Args:
            account_id: The identifier the application allocated for the new account.
            security_epoch: The epoch the account was created at.

        Returns:
            The bound issue, ready for the atomic store call.
        """
        return TokenIssue(
            token_id=self.token_id,
            digest=self.digest,
            purpose=self.purpose,
            account_id=account_id,
            expires_at=self.expires_at,
            maximum_attempts=self.maximum_attempts,
            issued_security_epoch=security_epoch,
        )


@dataclass(frozen=True, slots=True)
class TokenIssue:
    """Hashed, purpose-bound token material accepted by an atomic store."""

    token_id: str
    digest: bytes = field(repr=False)
    purpose: TokenPurpose
    expires_at: "datetime"
    maximum_attempts: int
    account_id: str
    issued_security_epoch: int | None = None

    def __post_init__(self) -> None:
        """Require a stable account binding in addition to valid token material."""
        _validate_pending_token_issue(self)
        recovery_epoch_valid = self.purpose is not TokenPurpose.RECOVERY or valid_security_epoch(
            self.issued_security_epoch
        )
        non_recovery_epoch_valid = self.purpose is TokenPurpose.RECOVERY or self.issued_security_epoch is None
        if not strict_text(self.account_id) or not recovery_epoch_valid or not non_recovery_epoch_valid:
            msg = "Purpose token account binding or issuance epoch is invalid"
            raise ValueError(msg)


@dataclass(frozen=True, slots=True)
class NotificationCommand:
    """Delivery-neutral notification data with a one-time opaque token."""

    template: str
    destination: str = field(repr=False)
    token: str = field(repr=False)
    expires_at: "datetime"
    return_url: str | None = None

    def __post_init__(self) -> None:
        """Reject incomplete delivery commands and unapproved callback shapes."""
        if not strict_text(self.template) or not strict_text(self.token):
            msg = "Notification template and token must not be blank"
            raise ValueError(msg)
        if not strict_context_text(self.destination):
            msg = "Notification destination must be bounded text without control characters"
            raise ValueError(msg)
        try:
            aware_utc_time(self.expires_at)
        except (AttributeError, ValueError):
            msg = "Notification expiry must be timezone-aware"
            raise ValueError(msg) from None
        if self.return_url is not None and not approved_return_url(self.return_url):
            msg = "Notification return URL must be an absolute HTTP(S) URL without credentials or fragments"
            raise ValueError(msg)


@dataclass(frozen=True, slots=True)
class RegistrationCommand:
    """Application-neutral local registration input."""

    normalized_identifier: str = field(repr=False)
    display_name: str | None = None


@dataclass(frozen=True, slots=True)
class PurposeTokenProof:
    """Secret-free parsed lookup and HMAC proof passed to an atomic store."""

    token_id: str
    digest: bytes = field(repr=False)
    purpose: TokenPurpose

    def __post_init__(self) -> None:
        """Validate the exact storage-facing proof shape."""
        if (
            self.purpose.__class__ is not TokenPurpose
            or not valid_identifier(self.token_id, prefix=f"{self.purpose.value}_")
            or len(self.digest) != DIGEST_BYTES
        ):
            msg = "Invalid purpose token proof"
            raise ValueError(msg)


@dataclass(frozen=True, slots=True, init=False)
class PurposeTokenDelivery:
    """Codec-created storage issue and durable notification outbox plan."""

    issue: PendingTokenIssue
    notification: NotificationCommand

    def __init__(self) -> None:
        """Prevent callers from bypassing codec-owned digest binding."""
        message = "PurposeTokenDelivery must be created by PurposeTokenCodec"
        raise TypeError(message)

    def bind(self, account_id: str, *, security_epoch: int | None = None) -> tuple[TokenIssue, NotificationCommand]:
        """Bind the storage material while preserving the codec-created notification.

        Args:
            account_id: The identifier the application allocated for the new account.
            security_epoch: The epoch the account was created at.

        Returns:
            The bound issue and the notification to deliver.
        """
        return self.issue.bind(account_id, security_epoch=security_epoch), self.notification


class PurposeTokenGenerationError(RuntimeError):
    """Indicate that one-time token material could not be generated safely."""

    def __init__(self) -> None:
        """Initialize a stable secret-free error."""
        super().__init__("Purpose token generation unavailable")


@dataclass(frozen=True, slots=True)
class PurposeTokenCodec:
    r"""Generate and verify strict purpose-bound opaque one-time tokens.

    Delegates token issuance and constant-work parsing to per-purpose
    :class:`litestar_security._tokens.OpaqueTokenCodec` instances.

    Breaking ``0.14.0`` invitation-digest format change:
        Delegating to ``OpaqueTokenCodec`` changes the HMAC-SHA256 digest input
        from ``purpose + raw_lookup + raw_secret`` to domain-separated
        ``domain + token_id + b"\x00" + raw_secret`` (where ``domain`` is
        ``b"litestar-security:purpose-token:<purpose>:v1\x00"``). Ephemeral
        ``"verify"`` and ``"recovery"`` tokens expire quickly, whereas persisted
        pre-``0.14.0`` unconsumed invitation digests in ``InvitationStore`` will
        not verify under ``0.14.0`` and must be re-issued during upgrade.
    """

    pepper: bytes = field(repr=False)
    entropy: "Callable[[int], bytes]" = field(default=token_bytes, repr=False, compare=False)
    _codecs: "Mapping[TokenPurpose, OpaqueTokenCodec]" = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        """Require an explicit strong HMAC pepper and callable entropy source."""
        pepper_value: object = object.__getattribute__(self, "pepper")
        entropy_value: object = object.__getattribute__(self, "entropy")
        if pepper_value.__class__ is not bytes or len(self.pepper) < MINIMUM_PEPPER_BYTES:
            msg = "Purpose token pepper must contain at least 32 bytes"
            raise ImproperlyConfiguredException(detail=msg)
        if not callable(entropy_value):
            msg = "Purpose token entropy must be callable"
            raise ImproperlyConfiguredException(detail=msg)
        codecs = {
            purpose: OpaqueTokenCodec(
                prefix=purpose.value,
                domain=f"{_DOMAIN_PREFIX}{purpose.value}{_DOMAIN_SUFFIX}".encode("ascii"),
                pepper=self.pepper,
                id_bytes=LOOKUP_BYTES,
                secret_bytes=SECRET_BYTES,
                id_separator=_ID_SEPARATOR,
                secret_separator=_FIELD_SEPARATOR,
                include_prefix_in_id=True,
                digest_secret_as_bytes=True,
                entropy=self.entropy,
            )
            for purpose in TokenPurpose
        }
        object.__setattr__(self, "_codecs", FrozenDict(codecs))

    def issue(
        self,
        purpose: TokenPurpose,
        *,
        now: datetime,
        lifetime: timedelta,
        template: str,
        destination: str,
        return_url: str | None = None,
        maximum_attempts: int = DEFAULT_TOKEN_ATTEMPTS,
    ) -> PurposeTokenDelivery:
        """Create one digest-bound issue whose raw token exists only in its notification.

        The raw token appears only in the notification. Storage keeps its digest,
        so a leaked database cannot be replayed against these routes.

        Args:
            purpose: The closed namespace the token is bound to.
            now: The issue timestamp.
            lifetime: How long the token stays valid.
            template: The notification template the application renders.
            destination: Where the notification is delivered.
            return_url: An approved callback to embed, or ``None``.
            maximum_attempts: How many consume attempts the store should allow.

        Returns:
            The storage issue paired with the notification carrying the raw token.

        Raises:
            PurposeTokenGenerationError: If the entropy source fails closed.
        """
        if purpose.__class__ is not TokenPurpose:
            msg = "Purpose token namespace must be a TokenPurpose"
            raise ValueError(msg)
        issued_at = aware_utc_time(now)
        if lifetime.__class__ is not timedelta or lifetime <= timedelta(0):
            msg = "Purpose token lifetime must be positive"
            raise ValueError(msg)
        if maximum_attempts.__class__ is not int or not 1 <= maximum_attempts <= MAXIMUM_TOKEN_ATTEMPTS:
            msg = "Purpose token attempts must be a positive bounded integer"
            raise ValueError(msg)
        try:
            issued = self._codecs[purpose].issue()
        except OpaqueTokenGenerationError:
            raise PurposeTokenGenerationError from None
        issue = PendingTokenIssue(
            token_id=issued.token_id,
            digest=issued.digest,
            purpose=purpose,
            expires_at=issued_at + lifetime,
            maximum_attempts=maximum_attempts,
        )
        notification = NotificationCommand(
            template=template,
            destination=destination,
            token=issued.value,
            expires_at=issue.expires_at,
            return_url=return_url,
        )
        delivery = object.__new__(PurposeTokenDelivery)
        object.__setattr__(delivery, "issue", issue)
        object.__setattr__(delivery, "notification", notification)
        return delivery

    def proof(self, token: object, *, expected_purpose: TokenPurpose) -> PurposeTokenProof | None:
        """Return a storage proof after one HMAC work class, or generic invalid.

        Every rejection costs the same HMAC work, so timing does not separate a
        malformed token from a well-formed one for another purpose.

        Args:
            token: The presented token, of any type.
            expected_purpose: The namespace the token must be bound to.

        Returns:
            The storage-facing proof, or ``None`` for any rejection.
        """
        if expected_purpose.__class__ is not TokenPurpose:
            msg = "Expected purpose token namespace must be a TokenPurpose"
            raise ValueError(msg)
        parsed = self._codecs[expected_purpose].parse(token)
        if parsed is None:
            return None
        return PurposeTokenProof(token_id=parsed.token_id, digest=parsed.digest, purpose=expected_purpose)


def approved_return_url(value: object) -> bool:
    if (
        not isinstance(value, str)
        or value.__class__ is not str
        or not value.strip()
        or any(ord(character) < ASCII_CONTROL_LIMIT for character in value)
    ):
        return False
    parsed = urlsplit(value)
    return (
        parsed.scheme in {"http", "https"}
        and bool(parsed.netloc)
        and parsed.username is None
        and parsed.password is None
        and not parsed.fragment
    )


def _validate_pending_token_issue(issue: "PendingTokenIssue | TokenIssue") -> None:
    if (
        issue.purpose.__class__ is not TokenPurpose
        or not valid_identifier(issue.token_id, prefix=f"{issue.purpose.value}_")
        or issue.digest.__class__ is not bytes
        or len(issue.digest) != DIGEST_BYTES
        or issue.maximum_attempts.__class__ is not int
        or not 1 <= issue.maximum_attempts <= MAXIMUM_TOKEN_ATTEMPTS
    ):
        msg = "Invalid pending purpose token issue"
        raise ValueError(msg)
    try:
        aware_utc_time(issue.expires_at)
    except (AttributeError, ValueError):
        msg = "Pending purpose token expiry must be timezone-aware"
        raise ValueError(msg) from None

"""Local access-token issuing and bearer identity resolution."""

from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from typing import TYPE_CHECKING, Generic, Literal, Protocol, TypeVar, cast, runtime_checkable
from unicodedata import normalize

from litestar.exceptions import ImproperlyConfiguredException

from litestar_security.accounts._internal import (
    ASCII_CONTROL_LIMIT,
    aware_utc_time,
    new_event_id,
    utc_now,
    valid_compact_jwt,
    valid_security_epoch,
)
from litestar_security.accounts._records import LocalAccountState
from litestar_security.accounts._stores import AccountLookup, SecurityEpochStore, SecurityEpochValidator
from litestar_security.authentication import (
    Authenticated,
    AuthenticationOutcome,
    InvalidCredentials,
    VerificationUnavailable,
)
from litestar_security.context import AuthenticationEvidence, AuthorizationSnapshot, Principal
from litestar_security.providers.jwt import (
    JWTClaims,
    JWTValidationConfig,
    JWTVerifier,
    TokenSigner,
    build_access_token_claims,
)

if TYPE_CHECKING:
    from collections.abc import Callable
    from collections.abc import Set as AbstractSet


__all__ = ("AccessTokenRevocationStore", "LocalAccessToken", "LocalAccessTokenIssuer", "LocalBearerIdentityResolver")

UserT = TypeVar("UserT")
DEFAULT_ACCESS_TOKEN_LIFETIME = timedelta(minutes=10)
DEFAULT_LOCAL_CLIENT_ID = "local"
_MINIMUM_ACCESS_TOKEN_LIFETIME = timedelta(seconds=30)
_MAXIMUM_ACCESS_TOKEN_LIFETIME = timedelta(hours=1)


@runtime_checkable
class AccessTokenRevocationStore(Protocol):
    """Application lookup for revocations of individual local access tokens."""

    async def is_access_token_revoked(self, jti: str, *, subject: str) -> bool | VerificationUnavailable:
        """Report whether the validated token identifier is revoked for the subject."""
        ...  # pragma: no cover


@dataclass(frozen=True, slots=True)
class LocalAccessToken:
    """Secret-safe response from one local access-token issuance."""

    access_token: str = field(repr=False)
    expires_in: int
    token_type: Literal["Bearer"] = field(default="Bearer", init=False)

    def __post_init__(self) -> None:
        """Require one compact credential and a bounded whole-second lifetime."""
        token_value: object = self.access_token
        if (
            not valid_compact_jwt(token_value)
            or self.expires_in.__class__ is not int
            or not int(_MINIMUM_ACCESS_TOKEN_LIFETIME.total_seconds())
            <= self.expires_in
            <= int(_MAXIMUM_ACCESS_TOKEN_LIFETIME.total_seconds())
        ):
            msg = "Local access token requires a compact credential and bounded expiry"
            raise ValueError(msg)


@dataclass(frozen=True, slots=True)
class LocalAccessTokenIssuer(Generic[UserT]):
    """Issue local access tokens by signing a minimal server-owned claim set.

    Every claim is chosen here rather than taken from the caller, so a token can only
    describe the account it was issued for.
    """

    signer: TokenSigner = field(repr=False)
    issuer: str
    audience: str
    client_id: str = DEFAULT_LOCAL_CLIENT_ID
    lifetime: timedelta = DEFAULT_ACCESS_TOKEN_LIFETIME
    clock: "Callable[[], datetime]" = field(default=utc_now, repr=False, compare=False)
    token_ids: "Callable[[], str]" = field(default=new_event_id, repr=False, compare=False)

    def __post_init__(self) -> None:
        """Validate server-owned claims and the configured access-token lifetime."""
        signer_value: object = object.__getattribute__(self, "signer")
        clock_value: object = object.__getattribute__(self, "clock")
        token_ids_value: object = object.__getattribute__(self, "token_ids")
        if not isinstance(signer_value, TokenSigner):
            msg = "Local access-token issuer signer must implement TokenSigner"
            raise ImproperlyConfiguredException(detail=msg)
        for value, name in ((self.issuer, "issuer"), (self.audience, "audience"), (self.client_id, "client id")):
            if not _strict_claim_text(value):
                msg = f"Local access-token {name} must be non-empty normalized text"
                raise ImproperlyConfiguredException(detail=msg)
        validate_access_token_lifetime(self.lifetime)
        if not callable(clock_value) or not callable(token_ids_value):
            msg = "Local access-token clock and token id factory must be callable"
            raise ImproperlyConfiguredException(detail=msg)

    async def issue(
        self,
        account: LocalAccountState[UserT],
        *,
        scopes: "AbstractSet[str]" = frozenset(),
        evidence: AuthenticationEvidence | None = None,
        now: datetime | None = None,
    ) -> LocalAccessToken | InvalidCredentials | VerificationUnavailable:
        """Issue one short-lived epoch-bound token without serializing application data.

        The token carries only server-owned claims. Application user data stays
        out of it, so a leaked token reveals nothing beyond the account binding.

        Args:
            account: The authenticated account to issue for.
            scopes: The scopes to record on the token.
            evidence: Verified authentication assurance to preserve in the access token.
            now: Override the clock, for tests and replayable issuance.

        Returns:
            The signed token and its lifetime, ``InvalidCredentials`` when the
            account may not be issued for, or ``VerificationUnavailable`` when
            signing or an epoch read failed.
        """
        account_value: object = account
        if (
            not isinstance(account_value, LocalAccountState)  # pyright: ignore[reportUnnecessaryIsInstance] - defend runtime port boundary
            or not account_value.active
            or not account_value.verified
        ):
            return InvalidCredentials()
        try:
            issued_at = aware_utc_time(self.clock() if now is None else now)
            token_id = self.token_ids()
        except Exception:  # noqa: BLE001 - application port failures become one sanitized outcome
            return VerificationUnavailable()
        try:
            claims = build_access_token_claims(
                issuer=self.issuer,
                audience=self.audience,
                subject=account_value.account_id,
                client_id=self.client_id,
                security_epoch=account_value.security_epoch,
                now=issued_at,
                lifetime=self.lifetime,
                scopes=scopes,
                methods=evidence.methods if evidence is not None else frozenset(),
                traits=evidence.traits if evidence is not None else frozenset(),
                amr=evidence.amr if evidence is not None else (),
                authenticated_at=evidence.authenticated_at if evidence is not None else None,
                jti=token_id,
            )
        except (TypeError, ValueError):
            return InvalidCredentials()
        try:
            token = await self.signer.sign(claims, now=issued_at)
            return LocalAccessToken(access_token=token, expires_in=int(self.lifetime.total_seconds()))
        except Exception:  # noqa: BLE001 - application port failures become one sanitized outcome
            return VerificationUnavailable()


@dataclass(slots=True)
class LocalAccessVerifier:
    """Promote only application-issued local scopes into authorization grants."""

    config: JWTValidationConfig
    verifier: JWTVerifier[JWTClaims] = field(repr=False)

    async def verify(self, token: str, *, now: datetime) -> AuthenticationOutcome[JWTClaims]:
        outcome = await self.verifier.verify(token, now=now)
        if not isinstance(outcome, Authenticated):
            return outcome
        methods = self._claim_set(outcome.claims.raw.get("amr"))
        traits = self._claim_set(outcome.claims.raw.get("security_traits"))
        authenticated_at = self._claim_authentication_time(
            outcome.claims.raw.get("auth_time"), fallback=outcome.claims.issued_at
        )
        if methods is None or traits is None or authenticated_at is None:
            return InvalidCredentials()
        return replace(
            outcome,
            evidence=replace(
                outcome.evidence,
                authenticated_at=authenticated_at,
                methods=methods,
                traits=traits,
                amr=tuple(sorted(methods)),
            ),
            grants=AuthorizationSnapshot(scopes=outcome.claims.scopes),
        )

    @staticmethod
    def _claim_set(value: object) -> frozenset[str] | None:
        if value is None:
            return frozenset()
        if not isinstance(value, (list, tuple)):
            return None
        values = cast("list[object] | tuple[object, ...]", value)
        if any(not _strict_claim_text(item) for item in values):
            return None
        normalized = frozenset(cast("list[str] | tuple[str, ...]", values))
        return normalized if len(normalized) == len(values) else None

    @staticmethod
    def _claim_authentication_time(value: object, *, fallback: datetime) -> datetime | None:
        if value is None:
            return fallback
        if isinstance(value, bool) or not isinstance(value, int):
            return None
        try:
            return datetime.fromtimestamp(value, tz=fallback.tzinfo)
        except (OverflowError, OSError, ValueError):
            return None


@dataclass(frozen=True, slots=True)
class LocalBearerIdentityResolver(Generic[UserT]):
    """Resolve verified local JWT claims through exact account and epoch state."""

    accounts: AccountLookup[UserT] = field(repr=False)
    revocation: AccessTokenRevocationStore | None = field(default=None, repr=False, compare=False)
    _epochs: SecurityEpochValidator = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        """Require account and authoritative security-epoch lookup capabilities."""
        accounts_value: object = object.__getattribute__(self, "accounts")
        if not isinstance(accounts_value, AccountLookup) or not isinstance(accounts_value, SecurityEpochStore):
            msg = "Local bearer resolver accounts must implement AccountLookup and SecurityEpochStore"
            raise ImproperlyConfiguredException(detail=msg)
        revocation: object = object.__getattribute__(self, "revocation")
        if revocation is not None and not isinstance(revocation, AccessTokenRevocationStore):
            msg = "Local access-token revocation must implement AccessTokenRevocationStore"
            raise ImproperlyConfiguredException(detail=msg)
        object.__setattr__(self, "_epochs", SecurityEpochValidator(store=cast("SecurityEpochStore", accounts_value)))

    async def resolve(self, claims: JWTClaims) -> Principal[UserT] | InvalidCredentials | VerificationUnavailable:
        """Return a principal only for an active account at the exact current epoch.

        Args:
            claims: The verified claims from the local bearer token.

        Returns:
            The principal, ``InvalidCredentials`` when the account is inactive or
            the epoch has moved on, or ``VerificationUnavailable`` when a lookup failed.
        """
        epoch = claims.raw.get("se")
        if claims.subject is None or not valid_security_epoch(epoch):
            return InvalidCredentials()
        try:
            account = await self.accounts.get_by_id(claims.subject)
        except Exception:  # noqa: BLE001 - application port failures become one sanitized outcome
            return VerificationUnavailable()
        if (
            account is None
            or account.account_id != claims.subject
            or not account.active
            or not account.verified
            or account.security_epoch != epoch
        ):
            return InvalidCredentials()
        epoch_result = await self._epochs.validate(claims.subject, cast("int", epoch))
        if epoch_result is not None:
            return epoch_result
        revocation_result = await self._check_revocation(claims, subject=claims.subject)
        if revocation_result is not None:
            return revocation_result
        return Principal(id=account.account_id, display_name=account.display_name, user=account.user)

    async def _check_revocation(
        self, claims: JWTClaims, *, subject: str
    ) -> InvalidCredentials | VerificationUnavailable | None:
        if self.revocation is None:
            return None
        if claims.token_id is None:
            return InvalidCredentials()
        try:
            revoked = await self.revocation.is_access_token_revoked(claims.token_id, subject=subject)
        except Exception:  # noqa: BLE001 - port failures become one sanitized outcome
            return VerificationUnavailable()
        if revoked is False:
            return None
        return InvalidCredentials() if revoked is True else VerificationUnavailable()


def validate_access_token_lifetime(value: object) -> None:
    if not isinstance(value, timedelta):
        msg = "Local access-token lifetime must be a timedelta"
        raise ImproperlyConfiguredException(detail=msg)
    if value < _MINIMUM_ACCESS_TOKEN_LIFETIME:
        msg = "Local access-token lifetime must be at least 30 seconds"
        raise ImproperlyConfiguredException(detail=msg)
    if value > _MAXIMUM_ACCESS_TOKEN_LIFETIME:
        msg = "Local access-token lifetime must be at most one hour"
        raise ImproperlyConfiguredException(detail=msg)
    if value.microseconds:
        msg = "Local access-token lifetime must use whole seconds"
        raise ImproperlyConfiguredException(detail=msg)


def _strict_claim_text(value: object) -> bool:
    return (
        isinstance(value, str)
        and value.__class__ is str
        and bool(value)
        and value == value.strip()
        and normalize("NFC", value) == value
        and all(not character.isspace() and ord(character) >= ASCII_CONTROL_LIMIT for character in value)
    )

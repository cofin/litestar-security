"""Project-owned WebAuthn challenge, credential, and service boundary."""

import json
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from enum import Enum
from functools import partial
from hashlib import sha256
from hmac import compare_digest
from math import isfinite
from secrets import token_bytes
from typing import Protocol, TypeVar, cast, runtime_checkable
from urllib.parse import urlsplit

from litestar.exceptions import ImproperlyConfiguredException
from litestar.stores.base import Store

from litestar_security._internal import encode_base64url, exact_int
from litestar_security._store import _SecurityStore, coerce_store
from litestar_security._validation import loads_bounded_json_object
from litestar_security.accounts._internal import (
    aware_utc_time,
    decode_random_unbounded,
    encode_random,
    new_event_id,
    strict_context_text,
    utc_now,
)
from litestar_security.accounts._operations import (
    OUTCOME_CLONE_RISK,
    OUTCOME_CREATED,
    OUTCOME_REVOKED,
    OUTCOME_VERIFIED,
    PASSKEY_ASSERT,
    PASSKEY_REGISTER_VERIFY,
    PASSKEY_REMOVE,
)
from litestar_security.accounts._records import (
    CredentialState,
    NoOpSecurityEventSink,
    RevokeLoginMethodOutcome,
    SecurityEvent,
    SecurityEventSink,
    emit_security_event,
)
from litestar_security.accounts._stores import CredentialStore
from litestar_security.authentication import InvalidCredentials, VerificationUnavailable
from litestar_security.context import AuthenticationEvidence
from litestar_security.typing import ensure_webauthn
from litestar_security.workers import WorkerLimiter, run_in_worker

__all__ = (
    "AttestationTrustMapper",
    "AuthenticationVerification",
    "CloneRiskPolicy",
    "PasskeyAssertionStatus",
    "PasskeyCredential",
    "PasskeyMetadata",
    "PasskeyService",
    "PyWebAuthnVerifier",
    "RegistrationVerification",
    "UserVerification",
    "VerifiedPasskeyAuthentication",
    "WebAuthnChallenge",
    "WebAuthnOptions",
    "WebAuthnVerificationError",
    "WebAuthnVerifier",
)

_CHALLENGE_BYTES = 32
_MAXIMUM_CHALLENGE_TTL = timedelta(minutes=10)
_DEFAULT_CHALLENGE_TTL = timedelta(minutes=5)
_DEFAULT_ALGORITHMS = (-8, -7, -257)
_SUPPORTED_ALGORITHMS = frozenset(_DEFAULT_ALGORITHMS)
_WEBAUTHN_NAMESPACE = "webauthn"
_PASSKEY_LOOKUP_PREFIX = "passkey:"
_MAX_CHALLENGE_JSON_BYTES = 8_192
_APPLICATION_ROOT_VERIFYING_FORMATS: frozenset[str] = frozenset({"fido-u2f", "packed", "tpm"})
WorkerT = TypeVar("WorkerT")


class UserVerification(str, Enum):
    """WebAuthn user-verification policy."""

    REQUIRED = "required"
    PREFERRED = "preferred"
    DISCOURAGED = "discouraged"


class PasskeyAssertionStatus(str, Enum):
    """Atomic assertion-recording outcome."""

    RECORDED = "recorded"
    CONFLICT = "conflict"
    CLONE_RISK = "clone_risk"


class CloneRiskPolicy(str, Enum):
    """Response to a suspicious non-increasing non-zero counter."""

    REJECT = "reject"
    AUDIT_ONLY = "audit_only"


class WebAuthnVerificationError(ValueError):
    """Sanitized dependency-boundary rejection."""


@runtime_checkable
class AttestationTrustMapper(Protocol):
    """Explicit application policy for assigning hardware-backed trust."""

    def root_certificates(self) -> Mapping[str, Sequence[bytes]]:
        """Return format-specific PEM roots used during attestation verification.

        Implementations must return only application-trusted root certificates;
        an empty mapping cannot establish hardware-backed assurance.

        Returns:
            Attestation-format names mapped to trusted PEM root certificates.
        """
        ...  # pragma: no cover

    def trusted(self, verification: "RegistrationVerification") -> bool:
        """Return whether a fully verified attestation is hardware-backed.

        Implementations must derive trust only from verified attestation
        metadata and their own explicit trust policy.

        Args:
            verification: The dependency-neutral verified registration result.

        Returns:
            Whether the credential may receive the ``hardware-backed`` trait.
        """
        ...  # pragma: no cover


@dataclass(frozen=True, slots=True)
class WebAuthnChallenge:
    """Digest-only one-time ceremony record."""

    challenge_digest: bytes = field(repr=False)
    binding_digest: bytes = field(repr=False)
    purpose: str
    account_id: str | None
    rp_id: str
    origins: tuple[str, ...]
    user_verification: UserVerification
    algorithms: tuple[int, ...]
    expires_at: datetime

    def __post_init__(self) -> None:
        """Validate fixed digests, exact relying-party values, and UTC expiry."""
        challenge_digest = cast("object", self.challenge_digest)
        binding_digest = cast("object", self.binding_digest)
        expires_at = aware_utc_time(self.expires_at)
        valid_account_id = (
            self.purpose == "authentication" if self.account_id is None else strict_context_text(self.account_id)
        )
        if (
            not isinstance(challenge_digest, bytes)
            or len(challenge_digest) != sha256().digest_size
            or not isinstance(binding_digest, bytes)
            or len(binding_digest) != sha256().digest_size
            or not strict_context_text(self.purpose)
            or not valid_account_id
            or not strict_context_text(self.rp_id)
            or not self.origins
            or not all(strict_context_text(origin) for origin in self.origins)
        ):
            message = "WebAuthn challenge requires exact digest and relying-party bindings"
            raise ValueError(message)
        object.__setattr__(self, "expires_at", expires_at)
        object.__setattr__(self, "origins", tuple(self.origins))
        object.__setattr__(self, "algorithms", tuple(self.algorithms))


@dataclass(frozen=True, slots=True)
class WebAuthnOptions:
    """Project-owned JSON ceremony options with reveal-once challenge."""

    challenge: str
    json: str = field(repr=False)
    expires_at: datetime


@dataclass(frozen=True, slots=True)
class RegistrationVerification:
    """Dependency-neutral verified registration result."""

    credential_id: bytes
    public_key: bytes = field(repr=False)
    sign_count: int
    backup_eligible: bool
    backup_state: bool
    user_verified: bool
    aaguid: str
    attestation_format: str
    attestation_chain_verified: bool


@dataclass(frozen=True, slots=True)
class AuthenticationVerification:
    """Dependency-neutral verified assertion result."""

    credential_id: bytes
    sign_count: int
    backup_eligible: bool
    backup_state: bool
    user_verified: bool


@dataclass(frozen=True, slots=True)
class VerifiedPasskeyAuthentication:
    """Resolved account and normalized assurance from a verified passkey assertion."""

    account_id: str
    evidence: AuthenticationEvidence


@dataclass(frozen=True, slots=True)
class PasskeyCredential:
    """Stored passkey metadata and opaque public verification key."""

    credential_id: bytes
    account_id: str
    public_key: bytes = field(repr=False)
    sign_count: int
    backup_eligible: bool
    backup_state: bool
    user_verified: bool
    aaguid: str
    attestation_format: str
    created_at: datetime
    version: int = 0
    display_name: str | None = None
    suspect: bool = False
    last_used_at: datetime | None = None
    hardware_backed: bool = False

    def __post_init__(self) -> None:
        """Validate strict ownership, flags, counters, and metadata."""
        credential_id = cast("object", self.credential_id)
        public_key = cast("object", self.public_key)
        created_at = aware_utc_time(self.created_at)
        last_used_at = aware_utc_time(self.last_used_at) if self.last_used_at is not None else None
        if (
            not isinstance(credential_id, bytes)
            or not credential_id
            or not isinstance(public_key, bytes)
            or not public_key
            or not strict_context_text(self.account_id)
            or self.sign_count.__class__ is not int
            or self.sign_count < 0
            or self.version.__class__ is not int
            or self.version < 0
            or self.backup_eligible.__class__ is not bool
            or self.backup_state.__class__ is not bool
            or self.user_verified.__class__ is not bool
            or self.suspect.__class__ is not bool
            or self.hardware_backed.__class__ is not bool
            or (not self.backup_eligible and self.backup_state)
        ):
            message = "Passkey credential requires valid ownership, key, counter, and backup flags"
            raise ValueError(message)
        object.__setattr__(self, "created_at", created_at)
        object.__setattr__(self, "last_used_at", last_used_at)


@dataclass(frozen=True, slots=True)
class PasskeyMetadata:
    """Safe credential metadata for account-management responses."""

    credential_id: str
    display_name: str | None
    backup_eligible: bool
    backup_state: bool
    suspect: bool
    created_at: datetime
    last_used_at: datetime | None


@runtime_checkable
class WebAuthnVerifier(Protocol):
    """Synchronous cryptographic adapter used outside guards and request policy."""

    def registration_options(self, **kwargs: object) -> str:
        """Build browser registration JSON from project-validated arguments.

        Args:
            **kwargs: Exact relying-party, user, challenge, timeout, attestation,
                verification, and algorithm values.

        Returns:
            Browser-compatible registration-options JSON.

        Raises:
            WebAuthnVerificationError: If the adapter cannot build valid options.
        """
        ...  # pragma: no cover

    def authentication_options(self, **kwargs: object) -> str:
        """Build browser authentication JSON from validated arguments.

        Args:
            **kwargs: Exact relying-party, challenge, timeout, and verification values.

        Returns:
            Browser-compatible authentication-options JSON.

        Raises:
            WebAuthnVerificationError: If the adapter cannot build valid options.
        """
        ...  # pragma: no cover

    def registration_challenge(self, response: str) -> bytes:
        """Extract the client challenge before one-time consumption.

        Args:
            response: The browser credential response JSON.

        Returns:
            The decoded client challenge.

        Raises:
            WebAuthnVerificationError: If the response cannot be parsed safely.
        """
        ...  # pragma: no cover

    def authentication_challenge(self, response: str) -> bytes:
        """Extract the assertion challenge before one-time consumption.

        Args:
            response: The browser assertion response JSON.

        Returns:
            The decoded assertion challenge.

        Raises:
            WebAuthnVerificationError: If the response cannot be parsed safely.
        """
        ...  # pragma: no cover

    def credential_id(self, response: str) -> bytes:
        """Extract an assertion credential identifier.

        Args:
            response: The browser assertion response JSON.

        Returns:
            The decoded opaque credential identifier.

        Raises:
            WebAuthnVerificationError: If the response cannot be parsed safely.
        """
        ...  # pragma: no cover

    def verify_registration(self, **kwargs: object) -> RegistrationVerification:
        """Perform exact registration verification.

        Args:
            **kwargs: The response and exact stored ceremony bindings.

        Returns:
            A dependency-neutral verified registration result.

        Raises:
            WebAuthnVerificationError: If any cryptographic or binding check fails.
        """
        ...  # pragma: no cover

    def verify_authentication(self, **kwargs: object) -> AuthenticationVerification:
        """Perform exact assertion verification.

        Args:
            **kwargs: The response, credential, and exact stored ceremony bindings.

        Returns:
            A dependency-neutral verified assertion result.

        Raises:
            WebAuthnVerificationError: If any cryptographic or binding check fails.
        """
        ...  # pragma: no cover


@dataclass(frozen=True, slots=True)
class PyWebAuthnVerifier:
    """Private adapter over the pinned py-webauthn API."""

    def __post_init__(self) -> None:
        """Require the optional [passkeys] extra when instantiating the default verifier."""
        ensure_webauthn()

    def registration_options(self, **kwargs: object) -> str:
        """Build registration options with project-validated arguments."""
        from webauthn import generate_registration_options, options_to_json  # noqa: PLC0415
        from webauthn.helpers.cose import COSEAlgorithmIdentifier  # noqa: PLC0415
        from webauthn.helpers.structs import (  # noqa: PLC0415
            AttestationConveyancePreference,
            AuthenticatorSelectionCriteria,
            ResidentKeyRequirement,
            UserVerificationRequirement,
        )

        try:
            options = generate_registration_options(
                rp_id=cast("str", kwargs["rp_id"]),
                rp_name=cast("str", kwargs["rp_name"]),
                user_name=cast("str", kwargs["user_name"]),
                user_id=cast("str", kwargs["account_id"]).encode(),
                challenge=cast("bytes", kwargs["challenge"]),
                timeout=cast("int", kwargs["timeout_ms"]),
                attestation=(
                    AttestationConveyancePreference.DIRECT
                    if kwargs.get("attestation") is True
                    else AttestationConveyancePreference.NONE
                ),
                authenticator_selection=AuthenticatorSelectionCriteria(
                    resident_key=ResidentKeyRequirement.PREFERRED,
                    user_verification=UserVerificationRequirement(cast("str", kwargs["user_verification"])),
                ),
                supported_pub_key_algs=[
                    COSEAlgorithmIdentifier(value) for value in cast("Sequence[int]", kwargs["algorithms"])
                ],
            )
            return options_to_json(options)
        except Exception as exc:
            raise WebAuthnVerificationError from exc

    def authentication_options(self, **kwargs: object) -> str:
        """Build authentication options with project-validated arguments."""
        from webauthn import generate_authentication_options, options_to_json  # noqa: PLC0415
        from webauthn.helpers.structs import UserVerificationRequirement  # noqa: PLC0415

        try:
            options = generate_authentication_options(
                rp_id=cast("str", kwargs["rp_id"]),
                challenge=cast("bytes", kwargs["challenge"]),
                timeout=cast("int", kwargs["timeout_ms"]),
                user_verification=UserVerificationRequirement(cast("str", kwargs["user_verification"])),
            )
            return options_to_json(options)
        except Exception as exc:
            raise WebAuthnVerificationError from exc

    def registration_challenge(self, response: str) -> bytes:
        """Extract registration client data through the pinned parser."""
        from webauthn.helpers import parse_client_data_json, parse_registration_credential_json  # noqa: PLC0415

        try:
            parsed = parse_registration_credential_json(response)
            return parse_client_data_json(bytes(parsed.response.client_data_json)).challenge
        except Exception as exc:
            raise WebAuthnVerificationError from exc

    def authentication_challenge(self, response: str) -> bytes:
        """Extract authentication client data through the pinned parser."""
        from webauthn.helpers import parse_authentication_credential_json, parse_client_data_json  # noqa: PLC0415

        try:
            parsed = parse_authentication_credential_json(response)
            return parse_client_data_json(bytes(parsed.response.client_data_json)).challenge
        except Exception as exc:
            raise WebAuthnVerificationError from exc

    def credential_id(self, response: str) -> bytes:
        """Extract the raw assertion credential identifier."""
        from webauthn.helpers import parse_authentication_credential_json  # noqa: PLC0415

        try:
            return bytes(parse_authentication_credential_json(response).raw_id)
        except Exception as exc:
            raise WebAuthnVerificationError from exc

    def verify_registration(self, **kwargs: object) -> RegistrationVerification:
        """Verify registration and project the dependency result."""
        from webauthn import verify_registration_response  # noqa: PLC0415
        from webauthn.helpers import parse_attestation_object, parse_registration_credential_json  # noqa: PLC0415
        from webauthn.helpers.cose import COSEAlgorithmIdentifier  # noqa: PLC0415
        from webauthn.helpers.structs import AttestationFormat, CredentialDeviceType  # noqa: PLC0415

        try:
            credential = parse_registration_credential_json(cast("str", kwargs["response"]))
            attestation = parse_attestation_object(bytes(credential.response.attestation_object))
            root_certificates = {
                AttestationFormat(format_name): list(certificates)
                for format_name, certificates in cast(
                    "Mapping[str, Sequence[bytes]]", kwargs.get("root_certificates", {})
                ).items()
            }
            verified = verify_registration_response(
                credential=credential,
                expected_challenge=cast("bytes", kwargs["challenge"]),
                expected_rp_id=cast("str", kwargs["rp_id"]),
                expected_origin=list(cast("Sequence[str]", kwargs["origins"])),
                require_user_presence=True,
                require_user_verification=cast("bool", kwargs["require_user_verification"]),
                supported_pub_key_algs=[
                    COSEAlgorithmIdentifier(value) for value in cast("Sequence[int]", kwargs["algorithms"])
                ],
                pem_root_certs_bytes_by_fmt=root_certificates,
            )
        except Exception as exc:
            raise WebAuthnVerificationError from exc
        return RegistrationVerification(
            credential_id=bytes(verified.credential_id),
            public_key=bytes(verified.credential_public_key),
            sign_count=verified.sign_count,
            backup_eligible=verified.credential_device_type is CredentialDeviceType.MULTI_DEVICE,
            backup_state=verified.credential_backed_up,
            user_verified=verified.user_verified,
            aaguid=verified.aaguid,
            attestation_format=verified.fmt.value,
            attestation_chain_verified=(
                verified.fmt.value in _APPLICATION_ROOT_VERIFYING_FORMATS
                and bool(root_certificates.get(verified.fmt))
                and bool(attestation.att_stmt.x5c)
            ),
        )

    def verify_authentication(self, **kwargs: object) -> AuthenticationVerification:
        """Verify assertion and project the dependency result."""
        from webauthn import verify_authentication_response  # noqa: PLC0415
        from webauthn.helpers.structs import CredentialDeviceType  # noqa: PLC0415

        try:
            verified = verify_authentication_response(
                credential=cast("str", kwargs["response"]),
                expected_challenge=cast("bytes", kwargs["challenge"]),
                expected_rp_id=cast("str", kwargs["rp_id"]),
                expected_origin=list(cast("Sequence[str]", kwargs["origins"])),
                credential_public_key=cast("bytes", kwargs["public_key"]),
                credential_current_sign_count=cast("int", kwargs["current_sign_count"]),
                require_user_verification=cast("bool", kwargs["require_user_verification"]),
            )
        except Exception as exc:
            raise WebAuthnVerificationError from exc
        return AuthenticationVerification(
            credential_id=bytes(verified.credential_id),
            sign_count=verified.new_sign_count,
            backup_eligible=verified.credential_device_type is CredentialDeviceType.MULTI_DEVICE,
            backup_state=verified.credential_backed_up,
            user_verified=verified.user_verified,
        )


@dataclass(slots=True)
class PasskeyService:
    """Run bound one-time WebAuthn registration and authentication ceremonies."""

    credentials: CredentialStore
    store: Store | _SecurityStore
    rp_id: str
    rp_name: str
    origins: tuple[str, ...]
    user_verification: UserVerification = UserVerification.REQUIRED
    algorithms: tuple[int, ...] = _DEFAULT_ALGORITHMS
    challenge_ttl: timedelta = _DEFAULT_CHALLENGE_TTL
    verifier: WebAuthnVerifier = field(default_factory=PyWebAuthnVerifier, repr=False)
    clock: Callable[[], datetime] = field(default=utc_now, repr=False, compare=False)
    challenge_entropy: Callable[[int], bytes] = field(default=token_bytes, repr=False, compare=False)
    clone_risk_policy: CloneRiskPolicy = CloneRiskPolicy.REJECT
    allow_insecure_localhost: bool = False
    worker_limiter: WorkerLimiter = field(default_factory=lambda: WorkerLimiter(32), repr=False, compare=False)
    worker_timeout: float = 10.0
    attestation_trust: AttestationTrustMapper | None = field(default=None, repr=False, compare=False)
    events: SecurityEventSink = field(default_factory=NoOpSecurityEventSink, repr=False, compare=False)
    event_ids: Callable[[], str] = field(default=new_event_id, repr=False, compare=False)
    discoverable_authentication: bool = True
    _store: _SecurityStore = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        """Validate structural capabilities and exact relying-party configuration."""
        credentials = cast("object", self.credentials)
        verifier = cast("object", self.verifier)
        worker_limiter = cast("object", self.worker_limiter)
        attestation_trust = cast("object", self.attestation_trust)
        self.origins = tuple(self.origins)
        self.algorithms = tuple(self.algorithms)
        if not isinstance(credentials, CredentialStore):
            message = "Passkey service credentials must implement CredentialStore"
            raise ImproperlyConfiguredException(detail=message)
        if not callable(cast("object", self.clock)):
            message = "Passkey service clock must be callable"
            raise ImproperlyConfiguredException(detail=message)
        self._store = coerce_store(self.store, clock=self.clock, label="Passkey service store")
        if not isinstance(verifier, WebAuthnVerifier):
            message = "Passkey service verifier must implement WebAuthnVerifier"
            raise ImproperlyConfiguredException(detail=message)
        if not isinstance(worker_limiter, WorkerLimiter):
            message = "Passkey service worker limiter must be a WorkerLimiter"
            raise ImproperlyConfiguredException(detail=message)
        if attestation_trust is not None and not isinstance(attestation_trust, AttestationTrustMapper):
            message = "Passkey attestation trust must implement AttestationTrustMapper"
            raise ImproperlyConfiguredException(detail=message)
        if (
            not strict_context_text(self.rp_id)
            or not strict_context_text(self.rp_name)
            or not self.origins
            or not all(strict_context_text(origin) for origin in self.origins)
            or not timedelta() < self.challenge_ttl <= _MAXIMUM_CHALLENGE_TTL
            or not self.algorithms
            or len(frozenset(self.algorithms)) != len(self.algorithms)
            or not all(algorithm in _SUPPORTED_ALGORITHMS for algorithm in self.algorithms)
            or self.allow_insecure_localhost.__class__ is not bool
            or self.discoverable_authentication.__class__ is not bool
            or self.worker_timeout.__class__ not in {int, float}
            or not isfinite(self.worker_timeout)
            or self.worker_timeout <= 0
        ):
            message = "Passkey service requires exact relying-party, origin, algorithm, and expiry configuration"
            raise ImproperlyConfiguredException(detail=message)
        if not all(
            self._valid_origin(origin, self.rp_id, allow_insecure_localhost=self.allow_insecure_localhost)
            for origin in self.origins
        ):
            message = (
                "Passkey origins must be exact HTTPS RP origins or explicitly enabled localhost development origins"
            )
            raise ImproperlyConfiguredException(detail=message)

    async def begin_registration(
        self, account_id: str, *, user_name: str, binding: bytes
    ) -> WebAuthnOptions | VerificationUnavailable:
        """Create bound registration options and persist only the challenge digest."""
        return await self._begin(
            account_id=account_id,
            binding=binding,
            purpose="registration",
            options=lambda challenge: self.verifier.registration_options(
                challenge=challenge,
                rp_id=self.rp_id,
                rp_name=self.rp_name,
                account_id=account_id,
                user_name=user_name,
                timeout_ms=int(self.challenge_ttl.total_seconds() * 1000),
                user_verification=self.user_verification.value,
                algorithms=self.algorithms,
                attestation=self.attestation_trust is not None,
            ),
        )

    async def begin_authentication(
        self, account_id: str | None = None, *, binding: bytes
    ) -> WebAuthnOptions | InvalidCredentials | VerificationUnavailable:
        """Create bound or discoverable authentication options and persist only the challenge digest.

        Omitting ``account_id`` starts a discoverable ceremony, which is refused
        with ``InvalidCredentials`` when ``discoverable_authentication`` is off.
        """
        if account_id is None and not self.discoverable_authentication:
            return InvalidCredentials()
        return await self._begin(
            account_id=account_id,
            binding=binding,
            purpose="authentication",
            options=lambda challenge: self.verifier.authentication_options(
                challenge=challenge,
                rp_id=self.rp_id,
                timeout_ms=int(self.challenge_ttl.total_seconds() * 1000),
                user_verification=self.user_verification.value,
            ),
        )

    async def verify_registration(  # noqa: PLR0911
        self, account_id: str, *, binding: bytes, response: str
    ) -> PasskeyCredential | InvalidCredentials | VerificationUnavailable:
        """Consume, verify, and atomically register one credential."""
        try:
            challenge = await self._run_worker(self.verifier.registration_challenge, response)
            now = aware_utc_time(self.clock())
            record = await self._consume_challenge(challenge, binding=binding, purpose="registration", now=now)
            if record is None or record.account_id != account_id:
                return InvalidCredentials()
            mapper = self.attestation_trust
            root_certificates: Mapping[str, Sequence[bytes]] = {}
            if mapper is not None:
                root_certificates = await self._run_worker(mapper.root_certificates)
                if not self._valid_attestation_roots(root_certificates):
                    return InvalidCredentials()
            verified = await self._run_worker(
                partial(
                    self.verifier.verify_registration,
                    response=response,
                    challenge=challenge,
                    rp_id=record.rp_id,
                    origins=record.origins,
                    require_user_verification=record.user_verification is UserVerification.REQUIRED,
                    algorithms=record.algorithms,
                    root_certificates=root_certificates,
                )
            )
            if not verified.backup_eligible and verified.backup_state:
                return InvalidCredentials()
            hardware_backed = False
            if verified.attestation_format != "none":
                trusted_roots = root_certificates.get(verified.attestation_format)
                if (
                    mapper is None
                    or not trusted_roots
                    or not verified.attestation_chain_verified
                    or await self._run_worker(mapper.trusted, verified) is not True
                ):
                    return InvalidCredentials()
                hardware_backed = True
            credential = PasskeyCredential(
                credential_id=verified.credential_id,
                account_id=account_id,
                public_key=verified.public_key,
                sign_count=verified.sign_count,
                backup_eligible=verified.backup_eligible,
                backup_state=verified.backup_state,
                user_verified=verified.user_verified,
                aaguid=verified.aaguid,
                attestation_format=verified.attestation_format,
                created_at=now,
                hardware_backed=hardware_backed,
            )
            cred_id_b64 = encode_base64url(credential.credential_id)
            credential_record = CredentialState(
                credential_id=cred_id_b64,
                account_id=account_id,
                kind="passkey",
                lookup_key=f"{_PASSKEY_LOOKUP_PREFIX}{cred_id_b64}",
                data={
                    "public_key": encode_base64url(credential.public_key),
                    "sign_count": credential.sign_count,
                    "backup_eligible": credential.backup_eligible,
                    "backup_state": credential.backup_state,
                    "user_verified": credential.user_verified,
                    "aaguid": credential.aaguid,
                    "attestation_format": credential.attestation_format,
                    "suspect": False,
                    "hardware_backed": credential.hardware_backed,
                    "last_used_at": None,
                },
                version=0,
                created_at=now,
            )
            event = SecurityEvent(
                event_id=self.event_ids(),
                occurred_at=now,
                operation=PASSKEY_REGISTER_VERIFY,
                outcome=OUTCOME_CREATED,
                account_id=account_id,
            )
            if not await self.credentials.create(credential_record, event=event):
                return InvalidCredentials()
        except WebAuthnVerificationError:
            return InvalidCredentials()
        except Exception:  # noqa: BLE001
            return VerificationUnavailable()
        await emit_security_event(
            self.events,
            SecurityEvent(
                event_id=self.event_ids(),
                occurred_at=now,
                operation=PASSKEY_REGISTER_VERIFY,
                outcome=OUTCOME_CREATED,
                account_id=account_id,
            ),
        )
        return credential

    async def authenticate(  # noqa: PLR0911
        self, account_id: str | None = None, *, binding: bytes, response: str
    ) -> VerifiedPasskeyAuthentication | InvalidCredentials | VerificationUnavailable:
        """Consume, verify, and atomically record one assertion, returning the resolved account and evidence.

        Every generated passkey route verifies through this method, so it is the
        single place to extend assertion policy.
        """
        try:
            challenge = await self._run_worker(self.verifier.authentication_challenge, response)
            credential_id = await self._run_worker(self.verifier.credential_id, response)
            now = aware_utc_time(self.clock())
            record = await self._consume_challenge(challenge, binding=binding, purpose="authentication", now=now)
            if record is None:
                return InvalidCredentials()
            cred_id_b64 = encode_base64url(credential_id)
            rec = await self.credentials.get_by_lookup("passkey", f"{_PASSKEY_LOOKUP_PREFIX}{cred_id_b64}")
            credential = self._decode_credential(rec) if rec is not None else None
            resolved_account_id = self._resolve_authentication_account(account_id, record, credential)
            if resolved_account_id is None or rec is None or credential is None:
                return InvalidCredentials()
            verified = await self._run_worker(
                partial(
                    self.verifier.verify_authentication,
                    response=response,
                    challenge=challenge,
                    rp_id=record.rp_id,
                    origins=record.origins,
                    public_key=credential.public_key,
                    current_sign_count=credential.sign_count,
                    require_user_verification=record.user_verification is UserVerification.REQUIRED,
                )
            )
            if (
                verified.credential_id != credential.credential_id
                or verified.backup_eligible != credential.backup_eligible
                or (not verified.backup_eligible and verified.backup_state)
            ):
                return InvalidCredentials()
            clone_risk = credential.sign_count > 0 and verified.sign_count <= credential.sign_count
            if not await self._record_assertion_update(
                rec,
                credential,
                sign_count=verified.sign_count,
                backup_state=verified.backup_state,
                clone_risk=clone_risk,
                now=now,
            ):
                return InvalidCredentials()
        except WebAuthnVerificationError:
            return InvalidCredentials()
        except Exception:  # noqa: BLE001
            return VerificationUnavailable()
        await self._emit_assertion_event(resolved_account_id, now=now, clone_risk=clone_risk)
        if clone_risk and self.clone_risk_policy is CloneRiskPolicy.REJECT:
            return InvalidCredentials()
        traits = {"phishing-resistant"}
        if verified.user_verified and record.user_verification is UserVerification.REQUIRED:
            traits.add("user-verified")
        if credential.hardware_backed:
            traits.add("hardware-backed")
        evidence = AuthenticationEvidence(
            mechanism="passkey",
            slot="mfa",
            authenticated_at=now,
            methods=frozenset({"passkey"}),
            traits=frozenset(traits),
            amr=("passkey",),
        )
        return VerifiedPasskeyAuthentication(account_id=resolved_account_id, evidence=evidence)

    async def verify_authentication(
        self, account_id: str, *, binding: bytes, response: str
    ) -> AuthenticationEvidence | InvalidCredentials | VerificationUnavailable:
        """Consume, verify, and atomically record one account-bound assertion.

        The returned evidence does not name an account, so this method accepts
        only a ceremony bound to ``account_id``. Use :meth:`authenticate` for
        discoverable sign-in, which returns the resolved credential owner.
        """
        if cast("object", account_id).__class__ is not str:
            return InvalidCredentials()
        result = await self.authenticate(account_id, binding=binding, response=response)
        return result.evidence if isinstance(result, VerifiedPasskeyAuthentication) else result

    async def list_credentials(self, account_id: str) -> tuple[PasskeyMetadata, ...] | VerificationUnavailable:
        """List safe credential metadata for one owner."""
        try:
            records = await self.credentials.list_for_account(account_id, kind="passkey")
            return tuple(
                self._credential_summary(self._decode_credential(rec))
                for rec in records
                if rec.account_id == account_id and rec.kind == "passkey"
            )
        except Exception:  # noqa: BLE001
            return VerificationUnavailable()

    async def rename_credential(
        self, account_id: str, credential_id: bytes, display_name: str
    ) -> PasskeyMetadata | VerificationUnavailable | None:
        """Rename one credential through its owner-checked store operation."""
        if not strict_context_text(display_name):
            return None
        try:
            cred_id_b64 = encode_base64url(credential_id)
            rec = await self.credentials.get(account_id, "passkey", cred_id_b64)
            if rec is None or rec.account_id != account_id:
                return None
            updated = replace(
                rec, display_name=display_name.strip(), version=rec.version + 1, updated_at=aware_utc_time(self.clock())
            )
            if not await self.credentials.compare_and_update(
                account_id, "passkey", cred_id_b64, expected_version=rec.version, updated=updated
            ):
                return None
            return self._credential_summary(self._decode_credential(updated))
        except Exception:  # noqa: BLE001
            return VerificationUnavailable()

    async def remove_credential(
        self, account_id: str, credential_id: bytes
    ) -> RevokeLoginMethodOutcome | VerificationUnavailable:
        """Remove one credential through the shared final-method-safe operation."""
        try:
            now = aware_utc_time(self.clock())
            cred_id_b64 = encode_base64url(credential_id)
            event = SecurityEvent(
                event_id=self.event_ids(),
                occurred_at=now,
                operation=PASSKEY_REMOVE,
                outcome=OUTCOME_REVOKED,
                account_id=account_id,
            )
            return await self.credentials.remove(
                account_id, "passkey", cred_id_b64, require_remaining=True, event=event
            )
        except Exception:  # noqa: BLE001
            return VerificationUnavailable()

    async def _record_assertion_update(
        self,
        rec: CredentialState,
        credential: PasskeyCredential,
        *,
        sign_count: int,
        backup_state: bool,
        clone_risk: bool,
        now: datetime,
    ) -> bool:
        updated_data = dict(rec.data)
        updated_data["sign_count"] = max(credential.sign_count, sign_count)
        updated_data["backup_state"] = backup_state
        updated_data["suspect"] = credential.suspect or clone_risk
        updated_data["last_used_at"] = now.isoformat()
        updated = replace(rec, data=updated_data, version=rec.version + 1, updated_at=now)
        return await self.credentials.compare_and_update(
            credential.account_id, "passkey", rec.credential_id, expected_version=rec.version, updated=updated
        )

    async def _emit_assertion_event(self, account_id: str, *, now: datetime, clone_risk: bool) -> None:
        await emit_security_event(
            self.events,
            SecurityEvent(
                event_id=self.event_ids(),
                occurred_at=now,
                operation=PASSKEY_ASSERT,
                outcome=OUTCOME_CLONE_RISK if clone_risk else OUTCOME_VERIFIED,
                account_id=account_id,
            ),
        )

    async def _run_worker(self, function: Callable[..., WorkerT], *args: object) -> WorkerT:
        return await run_in_worker(
            function, *args, limiter=self.worker_limiter, timeout=self.worker_timeout, abandon_on_cancel=True
        )

    async def _begin(
        self, *, account_id: str | None, binding: bytes, purpose: str, options: Callable[[bytes], str]
    ) -> WebAuthnOptions | VerificationUnavailable:
        try:
            now = aware_utc_time(self.clock())
            binding_digest = self._binding_digest(binding)
            challenge = self.challenge_entropy(_CHALLENGE_BYTES)
            challenge_value = cast("object", challenge)
            if not isinstance(challenge_value, bytes) or len(challenge_value) < _CHALLENGE_BYTES:
                return VerificationUnavailable()
            expires_at = now + self.challenge_ttl
            json_options = await self._run_worker(options, challenge)
            challenge_digest = sha256(challenge).digest()
            payload = json.dumps(
                {
                    "binding_digest": binding_digest.hex(),
                    "purpose": purpose,
                    "account_id": account_id,
                    "rp_id": self.rp_id,
                    "origins": list(self.origins),
                    "user_verification": self.user_verification.value,
                    "algorithms": list(self.algorithms),
                    "expires_at": expires_at.isoformat(),
                },
                separators=(",", ":"),
                sort_keys=True,
            ).encode("utf-8")
            written = await self._store.put(
                _WEBAUTHN_NAMESPACE, challenge_digest.hex(), payload, ttl=self.challenge_ttl, overwrite=False
            )
            if written is not True:
                return VerificationUnavailable()
        except Exception:  # noqa: BLE001
            return VerificationUnavailable()
        return WebAuthnOptions(challenge=encode_random(challenge), json=json_options, expires_at=expires_at)

    async def _consume_challenge(
        self, challenge: bytes, *, binding: bytes, purpose: str, now: datetime
    ) -> WebAuthnChallenge | None:
        """Atomically pop a WebAuthn challenge before verifying binding, purpose, RP ID, and expiry."""
        challenge_digest = sha256(challenge).digest()
        raw = await self._store.pop(_WEBAUTHN_NAMESPACE, challenge_digest.hex())
        if raw is None:
            return None
        record = self._decode_challenge(raw, challenge_digest=challenge_digest)
        if record is None:
            return None
        expected_binding = self._binding_digest(binding)
        if (
            record.expires_at <= now
            or record.purpose != purpose
            or record.rp_id != self.rp_id
            or not compare_digest(record.binding_digest, expected_binding)
        ):
            return None
        return record

    @staticmethod
    def _decode_challenge(raw: bytes, *, challenge_digest: bytes) -> WebAuthnChallenge | None:
        try:
            document = loads_bounded_json_object(raw, maximum_bytes=_MAX_CHALLENGE_JSON_BYTES)
            binding_hex = document.get("binding_digest")
            purpose = document.get("purpose")
            account_id = document.get("account_id")
            rp_id = document.get("rp_id")
            origins_raw = document.get("origins")
            user_verification_raw = document.get("user_verification")
            algorithms_raw = document.get("algorithms")
            expires_at_raw = document.get("expires_at")
            if (
                not isinstance(binding_hex, str)
                or not isinstance(purpose, str)
                or (account_id is not None and not isinstance(account_id, str))
                or not isinstance(rp_id, str)
                or not isinstance(origins_raw, list)
                or not isinstance(user_verification_raw, str)
                or not isinstance(algorithms_raw, list)
                or not isinstance(expires_at_raw, str)
            ):
                return None
            origin_items = cast("list[object]", origins_raw)
            algorithm_items = cast("list[object]", algorithms_raw)
            if not all(isinstance(origin, str) for origin in origin_items) or not all(
                exact_int(algorithm) for algorithm in algorithm_items
            ):
                return None
            return WebAuthnChallenge(
                challenge_digest=challenge_digest,
                binding_digest=bytes.fromhex(binding_hex),
                purpose=purpose,
                account_id=account_id,
                rp_id=rp_id,
                origins=tuple(cast("list[str]", origin_items)),
                user_verification=UserVerification(user_verification_raw),
                algorithms=tuple(cast("list[int]", algorithm_items)),
                expires_at=aware_utc_time(datetime.fromisoformat(expires_at_raw)),
            )
        except (TypeError, ValueError):
            return None

    @staticmethod
    def _decode_credential(record: CredentialState) -> PasskeyCredential:
        if record.kind != "passkey":
            raise ValueError
        data = record.data
        public_key_raw = data.get("public_key")
        aaguid_raw = data.get("aaguid")
        attestation_format_raw = data.get("attestation_format")
        last_used_raw = data.get("last_used_at")
        if (
            not isinstance(public_key_raw, str)
            or not isinstance(aaguid_raw, str)
            or not isinstance(attestation_format_raw, str)
            or (last_used_raw is not None and not isinstance(last_used_raw, str))
        ):
            raise ValueError
        last_used_at = aware_utc_time(datetime.fromisoformat(last_used_raw)) if last_used_raw is not None else None
        return PasskeyCredential(
            credential_id=decode_random_unbounded(record.credential_id),
            account_id=record.account_id,
            public_key=decode_random_unbounded(public_key_raw),
            sign_count=cast("int", data.get("sign_count")),
            backup_eligible=cast("bool", data.get("backup_eligible")),
            backup_state=cast("bool", data.get("backup_state")),
            user_verified=cast("bool", data.get("user_verified")),
            aaguid=aaguid_raw,
            attestation_format=attestation_format_raw,
            created_at=record.created_at,
            version=record.version,
            display_name=record.display_name,
            suspect=cast("bool", data.get("suspect", False)),
            last_used_at=last_used_at,
            hardware_backed=cast("bool", data.get("hardware_backed", False)),
        )

    def _resolve_authentication_account(
        self, account_id: str | None, record: WebAuthnChallenge | None, credential: PasskeyCredential | None
    ) -> str | None:
        """Return the credential owner when the ceremony's binding matches the caller's."""
        if record is None or credential is None:
            return None
        if account_id is None:
            discoverable = self.discoverable_authentication and record.account_id is None
            return credential.account_id if discoverable else None
        if record.account_id != account_id or credential.account_id != account_id:
            return None
        return account_id

    @staticmethod
    def _binding_digest(binding: bytes) -> bytes:
        value = cast("object", binding)
        if not isinstance(value, bytes) or not value:
            raise ValueError
        return sha256(value).digest()

    @staticmethod
    def _credential_summary(credential: PasskeyCredential) -> PasskeyMetadata:
        return PasskeyMetadata(
            credential_id=encode_random(credential.credential_id),
            display_name=credential.display_name,
            backup_eligible=credential.backup_eligible,
            backup_state=credential.backup_state,
            suspect=credential.suspect,
            created_at=credential.created_at,
            last_used_at=credential.last_used_at,
        )

    @classmethod
    def _valid_attestation_roots(cls, value: object) -> bool:
        if not isinstance(value, Mapping) or not value:
            return False
        roots = cast("Mapping[object, object]", value)
        return all(
            cls._valid_attestation_root_entry(format_name, certificates) for format_name, certificates in roots.items()
        )

    @staticmethod
    def _valid_attestation_root_entry(format_name: object, certificates: object) -> bool:
        if (
            not isinstance(format_name, str)
            or format_name == "none"
            or not isinstance(certificates, Sequence)
            or isinstance(certificates, (str, bytes))
        ):
            return False
        certificate_values = cast("Sequence[object]", certificates)
        return bool(certificate_values) and all(
            isinstance(certificate, bytes) and bool(certificate) for certificate in certificate_values
        )

    @staticmethod
    def _valid_origin(origin: str, rp_id: str, *, allow_insecure_localhost: bool) -> bool:
        try:
            parsed = urlsplit(origin)
            host = parsed.hostname
            port = parsed.port
        except ValueError:
            return False
        if (
            host is None
            or parsed.username is not None
            or parsed.password is not None
            or parsed.query
            or parsed.fragment
            or parsed.path not in {"", "/"}
            or (host != rp_id and not host.endswith(f".{rp_id}"))
        ):
            return False
        if parsed.scheme == "https":
            return True
        return (
            allow_insecure_localhost
            and parsed.scheme == "http"
            and host in {"localhost", "127.0.0.1", "::1"}
            and port is not None
        )

"""Typed JSON boundaries for generated MFA and passkey routes."""

from datetime import datetime
from typing import ClassVar

from litestar_security.schema import WireStruct

__all__ = (
    "PasskeyAuthenticationStart",
    "PasskeyOptions",
    "PasskeyRegistrationStart",
    "PasskeySummary",
    "PasskeyVerification",
    "RecoveryCodes",
    "StepUpAuthorization",
    "StepUpGrant",
    "StepUpVerification",
    "TOTPEnrollment",
    "TOTPProvisioning",
    "TOTPVerification",
)


class TOTPEnrollment(WireStruct, frozen=True):
    """Request a protected TOTP enrollment."""

    _redacted_fields: ClassVar[frozenset[str]] = frozenset({"step_up_grant"})

    label: str
    step_up_grant: str


class TOTPProvisioning(WireStruct, frozen=True):
    """Reveal one TOTP provisioning URI."""

    _redacted_fields: ClassVar[frozenset[str]] = frozenset({"provisioning_uri"})

    enrollment_id: str
    method_id: str
    provisioning_uri: str
    expires_at: datetime


class TOTPVerification(WireStruct, frozen=True):
    """Activate one pending TOTP enrollment."""

    _redacted_fields: ClassVar[frozenset[str]] = frozenset({"code"})

    enrollment_id: str
    code: str


class StepUpAuthorization(WireStruct, frozen=True):
    """Carry the grant authorizing one sensitive factor operation."""

    _redacted_fields: ClassVar[frozenset[str]] = frozenset({"step_up_grant"})

    step_up_grant: str


class RecoveryCodes(WireStruct, frozen=True):
    """Reveal a replacement recovery-code set once."""

    _redacted_fields: ClassVar[frozenset[str]] = frozenset({"codes"})

    codes: tuple[str, ...]


class StepUpVerification(WireStruct, frozen=True):
    """Present one configured factor for a purpose-bound grant."""

    _redacted_fields: ClassVar[frozenset[str]] = frozenset({"credential"})

    method: str
    credential: str


class StepUpGrant(WireStruct, frozen=True):
    """Return one short-lived transport-bound grant."""

    _redacted_fields: ClassVar[frozenset[str]] = frozenset({"grant"})

    grant: str
    purpose: str
    expires_at: datetime


class PasskeyRegistrationStart(WireStruct, frozen=True):
    """Request bound passkey registration options."""

    _redacted_fields: ClassVar[frozenset[str]] = frozenset({"step_up_grant"})

    user_name: str
    step_up_grant: str


class PasskeyAuthenticationStart(WireStruct, frozen=True):
    """Request passkey authentication options.

    Omit ``account_id`` to start a discoverable (usernameless) ceremony.
    """

    account_id: str | None = None


class PasskeyVerification(WireStruct, frozen=True, kw_only=True):
    """Submit one browser WebAuthn JSON response.

    Omit ``account_id`` to complete a discoverable ceremony started without one.
    """

    _redacted_fields: ClassVar[frozenset[str]] = frozenset({"response", "binding"})

    account_id: str | None = None
    response: str
    binding: str | None = None


class PasskeyOptions(WireStruct, frozen=True):
    """Carry dependency-independent WebAuthn JSON options."""

    _redacted_fields: ClassVar[frozenset[str]] = frozenset({"options", "binding"})

    options: str
    expires_at: datetime
    binding: str | None = None


class PasskeySummary(WireStruct, frozen=True):
    """Safe caller-owned credential metadata."""

    credential_id: str
    display_name: str | None
    created_at: datetime
    last_used_at: datetime | None
    backup_eligible: bool
    backup_state: bool
    suspect: bool

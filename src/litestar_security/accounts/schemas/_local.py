"""Request and response payloads for the built-in local-auth routes."""

from datetime import datetime
from typing import Annotated, ClassVar

import msgspec

from litestar_security.schema import WireStruct

__all__ = (
    "LocalAccount",
    "LocalCredentials",
    "LocalIdentifier",
    "LocalInvitationRegistration",
    "LocalMFAChallenge",
    "LocalMFACompletion",
    "LocalPasswordChange",
    "LocalPasswordReset",
    "LocalRegistration",
    "LocalSession",
    "LocalSessionList",
    "LocalToken",
    "OperationMessage",
)

_IDENTIFIER = msgspec.Meta(description="The account identifier, normally an email address.")
_NEW_PASSWORD = msgspec.Meta(description="The replacement password, checked against the configured password policy.")
_DISPLAY_NAME = msgspec.Meta(description="An optional human-readable name to store with the account.")


class LocalCredentials(WireStruct, frozen=True):
    """Password credentials accepted by generated login handlers."""

    _redacted_fields: ClassVar[frozenset[str]] = frozenset({"password"})

    identifier: Annotated[str, _IDENTIFIER]
    password: Annotated[str, msgspec.Meta(description="The account password.")]


class LocalMFAChallenge(WireStruct, frozen=True):
    """A one-time challenge returned when password login requires MFA completion."""

    _redacted_fields: ClassVar[frozenset[str]] = frozenset({"challenge"})

    challenge: Annotated[str, msgspec.Meta(description="The opaque one-time challenge to present at completion.")]
    account_id: Annotated[str, msgspec.Meta(description="The account bound to this challenge.")]
    expires_at: Annotated[datetime, msgspec.Meta(description="When the opaque challenge can no longer be used.")]
    methods: Annotated[tuple[str, ...], msgspec.Meta(description="The permitted second-factor methods.")]
    code: Annotated[str, msgspec.Meta(description="The stable machine-readable MFA challenge outcome.")] = (
        "mfa_required"
    )
    detail: Annotated[str, msgspec.Meta(description="The human-readable MFA challenge outcome.")] = (
        "Multi-factor authentication is required."
    )
    totp_method_ids: Annotated[
        tuple[str, ...],
        msgspec.Meta(
            description="The active TOTP method identifiers enrolled for this account, when TOTP is permitted."
        ),
    ] = ()


class LocalMFACompletion(WireStruct, frozen=True):
    """Typed input that completes a pending password-login MFA challenge."""

    _redacted_fields: ClassVar[frozenset[str]] = frozenset({"challenge", "code"})

    challenge: Annotated[str, msgspec.Meta(description="The opaque one-time challenge from password login.")]
    account_id: Annotated[str, msgspec.Meta(description="The account identifier returned with the challenge.")]
    method: Annotated[str, msgspec.Meta(description="The selected second-factor method.")]
    code: Annotated[str, msgspec.Meta(description="The proof for the selected second-factor method.")]
    method_id: Annotated[
        str | None, msgspec.Meta(description="The selected TOTP method identifier, when required.")
    ] = None


class LocalRegistration(WireStruct, frozen=True):
    """Typed public self-service registration input."""

    _redacted_fields: ClassVar[frozenset[str]] = frozenset({"password"})

    identifier: Annotated[str, _IDENTIFIER]
    password: Annotated[str, _NEW_PASSWORD]
    display_name: Annotated[str | None, _DISPLAY_NAME] = None


class LocalInvitationRegistration(WireStruct, frozen=True):
    """Typed invite-only self-service registration input."""

    _redacted_fields: ClassVar[frozenset[str]] = frozenset({"password", "invitation_token"})

    identifier: Annotated[str, _IDENTIFIER]
    password: Annotated[str, _NEW_PASSWORD]
    invitation_token: Annotated[str, msgspec.Meta(description="The single-use invitation token.")]
    display_name: Annotated[str | None, _DISPLAY_NAME] = None


class LocalIdentifier(WireStruct, frozen=True):
    """Typed enumeration-resistant identifier request."""

    identifier: Annotated[str, _IDENTIFIER]


class LocalToken(WireStruct, frozen=True):
    """Typed one-time or refresh-token request."""

    _redacted_fields: ClassVar[frozenset[str]] = frozenset({"token"})

    token: Annotated[str, msgspec.Meta(description="The opaque token issued by a previous request.")]


class LocalPasswordReset(WireStruct, frozen=True):
    """Typed password recovery completion input."""

    _redacted_fields: ClassVar[frozenset[str]] = frozenset({"token", "password"})

    token: Annotated[str, msgspec.Meta(description="The single-use recovery token.")]
    password: Annotated[str, _NEW_PASSWORD]


class LocalPasswordChange(WireStruct, frozen=True):
    """Typed authenticated password-change input."""

    _redacted_fields: ClassVar[frozenset[str]] = frozenset({"current_password", "password"})

    current_password: Annotated[str, msgspec.Meta(description="The caller's current password.")]
    password: Annotated[str, _NEW_PASSWORD]
    compromise: Annotated[
        bool,
        msgspec.Meta(
            description=(
                "Set when the current password is believed compromised. The caller's own session is revoked "
                "with the others rather than rebound."
            )
        ),
    ] = False


class LocalAccount(WireStruct, frozen=True):
    """Minimal account projection returned after session login."""

    account_id: Annotated[str, msgspec.Meta(description="The stable application-owned account identifier.")]
    display_name: Annotated[str | None, _DISPLAY_NAME] = None


class OperationMessage(WireStruct, frozen=True):
    """Stable generated-route status body, shared by every route in the tree."""

    detail: Annotated[str, msgspec.Meta(description="A human-readable outcome that never names an account.")]


class LocalSession(WireStruct, frozen=True):
    """JSON-safe generated-route session projection."""

    session_id: Annotated[str, msgspec.Meta(description="The session identifier, accepted by the revoke route.")]
    current: Annotated[bool, msgspec.Meta(description="Whether this is the session that made the request.")]
    created_at: Annotated[datetime, msgspec.Meta(description="When the session was established.")]
    last_seen_at: Annotated[datetime, msgspec.Meta(description="When the session was last used.")]
    expires_at: Annotated[datetime, msgspec.Meta(description="When the session expires without further use.")]
    display_metadata: Annotated[
        dict[str, str],
        msgspec.Meta(description="Application-supplied display fields, such as a device label or coarse location."),
    ]


class LocalSessionList(WireStruct, frozen=True):
    """Safe caller-owned session inventory.

    ``sessions`` keeps ``tuple[LocalSession, ...]`` unquoted because
    ``LocalSession`` is already defined above and quoting subscript element
    types on Python 3.10 leaves an unresolved string that drops the element
    schema from generated OpenAPI payloads.
    """

    sessions: Annotated[tuple[LocalSession, ...], msgspec.Meta(description="The caller's own active sessions.")]

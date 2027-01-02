"""Native Litestar route bundle for MFA, passkeys, and step-up.

``_PURPOSE_METHODS`` enforces deny-by-default step-up factor admission (only
``password`` and ``passkey`` satisfy sensitive enrollment, removal,
recovery-code replacement, and OAuth account-management purposes). Local MFA
and passkey purposes stay synchronized with ``_PURPOSE_OPERATIONS`` in
``_authorize_step_up``; OAuth purposes (``oauth-link``, ``oauth-unlink``,
``oauth-scope-upgrade``, and ``oauth-provider-token-management``) are issued by
``_StepUpController`` and consumed by ``OAuthLifecycleService`` rather than
``_authorize_step_up``. Error statuses in ``_MFA_BAD_REQUEST_RESPONSES``
document raised denials, while ``409`` conflict responses keep their explicit
``OperationMessage`` schema.
"""

from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from logging import getLogger
from secrets import token_urlsafe
from typing import Any, Literal, TypeAlias, cast

from litestar import Controller, Request, Response, Router, get, post
from litestar.connection import ASGIConnection
from litestar.datastructures import CacheControlHeader
from litestar.di import NamedDependency
from litestar.openapi.datastructures import ResponseSpec
from litestar.params import FromPath, JSONBody, SkipValidation
from litestar.status_codes import (
    HTTP_200_OK,
    HTTP_201_CREATED,
    HTTP_400_BAD_REQUEST,
    HTTP_401_UNAUTHORIZED,
    HTTP_409_CONFLICT,
    HTTP_429_TOO_MANY_REQUESTS,
    HTTP_503_SERVICE_UNAVAILABLE,
)

from litestar_security._compat import make_provider
from litestar_security._docs import ROUTE_TAGS, RouteDocs, apply_route_docs, raised_denial
from litestar_security._dto import apply_wire_dtos
from litestar_security._internal import GENERATED_ROUTE_OPT_KEY, FrozenDict, raise_config, strict_text
from litestar_security._tokens import decode_base64url_unbounded
from litestar_security.accounts._auth_service import LocalAuthService
from litestar_security.accounts._mfa import MFAService, RecoveryCodeGrant, StepUpCredential, StepUpService
from litestar_security.accounts._operations import (
    MFA_RECOVERY_REPLACE,
    MFA_TOTP_ENROLL,
    MFA_TOTP_REMOVE,
    MFA_TOTP_VERIFY,
    PASSKEY_ASSERT,
    PASSKEY_AUTH_OPTIONS,
    PASSKEY_REGISTER_OPTIONS,
    PASSKEY_REGISTER_VERIFY,
    PASSKEY_REMOVE,
    PASSWORD_VERIFY,
)
from litestar_security.accounts._passkeys import (
    PasskeyMetadata,
    PasskeyService,
    VerifiedPasskeyAuthentication,
    WebAuthnOptions,
)
from litestar_security.accounts._rate_limits import RateLimited, RateLimitGuard, UnlimitedRateLimiter
from litestar_security.accounts._records import (
    LifecycleRejected,
    PasswordReauthenticationProof,
    RevokeLoginMethodOutcome,
    RevokeLoginMethodStatus,
)
from litestar_security.accounts._refresh_tokens import TokenPair
from litestar_security.accounts._sessions import request_transport_binding
from litestar_security.accounts._stores import AccountStore, is_async_callback
from litestar_security.accounts.controllers._local import principal_id, route_error
from litestar_security.accounts.schemas import (
    LocalAccount,
    OperationMessage,
    PasskeyAuthenticationStart,
    PasskeyOptions,
    PasskeyRegistrationStart,
    PasskeySummary,
    PasskeyVerification,
    RecoveryCodes,
    StepUpAuthorization,
    StepUpGrant,
    StepUpVerification,
    TOTPEnrollment,
    TOTPProvisioning,
    TOTPVerification,
)
from litestar_security.authentication import InvalidCredentials, VerificationUnavailable, optional, public, required
from litestar_security.context import AuthenticationEvidence, Principal
from litestar_security.schema import WirePolicy

__all__ = ("StepUpFactor", "build_mfa_routes")

StepUpFactor: TypeAlias = Callable[
    [str, str, Request[Any, Any, Any]], Awaitable[AuthenticationEvidence | InvalidCredentials | VerificationUnavailable]
]
_EMPTY_STEP_UP_FACTORS: Mapping[str, StepUpFactor] = FrozenDict({})
_EMPTY_STEP_UP_PURPOSES: Mapping[str, frozenset[str]] = FrozenDict({})

_LOGGER = getLogger(__name__)
_MFA_TAG = ROUTE_TAGS["mfa"].name
_PASSKEY_TAG = ROUTE_TAGS["passkeys"].name
_STEP_UP_TAG = ROUTE_TAGS["step_up"].name
_PURPOSE_METHODS = {
    "totp-enroll": frozenset({"password", "passkey"}),
    "totp-remove": frozenset({"password", "passkey"}),
    "recovery-codes": frozenset({"password", "passkey"}),
    "passkey-register": frozenset({"password", "passkey"}),
    "passkey-remove": frozenset({"password", "passkey"}),
    "oauth-link": frozenset({"password", "passkey"}),
    "oauth-unlink": frozenset({"password", "passkey"}),
    "oauth-scope-upgrade": frozenset({"password", "passkey"}),
    "oauth-provider-token-management": frozenset({"password", "passkey"}),
}
_PURPOSE_OPERATIONS = {
    "totp-enroll": MFA_TOTP_ENROLL,
    "totp-remove": MFA_TOTP_REMOVE,
    "recovery-codes": MFA_RECOVERY_REPLACE,
    "passkey-register": PASSKEY_REGISTER_OPTIONS,
    "passkey-remove": PASSKEY_REMOVE,
}


@dataclass(frozen=True, slots=True)
class _MFAFeatureService:
    mfa: MFAService | None
    passkeys: PasskeyService | None
    step_up: StepUpService
    epochs: AccountStore[Any]
    rate_limits: RateLimitGuard | None
    client_key: Callable[[ASGIConnection[Any, Any, Any, Any]], str | None] | None
    local_auth: LocalAuthService[Any] | None
    step_up_factors: Mapping[str, StepUpFactor] = field(default_factory=lambda: _EMPTY_STEP_UP_FACTORS)
    step_up_purposes: Mapping[str, frozenset[str]] = field(default_factory=lambda: _EMPTY_STEP_UP_PURPOSES)


def build_mfa_routes(
    *,
    step_up: StepUpService,
    epochs: AccountStore[Any],
    mfa: MFAService | None = None,
    passkeys: PasskeyService | None = None,
    rate_limits: RateLimitGuard | None = None,
    client_key: Callable[[ASGIConnection[Any, Any, Any, Any]], str | None] | None = None,
    local_auth: LocalAuthService[Any] | None = None,
    step_up_factors: Mapping[str, StepUpFactor] = _EMPTY_STEP_UP_FACTORS,
    step_up_purposes: Mapping[str, frozenset[str]] = _EMPTY_STEP_UP_PURPOSES,
    session_capable: bool = False,
    token_capable: bool = False,
    route_prefix: str = "/auth",
    docs: RouteDocs | None = None,
    wire: "WirePolicy | None" = None,
    dependency_scope: str = "app",
) -> Router:
    """Build generated MFA and passkey routes around explicit services.

    Args:
        step_up: Purpose-bound grant service shared by every sensitive route.
        epochs: Authoritative security-epoch store.
        mfa: Optional TOTP and recovery-code service.
        passkeys: Optional WebAuthn service.
        rate_limits: Optional shared abuse-prevention hook.
        client_key: Trusted connection-to-client bucket derivation.
        local_auth: Local transport issuance services.
        step_up_factors: Optional async custom step-up factor verifiers keyed by method name.
        step_up_purposes: Optional additional or overridden purpose-to-method allowlists.
        session_capable: Whether passkey login may establish a browser session.
        token_capable: Whether passkey login may issue local access/refresh tokens.
        route_prefix: Absolute path under which the route bundle is mounted.
        docs: Application-owned OpenAPI documentation for the generated routes.
        wire: How the request and response bodies are spelled. Defaults to the
            field names as Python spells them, with unknown members rejected.
        dependency_scope: Lifetime scope for singleton service providers.

    Returns:
        One native Litestar router containing only enabled feature controllers.

    Raises:
        ValueError: If neither factor service is enabled or custom step-up factor config is invalid.
    """
    if mfa is None and passkeys is None:
        message = "At least one MFA or passkey service must be enabled"
        raise ValueError(message)
    validated_factors: dict[str, StepUpFactor] = {}
    for factor_name, factor_callback in step_up_factors.items():
        if not strict_text(factor_name):
            raise_config("Step-up factor name must be non-blank text")
        if not is_async_callback(factor_callback):
            raise_config(f"Step-up factor {factor_name!r} must be an async callback")
        validated_factors[factor_name] = factor_callback
    effective_purposes = FrozenDict({
        **_PURPOSE_METHODS,
        **{purpose: frozenset(methods) for purpose, methods in step_up_purposes.items()},
    })
    mfa_service = _MFAFeatureService(
        mfa=mfa,
        passkeys=passkeys,
        step_up=step_up,
        epochs=epochs,
        rate_limits=rate_limits,
        client_key=client_key,
        local_auth=local_auth,
        step_up_factors=FrozenDict(validated_factors),
        step_up_purposes=effective_purposes,
    )
    handlers: list[type[Controller]] = [_StepUpController]
    if mfa is not None:
        handlers.append(_MFAController)
    if passkeys is not None:
        handlers.append(_PasskeyController)
        if session_capable and token_capable:
            handlers.extend((_PASSKEY_HYBRID_SESSION_CONTROLLER, _PASSKEY_HYBRID_TOKEN_CONTROLLER))
        else:
            handlers.append(_PASSKEY_SESSION_AUTH_CONTROLLER if session_capable else _PASSKEY_TOKEN_AUTH_CONTROLLER)

    def provide_mfa_service() -> _MFAFeatureService:
        return mfa_service

    return apply_wire_dtos(
        apply_route_docs(
            Router(
                path=route_prefix,
                route_handlers=handlers,
                cache_control=CacheControlHeader(no_store=True),
                response_headers={"Pragma": "no-cache"},
                opt={GENERATED_ROUTE_OPT_KEY: True},
                dependencies={
                    "mfa_service": make_provider(
                        provide_mfa_service, key="mfa_service", scope=dependency_scope, sync_to_thread=False
                    )
                },
            ),
            RouteDocs() if docs is None else docs,
        ),
        WirePolicy() if wire is None else wire,
    )


async def _current_epoch(mfa_service: _MFAFeatureService, account_id: str) -> int | VerificationUnavailable:
    try:
        epoch = await mfa_service.epochs.current_epoch(account_id)
    except Exception:  # noqa: BLE001
        return VerificationUnavailable()
    return epoch if isinstance(epoch, int) and not isinstance(epoch, bool) and epoch >= 0 else VerificationUnavailable()


async def _check_rate_limit(
    mfa_service: _MFAFeatureService, request: Request[Any, Any, Any], operation: str, account_id: str | None
) -> RateLimited | VerificationUnavailable | None:
    guard = mfa_service.rate_limits
    if guard is None:
        return None
    try:
        client_key = mfa_service.client_key(request) if mfa_service.client_key is not None else None
    except Exception:  # noqa: BLE001
        client_key = None
    if account_id is None and client_key is None and not isinstance(guard.limiter, UnlimitedRateLimiter):
        _LOGGER.warning("Refusing %s: no account or client key identifies the caller to the rate limiter", operation)
        return VerificationUnavailable()
    return await guard.check(operation, client_key=client_key, identifier=account_id)


async def _authorize_step_up(
    mfa_service: _MFAFeatureService,
    request: Request[Any, Any, Any],
    principal: Principal[Any],
    *,
    purpose: str,
    grant: str,
) -> str:
    account_id = principal_id(principal)
    if account_id is None:  # pragma: no cover - controller registration and auth guarantee both
        route_error(InvalidCredentials(), credentials=True)
    limited = await _check_rate_limit(mfa_service, request, _PURPOSE_OPERATIONS[purpose], account_id)
    if limited is not None:
        route_error(limited, credentials=True)
    epoch = await _current_epoch(mfa_service, account_id)
    if isinstance(epoch, VerificationUnavailable):
        route_error(epoch, credentials=True)
    assurance = await mfa_service.step_up.consume(
        grant,
        principal_id=account_id,
        security_epoch=epoch,
        purpose=purpose,
        transport_binding=request_transport_binding(request),
    )
    if not isinstance(assurance, AuthenticationEvidence):
        route_error(assurance, credentials=True)
    return account_id


def removal_response(  # noqa: RET503
    result: RevokeLoginMethodOutcome | VerificationUnavailable,
) -> Response[OperationMessage]:
    """Project a login-method removal outcome onto its typed HTTP response."""
    if isinstance(result, VerificationUnavailable):
        route_error(result, credentials=True)
    if result.status is RevokeLoginMethodStatus.REVOKED:
        return Response(content=OperationMessage(detail="Login method removed."), status_code=HTTP_200_OK)
    if result.status is RevokeLoginMethodStatus.FINAL_METHOD:
        return Response(
            content=OperationMessage(detail="At least one viable login method is required."),
            status_code=HTTP_409_CONFLICT,
        )
    route_error(LifecycleRejected())


_MFA_BAD_REQUEST_RESPONSES = {
    HTTP_400_BAD_REQUEST: raised_denial("The request is invalid."),
    HTTP_401_UNAUTHORIZED: raised_denial("Authentication or step-up is required."),
    HTTP_429_TOO_MANY_REQUESTS: raised_denial("The operation exceeded its rate limit."),
    HTTP_503_SERVICE_UNAVAILABLE: raised_denial("The factor service is unavailable."),
}


_MFA_CONFLICT_RESPONSES = {
    **_MFA_BAD_REQUEST_RESPONSES,
    HTTP_409_CONFLICT: ResponseSpec(
        OperationMessage, description="The change would remove the final login method.", generate_examples=False
    ),
}


class _StepUpController(Controller):
    tags = (_STEP_UP_TAG,)

    @post(
        "/step-up/{purpose:str}",
        name="security.step_up",
        operation_id="SecurityStepUp",
        summary="Obtain a step-up grant",
        description=(
            "Present a configured factor to obtain one short-lived grant bound to this exact purpose, "
            "the caller's current security epoch, and the current transport. A grant for one purpose "
            "cannot authorize another."
        ),
        response_description="The reveal-once grant and its expiry.",
        status_code=HTTP_200_OK,
        responses=_MFA_BAD_REQUEST_RESPONSES,
        auth=required(),
    )
    async def issue(
        self,
        purpose: FromPath[str],
        data: JSONBody[StepUpVerification],
        request: Request[Any, Any, Any],
        principal: NamedDependency[Principal[Any]],
        mfa_service: NamedDependency[SkipValidation[_MFAFeatureService]],
    ) -> Response[StepUpGrant]:
        """Verify one factor and issue a purpose-bound grant."""
        account_id = principal_id(principal)
        if account_id is None:  # pragma: no cover - required authentication rejects anonymous requests first
            route_error(InvalidCredentials(), credentials=True)
        allowed_methods = mfa_service.step_up_purposes.get(purpose)
        if allowed_methods is None or data.method not in allowed_methods:
            route_error(InvalidCredentials(), credentials=True)
        if data.method == "password":
            operation = PASSWORD_VERIFY
        elif data.method == "passkey":
            operation = PASSKEY_ASSERT
        else:
            operation = f"step_up.{data.method}"
        limited = await _check_rate_limit(mfa_service, request, operation, account_id)
        if limited is not None:
            route_error(limited, credentials=True)
        evidence = await self._verify_factor(account_id, data, request, mfa_service)
        if not isinstance(evidence, AuthenticationEvidence):
            route_error(evidence, credentials=True)
        epoch = await _current_epoch(mfa_service, account_id)
        if isinstance(epoch, VerificationUnavailable):
            route_error(epoch, credentials=True)
        grant = await mfa_service.step_up.issue(
            principal_id=account_id,
            security_epoch=epoch,
            purpose=purpose,
            transport_binding=request_transport_binding(request),
            evidence=evidence,
        )
        if not isinstance(grant, StepUpCredential):
            route_error(grant, credentials=True)
        return Response(
            content=StepUpGrant(grant=grant.token, purpose=grant.purpose, expires_at=grant.expires_at),
            status_code=HTTP_200_OK,
        )

    @staticmethod
    async def _verify_factor(
        account_id: str, data: StepUpVerification, request: Request[Any, Any, Any], mfa_service: _MFAFeatureService
    ) -> AuthenticationEvidence | InvalidCredentials | VerificationUnavailable:
        if data.method == "password" and mfa_service.local_auth is not None:
            proof = await mfa_service.local_auth.password_reauthentication.verify(account_id, data.credential)
            if not isinstance(proof, PasswordReauthenticationProof):
                return proof
            return AuthenticationEvidence(
                mechanism="password",
                slot="mfa",
                authenticated_at=proof.authenticated_at,
                expires_at=proof.expires_at,
                methods=frozenset({"password"}),
                amr=("pwd",),
            )
        if data.method == "passkey" and mfa_service.passkeys is not None:
            verified = await mfa_service.passkeys.authenticate(
                account_id, binding=request_transport_binding(request), response=data.credential
            )
            return verified.evidence if isinstance(verified, VerifiedPasskeyAuthentication) else verified
        custom_factor = mfa_service.step_up_factors.get(data.method)
        if custom_factor is not None:
            return await custom_factor(account_id, data.credential, request)
        return InvalidCredentials()


class _MFAController(Controller):
    tags = (_MFA_TAG,)

    @post(
        "/mfa/totp/enroll",
        name="mfa.totp.enroll",
        operation_id="MFAEnrollTOTP",
        summary="Begin TOTP enrollment",
        description=(
            "Create one pending TOTP enrollment and reveal its provisioning URI exactly once. The factor "
            "is not usable until it is verified."
        ),
        response_description="The reveal-once provisioning URI and its expiry.",
        status_code=HTTP_201_CREATED,
        responses=_MFA_BAD_REQUEST_RESPONSES,
        auth=required(),
    )
    async def enroll_totp(
        self,
        data: JSONBody[TOTPEnrollment],
        request: Request[Any, Any, Any],
        principal: NamedDependency[Principal[Any]],
        mfa_service: NamedDependency[SkipValidation[_MFAFeatureService]],
    ) -> Response[TOTPProvisioning]:
        """Begin TOTP enrollment after consuming exact step-up."""
        totp_service = mfa_service.mfa
        if totp_service is None:  # pragma: no cover - controller registration guarantees mfa service
            route_error(InvalidCredentials(), credentials=True)
        account_id = await _authorize_step_up(
            mfa_service, request, principal, purpose="totp-enroll", grant=data.step_up_grant
        )
        result = await totp_service.begin_totp_enrollment(account_id, label=data.label)
        if isinstance(result, VerificationUnavailable):
            route_error(result, credentials=True)
        return Response(
            content=TOTPProvisioning(
                enrollment_id=result.enrollment_id,
                method_id=result.method_id,
                provisioning_uri=result.provisioning_uri,
                expires_at=result.expires_at,
            ),
            status_code=HTTP_201_CREATED,
        )

    @post(
        "/mfa/totp/verify",
        name="mfa.totp.verify",
        operation_id="MFAVerifyTOTPEnrollment",
        summary="Activate TOTP enrollment",
        description=(
            "Activate one pending enrollment by presenting a current code. Activating the first factor "
            "reveals the caller's recovery codes once."
        ),
        response_description="The reveal-once recovery-code set.",
        status_code=HTTP_200_OK,
        responses=_MFA_BAD_REQUEST_RESPONSES,
        auth=required(),
    )
    async def verify_totp(
        self,
        data: JSONBody[TOTPVerification],
        request: Request[Any, Any, Any],
        principal: NamedDependency[Principal[Any]],
        mfa_service: NamedDependency[SkipValidation[_MFAFeatureService]],
    ) -> Response[RecoveryCodes]:
        """Activate TOTP and return a recovery-code set once."""
        account_id = principal_id(principal)
        totp_service = mfa_service.mfa
        if (
            account_id is None or totp_service is None
        ):  # pragma: no cover - controller registration and auth guarantee both
            route_error(InvalidCredentials(), credentials=True)
        limited = await _check_rate_limit(mfa_service, request, MFA_TOTP_VERIFY, account_id)
        if limited is not None:
            route_error(limited, credentials=True)
        recovery = await totp_service.activate_totp_with_recovery_codes(account_id, data.enrollment_id, data.code)
        if not isinstance(recovery, RecoveryCodeGrant):
            route_error(recovery, credentials=True)
        return Response(content=RecoveryCodes(codes=recovery.codes), status_code=HTTP_200_OK)

    @post(
        "/mfa/totp/{method_id:str}/remove",
        name="mfa.totp.remove",
        operation_id="MFARemoveTOTP",
        summary="Remove a TOTP factor",
        description=(
            "Remove one TOTP factor after exact step-up. A removal that would leave the account with no "
            "login method is refused."
        ),
        response_description="The removal outcome.",
        status_code=HTTP_200_OK,
        responses=_MFA_CONFLICT_RESPONSES,
        auth=required(),
    )
    async def remove_totp(
        self,
        method_id: FromPath[str],
        data: JSONBody[StepUpAuthorization],
        request: Request[Any, Any, Any],
        principal: NamedDependency[Principal[Any]],
        mfa_service: NamedDependency[SkipValidation[_MFAFeatureService]],
    ) -> Response[OperationMessage]:
        """Remove TOTP through exact step-up and final-method protection."""
        totp_service = mfa_service.mfa
        if totp_service is None:  # pragma: no cover - controller registration guarantees mfa service
            route_error(InvalidCredentials(), credentials=True)
        account_id = await _authorize_step_up(
            mfa_service, request, principal, purpose="totp-remove", grant=data.step_up_grant
        )
        result = await totp_service.remove_totp_method(account_id, method_id)
        return removal_response(result)

    @post(
        "/mfa/recovery-codes",
        name="mfa.recovery_codes.replace",
        operation_id="MFAReplaceRecoveryCodes",
        summary="Replace recovery codes",
        description=(
            "Invalidate the caller's existing recovery codes and reveal a replacement set exactly once. "
            "The previous set stops working immediately."
        ),
        response_description="The reveal-once replacement code set.",
        status_code=HTTP_200_OK,
        responses=_MFA_BAD_REQUEST_RESPONSES,
        auth=required(),
    )
    async def recovery_codes(
        self,
        data: JSONBody[StepUpAuthorization],
        request: Request[Any, Any, Any],
        principal: NamedDependency[Principal[Any]],
        mfa_service: NamedDependency[SkipValidation[_MFAFeatureService]],
    ) -> Response[RecoveryCodes]:
        """Replace recovery codes after exact step-up."""
        totp_service = mfa_service.mfa
        if totp_service is None:  # pragma: no cover - controller registration guarantees mfa service
            route_error(InvalidCredentials(), credentials=True)
        account_id = await _authorize_step_up(
            mfa_service, request, principal, purpose="recovery-codes", grant=data.step_up_grant
        )
        result = await totp_service.generate_recovery_codes(account_id)
        if not isinstance(result, RecoveryCodeGrant):
            route_error(result, credentials=True)
        return Response(content=RecoveryCodes(codes=result.codes), status_code=HTTP_200_OK)


class _PasskeyController(Controller):
    tags = (_PASSKEY_TAG,)

    @post(
        "/passkeys/registration/options",
        name="passkey.registration.options",
        operation_id="PasskeyRegistrationOptions",
        summary="Request passkey registration options",
        description=(
            "Return bound WebAuthn registration options after exact step-up. The reveal-once binding "
            "returned alongside them must be presented unchanged to the verification route."
        ),
        response_description="The WebAuthn options and their reveal-once binding.",
        status_code=HTTP_200_OK,
        responses=_MFA_BAD_REQUEST_RESPONSES,
        auth=required(),
    )
    async def registration_options(
        self,
        data: JSONBody[PasskeyRegistrationStart],
        request: Request[Any, Any, Any],
        principal: NamedDependency[Principal[Any]],
        mfa_service: NamedDependency[SkipValidation[_MFAFeatureService]],
    ) -> Response[PasskeyOptions]:
        """Create registration options after exact step-up."""
        passkey_service = mfa_service.passkeys
        if passkey_service is None:  # pragma: no cover - controller registration guarantees passkey service
            route_error(InvalidCredentials(), credentials=True)
        account_id = await _authorize_step_up(
            mfa_service, request, principal, purpose="passkey-register", grant=data.step_up_grant
        )
        result = await passkey_service.begin_registration(
            account_id, user_name=data.user_name, binding=request_transport_binding(request)
        )
        return self._options_response(result)

    @post(
        "/passkeys/registration/verify",
        name="passkey.registration.verify",
        operation_id="PasskeyRegistrationVerify",
        summary="Register a passkey",
        description="Complete one registration ceremony and store the credential against the caller's account.",
        response_description="The registration outcome.",
        status_code=HTTP_201_CREATED,
        responses=_MFA_BAD_REQUEST_RESPONSES,
        auth=required(),
    )
    async def registration_verify(
        self,
        data: JSONBody[PasskeyVerification],
        request: Request[Any, Any, Any],
        principal: NamedDependency[Principal[Any]],
        mfa_service: NamedDependency[SkipValidation[_MFAFeatureService]],
    ) -> Response[OperationMessage]:
        """Verify and store one passkey registration."""
        account_id = principal_id(principal)
        passkey_service = mfa_service.passkeys
        if account_id is None or passkey_service is None or data.account_id not in {None, account_id}:
            route_error(InvalidCredentials(), credentials=True)
        limited = await _check_rate_limit(mfa_service, request, PASSKEY_REGISTER_VERIFY, account_id)
        if limited is not None:
            route_error(limited, credentials=True)
        result = await passkey_service.verify_registration(
            account_id, binding=request_transport_binding(request), response=data.response
        )
        if not hasattr(result, "credential_id"):
            route_error(result, credentials=True)
        return Response(content=OperationMessage(detail="Passkey registered."), status_code=HTTP_201_CREATED)

    @post(
        "/passkeys/authentication/options",
        name="passkey.authentication.options",
        operation_id="PasskeyAuthenticationOptions",
        summary="Request passkey authentication options",
        description=(
            "Return WebAuthn authentication options and a reveal-once binding. The binding lets the public "
            "verification route complete the ceremony without relying on an existing cookie or token."
        ),
        response_description="The WebAuthn options and their reveal-once binding.",
        status_code=HTTP_200_OK,
        responses=_MFA_BAD_REQUEST_RESPONSES,
        auth=optional(required()),
    )
    async def authentication_options(
        self,
        data: JSONBody[PasskeyAuthenticationStart],
        request: Request[Any, Any, Any],
        mfa_service: NamedDependency[SkipValidation[_MFAFeatureService]],
    ) -> Response[PasskeyOptions]:
        """Create public account-bound or discoverable assertion options."""
        passkey_service = mfa_service.passkeys
        if passkey_service is None:  # pragma: no cover - this controller is registered only with a passkey service
            route_error(VerificationUnavailable(), credentials=True)
        limited = await _check_rate_limit(mfa_service, request, PASSKEY_AUTH_OPTIONS, data.account_id)
        if limited is not None:
            route_error(limited, credentials=True)
        binding = token_urlsafe(32)
        result = await passkey_service.begin_authentication(data.account_id, binding=binding.encode("ascii"))
        return self._options_response(result, binding=binding)

    @get(
        "/passkeys",
        name="passkey.list",
        operation_id="PasskeyList",
        summary="List registered passkeys",
        description="List only the caller's own credential metadata; no public key or challenge material is returned.",
        response_description="The caller's own registered credentials.",
        status_code=HTTP_200_OK,
        responses=_MFA_BAD_REQUEST_RESPONSES,
        auth=required(),
    )
    async def list_passkeys(
        self,
        principal: NamedDependency[Principal[Any]],
        mfa_service: NamedDependency[SkipValidation[_MFAFeatureService]],
    ) -> Response[tuple[PasskeySummary, ...]]:
        """List only caller-owned safe credential metadata."""
        account_id = principal_id(principal)
        passkey_service = mfa_service.passkeys
        if (
            account_id is None or passkey_service is None
        ):  # pragma: no cover - controller registration and auth guarantee both
            route_error(InvalidCredentials(), credentials=True)
        result = await passkey_service.list_credentials(account_id)
        if isinstance(result, VerificationUnavailable):
            route_error(result, credentials=True)
        return Response(content=tuple(self._summary_response(summary) for summary in result), status_code=HTTP_200_OK)

    @post(
        "/passkeys/{credential_id:str}/remove",
        name="passkey.remove",
        operation_id="PasskeyRemove",
        summary="Remove a passkey",
        description=(
            "Remove one of the caller's own credentials after exact step-up. A removal that would leave the "
            "account with no login method is refused."
        ),
        response_description="The removal outcome.",
        status_code=HTTP_200_OK,
        responses=_MFA_CONFLICT_RESPONSES,
        auth=required(),
    )
    async def remove_passkey(
        self,
        credential_id: FromPath[str],
        data: JSONBody[StepUpAuthorization],
        request: Request[Any, Any, Any],
        principal: NamedDependency[Principal[Any]],
        mfa_service: NamedDependency[SkipValidation[_MFAFeatureService]],
    ) -> Response[OperationMessage]:
        """Remove a passkey through exact step-up and final-method protection."""
        passkey_service = mfa_service.passkeys
        if passkey_service is None:  # pragma: no cover - controller registration guarantees passkey service
            route_error(InvalidCredentials(), credentials=True)
        account_id = await _authorize_step_up(
            mfa_service, request, principal, purpose="passkey-remove", grant=data.step_up_grant
        )
        try:
            raw_id = decode_base64url_unbounded(credential_id)
        except ValueError:
            route_error(LifecycleRejected())
        result = await passkey_service.remove_credential(account_id, raw_id)
        return removal_response(result)

    @staticmethod
    def _options_response(
        result: WebAuthnOptions | InvalidCredentials | VerificationUnavailable, *, binding: str | None = None
    ) -> Response[PasskeyOptions]:
        if not isinstance(result, WebAuthnOptions):
            route_error(result)
        return Response(
            content=PasskeyOptions(options=result.json, expires_at=result.expires_at, binding=binding),
            status_code=HTTP_200_OK,
        )

    @staticmethod
    def _summary_response(summary: PasskeyMetadata) -> PasskeySummary:
        return PasskeySummary(
            credential_id=summary.credential_id,
            display_name=summary.display_name,
            created_at=summary.created_at,
            last_used_at=summary.last_used_at,
            backup_eligible=summary.backup_eligible,
            backup_state=summary.backup_state,
            suspect=summary.suspect,
        )


def _make_passkey_auth_controller(
    *,
    route_path: str,
    route_name: str,
    operation_id: str,
    summary: str,
    description: str,
    transport: Literal["session", "tokens"],
    csrf_required: bool,
) -> type[Controller]:
    class_name = "_" + "".join(part.title() for part in route_name.split(".")) + "Controller"
    post_kwargs: dict[str, Any] = {"csrf_required": True} if csrf_required else {}
    expected_type: type[LocalAccount | TokenPair] = LocalAccount if transport == "session" else TokenPair

    async def authentication_verify(
        self: Controller,
        data: JSONBody[PasskeyVerification],
        request: Request[Any, Any, Any],
        mfa_service: NamedDependency[SkipValidation[_MFAFeatureService]],
    ) -> Response[LocalAccount | TokenPair]:
        """Verify an assertion and establish the configured local transport."""
        del self
        result = await _verify_passkey_authentication(data, request, mfa_service, transport=transport)
        if not isinstance(result, expected_type):
            route_error(VerificationUnavailable(), credentials=True)
        return Response(content=result, status_code=HTTP_200_OK)

    authentication_verify.__annotations__["return"] = (
        Response[LocalAccount] if transport == "session" else Response[TokenPair]
    )
    authentication_verify.__qualname__ = f"{class_name}.authentication_verify"
    handler = post(
        route_path,
        name=route_name,
        operation_id=operation_id,
        summary=summary,
        description=description,
        response_description="The established local transport.",
        status_code=HTTP_200_OK,
        responses=_MFA_BAD_REQUEST_RESPONSES,
        auth=public(),
        **post_kwargs,
    )(authentication_verify)
    return cast(
        "type[Controller]",
        type(
            class_name,
            (Controller,),
            {"__module__": __name__, "tags": (_PASSKEY_TAG,), "authentication_verify": handler},
        ),
    )


_PASSKEY_SESSION_AUTH_CONTROLLER = _make_passkey_auth_controller(
    route_path="/passkeys/authentication/verify",
    route_name="passkey.authentication.session.verify",
    operation_id="PasskeyAuthenticationVerify",
    summary="Verify a passkey (session)",
    description=(
        "Complete one authentication ceremony and establish a browser session. "
        "The route enforces CSRF because it establishes a cookie-backed transport."
    ),
    transport="session",
    csrf_required=True,
)
_PASSKEY_TOKEN_AUTH_CONTROLLER = _make_passkey_auth_controller(
    route_path="/passkeys/authentication/verify",
    route_name="passkey.authentication.tokens.verify",
    operation_id="PasskeyAuthenticationVerify",
    summary="Verify a passkey (tokens)",
    description=(
        "Complete one authentication ceremony and issue a local access and refresh "
        "pair. No browser CSRF cookie is required because no cookie transport is established."
    ),
    transport="tokens",
    csrf_required=False,
)
_PASSKEY_HYBRID_SESSION_CONTROLLER = _make_passkey_auth_controller(
    route_path="/passkeys/authentication/session/verify",
    route_name="passkey.authentication.hybrid.session.verify",
    operation_id="PasskeySessionAuthenticationVerify",
    summary="Verify a passkey for a session",
    description=(
        "Complete one authentication ceremony and establish the hybrid profile's session "
        "transport. CSRF policy is fixed by this route rather than selected by an untrusted request field."
    ),
    transport="session",
    csrf_required=True,
)
_PASSKEY_HYBRID_TOKEN_CONTROLLER = _make_passkey_auth_controller(
    route_path="/passkeys/authentication/tokens/verify",
    route_name="passkey.authentication.hybrid.tokens.verify",
    operation_id="PasskeyTokenAuthenticationVerify",
    summary="Verify a passkey for tokens",
    description=(
        "Complete one authentication ceremony and issue the hybrid profile's local token pair. "
        "CSRF policy is fixed by this route rather than selected by an untrusted request field."
    ),
    transport="tokens",
    csrf_required=False,
)


async def _verify_passkey_authentication(
    data: PasskeyVerification,
    request: Request[Any, Any, Any],
    mfa_service: _MFAFeatureService,
    *,
    transport: Literal["session", "tokens"],
) -> LocalAccount | TokenPair:
    passkey_service = mfa_service.passkeys
    local_auth_service = mfa_service.local_auth
    if (
        passkey_service is None or local_auth_service is None
    ):  # pragma: no cover - plugin validates both before route registration
        route_error(VerificationUnavailable(), credentials=True)
    limited = await _check_rate_limit(mfa_service, request, PASSKEY_ASSERT, data.account_id)
    if limited is not None:
        route_error(limited, credentials=True)
    if data.binding is None:
        route_error(InvalidCredentials(), credentials=True)
    verified = await passkey_service.authenticate(
        data.account_id, binding=data.binding.encode("utf-8"), response=data.response
    )
    if not isinstance(verified, VerifiedPasskeyAuthentication):
        route_error(verified, credentials=True)
    result = await local_auth_service.verified_login(
        request, verified.account_id, transport=transport, evidence=verified.evidence
    )
    if isinstance(result, (InvalidCredentials, VerificationUnavailable)):
        route_error(result, credentials=True)
    return result

"""Native Litestar controllers for the built-in local-auth routes.

Error statuses in ``_LOCAL_BAD_REQUEST_RESPONSES`` represent raised denials
rendered through exception handling; ``OperationMessage`` remains reserved for
statuses returned directly by route handlers.
"""

from typing import TYPE_CHECKING, Annotated, Any, Literal, NoReturn, cast

from litestar import Controller, Request, Response, Router, delete, get, post
from litestar.connection import ASGIConnection
from litestar.datastructures import CacheControlHeader
from litestar.di import NamedDependency
from litestar.exceptions import (
    ClientException,
    NotAuthorizedException,
    ServiceUnavailableException,
    TooManyRequestsException,
)
from litestar.handlers import BaseRouteHandler
from litestar.openapi.datastructures import ResponseSpec
from litestar.openapi.spec import Tag
from litestar.params import FromPath, HeaderParameter, JSONBody, SkipValidation
from litestar.status_codes import (
    HTTP_200_OK,
    HTTP_202_ACCEPTED,
    HTTP_400_BAD_REQUEST,
    HTTP_401_UNAUTHORIZED,
    HTTP_403_FORBIDDEN,
    HTTP_429_TOO_MANY_REQUESTS,
    HTTP_503_SERVICE_UNAVAILABLE,
)

from litestar_security._compat import make_provider
from litestar_security._docs import ROUTE_TAGS, apply_route_docs, raised_denial
from litestar_security._dto import apply_wire_dtos
from litestar_security._internal import GENERATED_ROUTE_OPT_KEY
from litestar_security.accounts._auth_service import LocalAuthService
from litestar_security.accounts._mfa_login import MFARequired
from litestar_security.accounts._rate_limits import RateLimited
from litestar_security.accounts._records import (
    LifecycleAccepted,
    LifecycleRejected,
    LocalAuthMode,
    PasswordChangeOutcome,
    PasswordChangeStatus,
    PasswordResetOutcome,
    PasswordResetStatus,
    RegistrationMode,
    VerificationOutcome,
    VerificationStatus,
)
from litestar_security.accounts._refresh_tokens import TokenPair
from litestar_security.accounts.schemas import (
    LocalAccount,
    LocalCredentials,
    LocalIdentifier,
    LocalInvitationRegistration,
    LocalMFAChallenge,
    LocalMFACompletion,
    LocalPasswordChange,
    LocalPasswordReset,
    LocalRegistration,
    LocalSession,
    LocalSessionList,
    LocalToken,
    OperationMessage,
)
from litestar_security.authentication import InvalidCredentials, VerificationUnavailable, public, required
from litestar_security.context import Principal, SecurityContext
from litestar_security.schema import WirePolicy

if TYPE_CHECKING:
    from litestar_security.accounts._profiles import LocalAuthConfig

__all__ = ("LOCAL_AUTH_TAGS", "LocalAuthController", "build_local_auth_routes", "require_local_bearer")


_SESSIONS_TAG = ROUTE_TAGS["local.sessions"].name
_TOKENS_TAG = ROUTE_TAGS["local.tokens"].name
_REGISTRATION_TAG = ROUTE_TAGS["local.registration"].name
_PASSWORDS_TAG = ROUTE_TAGS["local.passwords"].name
_VERIFICATION_TAG = ROUTE_TAGS["local.verification"].name


LOCAL_AUTH_TAGS: tuple[Tag, ...] = tuple(tag for key, tag in ROUTE_TAGS.items() if key.startswith("local."))


_LOCAL_BAD_REQUEST_RESPONSES = {
    HTTP_400_BAD_REQUEST: raised_denial("The lifecycle request is invalid."),
    HTTP_429_TOO_MANY_REQUESTS: raised_denial("The operation exceeded its rate limit."),
    HTTP_503_SERVICE_UNAVAILABLE: raised_denial("The authentication service is unavailable."),
}


_LOCAL_AUTH_REQUIRED_RESPONSES = {
    HTTP_401_UNAUTHORIZED: raised_denial("Authentication is required."),
    HTTP_503_SERVICE_UNAVAILABLE: _LOCAL_BAD_REQUEST_RESPONSES[HTTP_503_SERVICE_UNAVAILABLE],
}


_LOCAL_MFA_LOGIN_RESPONSES = {
    **_LOCAL_BAD_REQUEST_RESPONSES,
    HTTP_403_FORBIDDEN: ResponseSpec(
        LocalMFAChallenge,
        description="The password was verified and the returned challenge requires a second factor.",
        generate_examples=False,
    ),
}


_LOCAL_SESSION_MFA_LOGIN_RESPONSES = {
    HTTP_200_OK: ResponseSpec(LocalAccount, description="The signed-in account projection.", generate_examples=False),
    **_LOCAL_AUTH_REQUIRED_RESPONSES,
    **_LOCAL_MFA_LOGIN_RESPONSES,
}


_LOCAL_TOKEN_MFA_LOGIN_RESPONSES = {
    HTTP_200_OK: ResponseSpec(
        TokenPair, description="A newly issued access and refresh token pair.", generate_examples=False
    ),
    **_LOCAL_AUTH_REQUIRED_RESPONSES,
    **_LOCAL_MFA_LOGIN_RESPONSES,
}


_LOCAL_REAUTHENTICATION_RESPONSES = {**_LOCAL_BAD_REQUEST_RESPONSES, **_LOCAL_AUTH_REQUIRED_RESPONSES}


def require_local_bearer(connection: ASGIConnection[Any, Any, Any, Any], _: BaseRouteHandler) -> None:
    """Require bearer evidence produced by the configured local JWT slot.

    Args:
        connection: The connection being authorized.
        _: The route handler, unused.

    Raises:
        NotAuthorizedException: If the connection carries no local bearer evidence.
    """
    context = connection.auth
    if not isinstance(context, SecurityContext) or not any(evidence.slot == "local" for evidence in context.evidence):
        raise NotAuthorizedException(detail="Authentication required")


def build_local_auth_routes(
    config: "LocalAuthConfig[Any]", wire: "WirePolicy | None" = None, *, dependency_scope: str = "app"
) -> Router:
    """Build one native Litestar route tree for an explicit local-auth profile.

    Which controllers are mounted follows the profile: session routes for a
    session or hybrid profile, token routes for a token or hybrid profile, and a
    registration route only when the policy allows one.

    Args:
        config: The configured profile the routes are built for.
        wire: How the request and response bodies are spelled. Defaults to the
            field names as Python spells them, with unknown members rejected.
        dependency_scope: Lifetime scope for singleton service providers.

    Returns:
        One router mounted at the profile's route prefix, with caching disabled
        and the shared service graph provided as a dependency.
    """

    def provide_local_auth_service() -> LocalAuthService[Any]:
        return config.local_auth_service

    route_handlers: list[type[Controller]] = [_LocalLifecycleController]
    mfa_login = config.mfa_login
    if config.mode in {LocalAuthMode.SESSION, LocalAuthMode.HYBRID}:
        route_handlers.extend((_LocalSessionController, _LocalSessionPasswordController))
        if mfa_login is not None:
            route_handlers.append(_LOCAL_SESSION_MFA_CONTROLLER)
    if config.mode in {LocalAuthMode.TOKENS, LocalAuthMode.HYBRID}:
        route_handlers.append(_LocalTokenController)
        if mfa_login is not None:
            route_handlers.append(_LOCAL_TOKEN_MFA_CONTROLLER)
        if config.mode is LocalAuthMode.TOKENS:
            route_handlers.append(_LOCAL_TOKEN_ONLY_PASSWORD_CONTROLLER)
        else:
            route_handlers.append(_LOCAL_TOKEN_PASSWORD_CONTROLLER)
    if config.registration.mode is RegistrationMode.PUBLIC:
        route_handlers.append(_LOCAL_PUBLIC_REGISTRATION_CONTROLLER)
    elif config.registration.mode is RegistrationMode.INVITE_ONLY:
        route_handlers.append(_LOCAL_INVITE_REGISTRATION_CONTROLLER)
    return apply_wire_dtos(
        apply_route_docs(
            Router(
                path=config.route_prefix,
                route_handlers=route_handlers,
                cache_control=CacheControlHeader(no_store=True),
                dependencies={
                    "local_auth_service": make_provider(
                        provide_local_auth_service,
                        key="local_auth_service",
                        scope=dependency_scope,
                        sync_to_thread=False,
                    )
                },
                opt={GENERATED_ROUTE_OPT_KEY: True},
                response_headers={"Pragma": "no-cache"},
            ),
            config.docs,
        ),
        WirePolicy() if wire is None else wire,
    )


def _mfa_required_response(outcome: MFARequired) -> Response[LocalMFAChallenge]:
    """Project the internal challenge outcome onto its typed public 403 response."""
    return Response(
        content=LocalMFAChallenge(
            code=outcome.code,
            challenge=outcome.challenge,
            account_id=outcome.account_id,
            expires_at=outcome.expires_at,
            methods=tuple(sorted(outcome.methods)),
            totp_method_ids=outcome.totp_method_ids,
        ),
        status_code=HTTP_403_FORBIDDEN,
    )


def route_error(outcome: object, *, credentials: bool = False) -> NoReturn:
    if isinstance(outcome, RateLimited):
        headers = {"Retry-After": str(outcome.retry_after)} if outcome.retry_after is not None else None
        raise TooManyRequestsException(detail="Too many requests.", headers=headers)
    if isinstance(outcome, VerificationUnavailable):
        raise ServiceUnavailableException(detail="Authentication service is unavailable.")
    if credentials:
        raise NotAuthorizedException(detail="Authentication required.")
    raise ClientException(detail="The request is invalid.")


def principal_id(principal: Principal[Any]) -> str | None:
    return principal.id if principal.is_authenticated else None


async def _session_login(
    data: LocalCredentials, request: Request[Any, Any, Any], local_auth_service: LocalAuthService[Any]
) -> Response[LocalAccount | LocalMFAChallenge]:
    result = await local_auth_service.session_login(request, data)
    if isinstance(result, MFARequired):
        return cast("Response[LocalAccount | LocalMFAChallenge]", _mfa_required_response(result))
    if not isinstance(result, LocalAccount):
        route_error(result, credentials=isinstance(result, InvalidCredentials))
    return Response(content=result, status_code=HTTP_200_OK)


async def _session_logout(
    request: Request[Any, Any, Any], local_auth_service: LocalAuthService[Any]
) -> Response[OperationMessage]:
    session_auth = local_auth_service.session_auth
    if session_auth is None:
        route_error(VerificationUnavailable())
    result = await session_auth.logout(request)
    if isinstance(result, VerificationUnavailable):
        route_error(result)
    return Response(content=OperationMessage(detail="Logged out."), status_code=HTTP_200_OK)


async def _list_sessions(
    request: Request[Any, Any, Any], principal: Principal[Any], local_auth_service: LocalAuthService[Any]
) -> Response[LocalSessionList]:
    account_id = principal_id(principal)
    session_auth = local_auth_service.session_auth
    if account_id is None or session_auth is None:
        route_error(InvalidCredentials(), credentials=True)
    current = session_auth.current_authentication(request)
    try:
        sessions = await session_auth.list_sessions(
            account_id, current_session_id=current.session_id if current is not None else None
        )
    except Exception:  # noqa: BLE001
        route_error(VerificationUnavailable())
    return Response(
        content=LocalSessionList(
            sessions=tuple(
                LocalSession(
                    session_id=session.session_id,
                    current=session.current,
                    created_at=session.created_at,
                    last_seen_at=session.last_seen_at,
                    expires_at=session.expires_at,
                    display_metadata=dict(session.display_metadata),
                )
                for session in sessions
            )
        ),
        status_code=HTTP_200_OK,
    )


async def _revoke_session(
    session_id: str,
    request: Request[Any, Any, Any],
    principal: Principal[Any],
    local_auth_service: LocalAuthService[Any],
) -> Response[OperationMessage]:
    account_id = principal_id(principal)
    session_auth = local_auth_service.session_auth
    if account_id is None or session_auth is None:
        route_error(InvalidCredentials(), credentials=True)
    result = await session_auth.revoke_session(request, account_id, session_id)
    if isinstance(result, VerificationUnavailable):
        route_error(result)
    return Response(content=OperationMessage(detail="Session revoked."), status_code=HTTP_200_OK)


async def _token_login(
    data: LocalCredentials, request: Request[Any, Any, Any], local_auth_service: LocalAuthService[Any]
) -> Response[TokenPair | LocalMFAChallenge]:
    result = await local_auth_service.token_login(request, data)
    if isinstance(result, MFARequired):
        return cast("Response[TokenPair | LocalMFAChallenge]", _mfa_required_response(result))
    if not isinstance(result, TokenPair):
        route_error(result, credentials=isinstance(result, InvalidCredentials))
    return Response(content=result, status_code=HTTP_200_OK)


async def _token_refresh(
    data: LocalToken,
    request: Request[Any, Any, Any],
    local_auth_service: LocalAuthService[Any],
    idempotency_key: str | None = None,
) -> Response[TokenPair]:
    refresh_tokens = local_auth_service.refresh_tokens
    if refresh_tokens is None:
        route_error(VerificationUnavailable())
    result = await refresh_tokens.rotate(
        data.token, idempotency_key=idempotency_key, client_key=local_auth_service.client_key_for(request)
    )
    if not isinstance(result, TokenPair):
        route_error(result)
    return Response(content=result, status_code=HTTP_200_OK)


async def _token_revoke(
    data: LocalToken, principal: Principal[Any], local_auth_service: LocalAuthService[Any]
) -> Response[OperationMessage]:
    account_id = principal_id(principal)
    refresh_tokens = local_auth_service.refresh_tokens
    if account_id is None or refresh_tokens is None:
        route_error(InvalidCredentials(), credentials=True)
    result = await refresh_tokens.revoke_for_account(account_id, data.token)
    if isinstance(result, VerificationUnavailable):
        route_error(result)
    return Response(content=OperationMessage(detail="Token revoked."), status_code=HTTP_200_OK)


async def _request_recovery(
    data: LocalIdentifier, request: Request[Any, Any, Any], local_auth_service: LocalAuthService[Any]
) -> Response[LifecycleAccepted]:
    result = await local_auth_service.recovery.request(
        data.identifier, client_key=local_auth_service.client_key_for(request)
    )
    if not isinstance(result, LifecycleAccepted):
        route_error(result)
    return Response(content=result, status_code=HTTP_202_ACCEPTED)


async def _reset_password(
    data: LocalPasswordReset, request: Request[Any, Any, Any], local_auth_service: LocalAuthService[Any]
) -> Response[OperationMessage]:
    result = await local_auth_service.recovery.reset(
        data.token, data.password, client_key=local_auth_service.client_key_for(request)
    )
    if isinstance(result, PasswordResetOutcome) and result.status is PasswordResetStatus.RESET:
        return Response(content=OperationMessage(detail="Password reset complete."), status_code=HTTP_200_OK)
    route_error(result)


async def _resend_verification(
    data: LocalIdentifier, request: Request[Any, Any, Any], local_auth_service: LocalAuthService[Any]
) -> Response[LifecycleAccepted]:
    result = await local_auth_service.verification.resend(
        data.identifier, client_key=local_auth_service.client_key_for(request)
    )
    if not isinstance(result, LifecycleAccepted):
        route_error(result)
    return Response(content=result, status_code=HTTP_202_ACCEPTED)


async def _confirm_verification(
    data: LocalToken, request: Request[Any, Any, Any], local_auth_service: LocalAuthService[Any]
) -> Response[OperationMessage]:
    result = await local_auth_service.verification.consume(
        data.token, client_key=local_auth_service.client_key_for(request)
    )
    if isinstance(result, VerificationOutcome) and result.status is VerificationStatus.CONSUMED:
        return Response(content=OperationMessage(detail="Account verified."), status_code=HTTP_200_OK)
    route_error(result)


async def _register_account(
    data: LocalRegistration | LocalInvitationRegistration,
    request: Request[Any, Any, Any],
    local_auth_service: LocalAuthService[Any],
    *,
    invitation_token: str | None,
) -> Response[LifecycleAccepted]:
    registration = local_auth_service.registration
    if registration is None:
        route_error(LifecycleRejected())
    result = await registration.register(
        data.identifier,
        data.password,
        display_name=data.display_name,
        invitation_token=invitation_token,
        client_key=local_auth_service.client_key_for(request),
    )
    if isinstance(result, LifecycleAccepted):
        return Response(content=result, status_code=HTTP_202_ACCEPTED)
    route_error(result)


class LocalAuthController(Controller):
    """Public subclassable controller exposing reusable local-auth route handlers.

    Applications configuring ``register_routes=False`` can subclass this
    controller to override, wrap, or selectively replace individual endpoints
    while delegating to the injected ``local_auth_service`` dependency or
    ``await LocalAuthController.<handler>.fn(self, ...)``.
    Because it includes both session and bearer-token handlers, mount it with
    ``LocalAuth.hybrid(...)`` or override unused transport handlers.
    """

    path = "/auth"

    @post(
        "/login",
        name="local.session.login",
        operation_id="LocalSessionLogin",
        summary="Session login",
        description=(
            "Verify a password and establish one native session. A rejected identifier and a rejected "
            "password are reported identically."
        ),
        response_description="The signed-in account projection.",
        status_code=HTTP_200_OK,
        responses=_LOCAL_SESSION_MFA_LOGIN_RESPONSES,
        tags=(_SESSIONS_TAG,),
        auth=public(),
        csrf_required=True,
    )
    async def login(
        self,
        data: JSONBody[LocalCredentials],
        request: Request[Any, Any, Any],
        local_auth_service: NamedDependency[SkipValidation[LocalAuthService[Any]]],
    ) -> Response[LocalAccount | LocalMFAChallenge]:
        """Authenticate a password and establish one native session."""
        return await _session_login(data, request, local_auth_service)

    @post(
        "/logout",
        name="local.session.logout",
        operation_id="LocalSessionLogout",
        summary="Session logout",
        description="Revoke the caller's current session and clear its browser credentials.",
        response_description="The session was revoked.",
        status_code=HTTP_200_OK,
        responses=_LOCAL_AUTH_REQUIRED_RESPONSES,
        tags=(_SESSIONS_TAG,),
        auth=required("session"),
    )
    async def logout(
        self,
        request: Request[Any, Any, Any],
        local_auth_service: NamedDependency[SkipValidation[LocalAuthService[Any]]],
    ) -> Response[OperationMessage]:
        """Revoke the caller's current session and clear browser authentication."""
        return await _session_logout(request, local_auth_service)

    @get(
        "/sessions",
        name="local.session.list",
        operation_id="LocalSessionList",
        summary="List sessions",
        description=(
            "List the caller's own active sessions, with the session used for this request flagged as "
            "current. A caller can never see another account's sessions."
        ),
        response_description="The caller's active sessions.",
        responses=_LOCAL_AUTH_REQUIRED_RESPONSES,
        tags=(_SESSIONS_TAG,),
        auth=required("session"),
    )
    async def list_sessions(
        self,
        request: Request[Any, Any, Any],
        principal: NamedDependency[Principal[Any]],
        local_auth_service: NamedDependency[SkipValidation[LocalAuthService[Any]]],
    ) -> Response[LocalSessionList]:
        """List only the authenticated caller's safe session projections."""
        return await _list_sessions(request, principal, local_auth_service)

    @delete(
        "/sessions/{session_id:str}",
        name="local.session.revoke",
        operation_id="LocalSessionRevoke",
        summary="Revoke session",
        description=(
            "Revoke one of the caller's own sessions. Revoking a session the caller does not own is "
            "reported the same way as revoking one that does not exist."
        ),
        response_description="The session was revoked.",
        status_code=HTTP_200_OK,
        responses=_LOCAL_AUTH_REQUIRED_RESPONSES,
        tags=(_SESSIONS_TAG,),
        auth=required("session"),
    )
    async def revoke_session(
        self,
        session_id: FromPath[str],
        request: Request[Any, Any, Any],
        principal: NamedDependency[Principal[Any]],
        local_auth_service: NamedDependency[SkipValidation[LocalAuthService[Any]]],
    ) -> Response[OperationMessage]:
        """Revoke one session qualified by caller ownership."""
        return await _revoke_session(session_id, request, principal, local_auth_service)

    @post(
        "/token",
        name="local.token.login",
        operation_id="LocalTokenLogin",
        summary="Token login",
        description=(
            "Verify a password and issue an access and refresh token pair. This route shares its rate-limit "
            "budget with session login, so alternating between the two does not widen the allowance."
        ),
        response_description="A newly issued access and refresh token pair.",
        status_code=HTTP_200_OK,
        responses=_LOCAL_TOKEN_MFA_LOGIN_RESPONSES,
        tags=(_TOKENS_TAG,),
        auth=public(),
    )
    async def token_login(
        self,
        data: JSONBody[LocalCredentials],
        request: Request[Any, Any, Any],
        local_auth_service: NamedDependency[SkipValidation[LocalAuthService[Any]]],
    ) -> Response[TokenPair | LocalMFAChallenge]:
        """Authenticate a password and issue a local access/refresh pair."""
        return await _token_login(data, request, local_auth_service)

    @post(
        "/token/refresh",
        name="local.token.refresh",
        operation_id="LocalTokenRefresh",
        summary="Rotate refresh token",
        description=(
            "Exchange one opaque refresh token for a new pair. Rotation is strict: presenting a token that "
            "was already consumed revokes the whole family. Retry a lost response with the same "
            "`Idempotency-Key` to receive the original pair instead of tripping that reuse detection."
        ),
        response_description="A newly rotated access and refresh token pair.",
        status_code=HTTP_200_OK,
        responses=_LOCAL_BAD_REQUEST_RESPONSES,
        tags=(_TOKENS_TAG,),
        auth=public(),
    )
    async def token_refresh(
        self,
        data: JSONBody[LocalToken],
        request: Request[Any, Any, Any],
        local_auth_service: NamedDependency[SkipValidation[LocalAuthService[Any]]],
        idempotency_key: Annotated[str | None, HeaderParameter(name="Idempotency-Key")] = None,
    ) -> Response[TokenPair]:
        """Strictly rotate one opaque refresh token."""
        return await _token_refresh(data, request, local_auth_service, idempotency_key=idempotency_key)

    @post(
        "/token/revoke",
        name="local.token.revoke",
        operation_id="LocalTokenRevoke",
        summary="Revoke refresh token",
        description=(
            "Revoke the presented refresh token and the rest of its family. The caller must hold a valid "
            "access token for the account that owns the token."
        ),
        response_description="The token family was revoked.",
        status_code=HTTP_200_OK,
        guards=(require_local_bearer,),
        responses=_LOCAL_AUTH_REQUIRED_RESPONSES,
        tags=(_TOKENS_TAG,),
        auth=required("bearer"),
    )
    async def token_revoke(
        self,
        data: JSONBody[LocalToken],
        principal: NamedDependency[Principal[Any]],
        local_auth_service: NamedDependency[SkipValidation[LocalAuthService[Any]]],
    ) -> Response[OperationMessage]:
        """Revoke the authenticated caller's presented local refresh family."""
        return await _token_revoke(data, principal, local_auth_service)

    @post(
        "/password/recovery",
        name="local.password.recovery",
        operation_id="LocalPasswordRecovery",
        summary="Request password recovery",
        description=(
            "Request a recovery token for an identifier. The response is identical whether or not the "
            "account exists, so it never confirms one."
        ),
        response_description="The request was accepted for processing.",
        status_code=HTTP_202_ACCEPTED,
        responses=_LOCAL_BAD_REQUEST_RESPONSES,
        tags=(_PASSWORDS_TAG,),
        auth=public(),
    )
    async def recovery(
        self,
        data: JSONBody[LocalIdentifier],
        request: Request[Any, Any, Any],
        local_auth_service: NamedDependency[SkipValidation[LocalAuthService[Any]]],
    ) -> Response[LifecycleAccepted]:
        """Return the common recovery-request response for every identifier."""
        return await _request_recovery(data, request, local_auth_service)

    @post(
        "/password/reset",
        name="local.password.reset",
        operation_id="LocalPasswordReset",
        summary="Reset password",
        description=(
            "Consume one recovery token and replace the account password. The token is single-use, and a "
            "successful reset raises the account security epoch, invalidating every credential issued before it."
        ),
        response_description="The password was replaced.",
        status_code=HTTP_200_OK,
        responses=_LOCAL_BAD_REQUEST_RESPONSES,
        tags=(_PASSWORDS_TAG,),
        auth=public(),
    )
    async def reset_password(
        self,
        data: JSONBody[LocalPasswordReset],
        request: Request[Any, Any, Any],
        local_auth_service: NamedDependency[SkipValidation[LocalAuthService[Any]]],
    ) -> Response[OperationMessage]:
        """Consume one recovery token and replace its account password."""
        return await _reset_password(data, request, local_auth_service)

    @post(
        "/verification",
        name="local.verification.resend",
        operation_id="LocalVerificationResend",
        summary="Request account verification",
        description=(
            "Request a verification token for an identifier. The response is identical whether or not the "
            "account exists or is already verified, so it never confirms one."
        ),
        response_description="The request was accepted for processing.",
        status_code=HTTP_202_ACCEPTED,
        responses=_LOCAL_BAD_REQUEST_RESPONSES,
        tags=(_VERIFICATION_TAG,),
        auth=public(),
    )
    async def verify_resend(
        self,
        data: JSONBody[LocalIdentifier],
        request: Request[Any, Any, Any],
        local_auth_service: NamedDependency[SkipValidation[LocalAuthService[Any]]],
    ) -> Response[LifecycleAccepted]:
        """Return the common verification-request response for every identifier."""
        return await _resend_verification(data, request, local_auth_service)

    @post(
        "/verification/confirm",
        name="local.verification.confirm",
        operation_id="LocalVerificationConfirm",
        summary="Confirm account verification",
        description="Consume one single-use verification token and mark its account verified.",
        response_description="The account was verified.",
        status_code=HTTP_200_OK,
        responses=_LOCAL_BAD_REQUEST_RESPONSES,
        tags=(_VERIFICATION_TAG,),
        auth=public(),
    )
    async def verify_consume(
        self,
        data: JSONBody[LocalToken],
        request: Request[Any, Any, Any],
        local_auth_service: NamedDependency[SkipValidation[LocalAuthService[Any]]],
    ) -> Response[OperationMessage]:
        """Consume one account-verification token."""
        return await _confirm_verification(data, request, local_auth_service)

    @post(
        "/register",
        name="local.registration",
        operation_id="LocalRegister",
        summary="Register",
        description=(
            "Create an account under the public registration policy. The response is identical whether or "
            "not the identifier was already taken, so it never confirms an existing account."
        ),
        response_description="The registration was accepted for processing.",
        status_code=HTTP_202_ACCEPTED,
        responses=_LOCAL_BAD_REQUEST_RESPONSES,
        tags=(_REGISTRATION_TAG,),
        auth=public(),
    )
    async def register(
        self,
        data: JSONBody[LocalRegistration],
        request: Request[Any, Any, Any],
        local_auth_service: NamedDependency[SkipValidation[LocalAuthService[Any]]],
    ) -> Response[LifecycleAccepted]:
        """Apply the configured public registration policy."""
        return await _register_account(data, request, local_auth_service, invitation_token=None)


class _LocalSessionController(Controller):
    path = "/"
    tags = (_SESSIONS_TAG,)

    @post(
        "/login",
        name="local.session.login",
        operation_id="LocalSessionLogin",
        summary="Session login",
        description=(
            "Verify a password and establish one native session. A rejected identifier and a rejected "
            "password are reported identically."
        ),
        response_description="The signed-in account projection.",
        status_code=HTTP_200_OK,
        responses=_LOCAL_SESSION_MFA_LOGIN_RESPONSES,
        auth=public(),
        csrf_required=True,
    )
    async def login(
        self,
        data: JSONBody[LocalCredentials],
        request: Request[Any, Any, Any],
        local_auth_service: NamedDependency[SkipValidation[LocalAuthService[Any]]],
    ) -> Response[LocalAccount | LocalMFAChallenge]:
        """Authenticate a password and establish one native session."""
        return await _session_login(data, request, local_auth_service)

    @post(
        "/logout",
        name="local.session.logout",
        operation_id="LocalSessionLogout",
        summary="Session logout",
        description="Revoke the caller's current session and clear its browser credentials.",
        response_description="The session was revoked.",
        status_code=HTTP_200_OK,
        responses=_LOCAL_AUTH_REQUIRED_RESPONSES,
        auth=required("session"),
    )
    async def logout(
        self,
        request: Request[Any, Any, Any],
        local_auth_service: NamedDependency[SkipValidation[LocalAuthService[Any]]],
    ) -> Response[OperationMessage]:
        """Revoke the caller's current session and clear browser authentication."""
        return await _session_logout(request, local_auth_service)

    @get(
        "/sessions",
        name="local.session.list",
        operation_id="LocalSessionList",
        summary="List sessions",
        description=(
            "List the caller's own active sessions, with the session used for this request flagged as "
            "current. A caller can never see another account's sessions."
        ),
        response_description="The caller's active sessions.",
        responses=_LOCAL_AUTH_REQUIRED_RESPONSES,
        auth=required("session"),
    )
    async def list_sessions(
        self,
        request: Request[Any, Any, Any],
        principal: NamedDependency[Principal[Any]],
        local_auth_service: NamedDependency[SkipValidation[LocalAuthService[Any]]],
    ) -> Response[LocalSessionList]:
        """List only the authenticated caller's safe session projections."""
        return await _list_sessions(request, principal, local_auth_service)

    @delete(
        "/sessions/{session_id:str}",
        name="local.session.revoke",
        operation_id="LocalSessionRevoke",
        summary="Revoke session",
        description=(
            "Revoke one of the caller's own sessions. Revoking a session the caller does not own is "
            "reported the same way as revoking one that does not exist."
        ),
        response_description="The session was revoked.",
        status_code=HTTP_200_OK,
        responses=_LOCAL_AUTH_REQUIRED_RESPONSES,
        auth=required("session"),
    )
    async def revoke_session(
        self,
        session_id: FromPath[str],
        request: Request[Any, Any, Any],
        principal: NamedDependency[Principal[Any]],
        local_auth_service: NamedDependency[SkipValidation[LocalAuthService[Any]]],
    ) -> Response[OperationMessage]:
        """Revoke one session qualified by caller ownership."""
        return await _revoke_session(session_id, request, principal, local_auth_service)


def _make_mfa_completion_controller(
    *,
    route_path: str,
    route_name: str,
    operation_id: str,
    summary: str,
    description: str,
    response_description: str,
    tag: str,
    transport: Literal["session", "tokens"],
    return_model: type[LocalAccount | TokenPair],
    csrf_required: bool,
) -> type[Controller]:
    class_name = f"_{operation_id}Controller"
    post_kwargs: dict[str, Any] = {"csrf_required": True} if csrf_required else {}

    async def complete(
        self: Controller,
        data: JSONBody[LocalMFACompletion],
        request: Request[Any, Any, Any],
        local_auth_service: NamedDependency[SkipValidation[LocalAuthService[Any]]],
    ) -> Response[LocalAccount | TokenPair]:
        """Verify one challenge factor and establish the configured transport."""
        del self
        result = await local_auth_service.complete_mfa_login(
            request,
            data.challenge,
            account_id=data.account_id,
            method=data.method,
            method_id=data.method_id,
            code=data.code,
            transport=transport,
        )
        if not isinstance(result, return_model):
            route_error(result)
        return Response(content=result, status_code=HTTP_200_OK)

    complete.__annotations__["return"] = Response[LocalAccount] if return_model is LocalAccount else Response[TokenPair]
    complete.__qualname__ = f"{class_name}.complete"
    handler = post(
        route_path,
        name=route_name,
        operation_id=operation_id,
        summary=summary,
        description=description,
        response_description=response_description,
        status_code=HTTP_200_OK,
        responses=_LOCAL_BAD_REQUEST_RESPONSES,
        auth=public(),
        **post_kwargs,
    )(complete)
    return cast(
        "type[Controller]",
        type(
            class_name,
            (Controller,),
            {
                "__module__": __name__,
                "__doc__": f"Complete MFA-gated {transport} password logins.",
                "path": "/",
                "tags": (tag,),
                "complete": handler,
            },
        ),
    )


_LOCAL_SESSION_MFA_CONTROLLER = _make_mfa_completion_controller(
    route_path="/login/mfa",
    route_name="local.session.login.mfa",
    operation_id="LocalSessionMFALogin",
    summary="Complete session login MFA",
    description="Complete the one-time MFA challenge returned by session password login.",
    response_description="The signed-in account projection.",
    tag=_SESSIONS_TAG,
    transport="session",
    return_model=LocalAccount,
    csrf_required=True,
)


class _LocalTokenController(Controller):
    path = "/"
    tags = (_TOKENS_TAG,)

    @post(
        "/token",
        name="local.token.login",
        operation_id="LocalTokenLogin",
        summary="Token login",
        description=(
            "Verify a password and issue an access and refresh token pair. This route shares its rate-limit "
            "budget with session login, so alternating between the two does not widen the allowance."
        ),
        response_description="A newly issued access and refresh token pair.",
        status_code=HTTP_200_OK,
        responses=_LOCAL_TOKEN_MFA_LOGIN_RESPONSES,
        auth=public(),
    )
    async def login(
        self,
        data: JSONBody[LocalCredentials],
        request: Request[Any, Any, Any],
        local_auth_service: NamedDependency[SkipValidation[LocalAuthService[Any]]],
    ) -> Response[TokenPair | LocalMFAChallenge]:
        """Authenticate a password and issue a local access/refresh pair."""
        return await _token_login(data, request, local_auth_service)

    @post(
        "/token/refresh",
        name="local.token.refresh",
        operation_id="LocalTokenRefresh",
        summary="Rotate refresh token",
        description=(
            "Exchange one opaque refresh token for a new pair. Rotation is strict: presenting a token that "
            "was already consumed revokes the whole family. Retry a lost response with the same "
            "`Idempotency-Key` to receive the original pair instead of tripping that reuse detection."
        ),
        response_description="A newly rotated access and refresh token pair.",
        status_code=HTTP_200_OK,
        responses=_LOCAL_BAD_REQUEST_RESPONSES,
        auth=public(),
    )
    async def refresh(
        self,
        data: JSONBody[LocalToken],
        request: Request[Any, Any, Any],
        local_auth_service: NamedDependency[SkipValidation[LocalAuthService[Any]]],
        idempotency_key: Annotated[str | None, HeaderParameter(name="Idempotency-Key")] = None,
    ) -> Response[TokenPair]:
        """Strictly rotate one opaque refresh token."""
        return await _token_refresh(data, request, local_auth_service, idempotency_key=idempotency_key)

    @post(
        "/token/revoke",
        name="local.token.revoke",
        operation_id="LocalTokenRevoke",
        summary="Revoke refresh token",
        description=(
            "Revoke the presented refresh token and the rest of its family. The caller must hold a valid "
            "access token for the account that owns the token."
        ),
        response_description="The token family was revoked.",
        status_code=HTTP_200_OK,
        guards=(require_local_bearer,),
        responses=_LOCAL_AUTH_REQUIRED_RESPONSES,
        auth=required("bearer"),
    )
    async def revoke(
        self,
        data: JSONBody[LocalToken],
        principal: NamedDependency[Principal[Any]],
        local_auth_service: NamedDependency[SkipValidation[LocalAuthService[Any]]],
    ) -> Response[OperationMessage]:
        """Revoke the authenticated caller's presented local refresh family."""
        return await _token_revoke(data, principal, local_auth_service)


_LOCAL_TOKEN_MFA_CONTROLLER = _make_mfa_completion_controller(
    route_path="/token/mfa",
    route_name="local.token.login.mfa",
    operation_id="LocalTokenMFALogin",
    summary="Complete token login MFA",
    description="Complete the one-time MFA challenge returned by token password login.",
    response_description="A newly issued access and refresh token pair.",
    tag=_TOKENS_TAG,
    transport="tokens",
    return_model=TokenPair,
    csrf_required=False,
)


class _LocalLifecycleController(Controller):
    """Group password-recovery and account-verification routes without controller-level tags.

    Litestar unions tags up the ownership chain, so each handler declares its
    own tag to keep password-recovery and account-verification routes separate.
    """

    path = "/"

    @post(
        "/password/recovery",
        name="local.password.recovery",
        operation_id="LocalPasswordRecovery",
        summary="Request password recovery",
        description=(
            "Request a recovery token for an identifier. The response is identical whether or not the "
            "account exists, so it never confirms one."
        ),
        response_description="The request was accepted for processing.",
        status_code=HTTP_202_ACCEPTED,
        responses=_LOCAL_BAD_REQUEST_RESPONSES,
        tags=(_PASSWORDS_TAG,),
        auth=public(),
    )
    async def recovery(
        self,
        data: JSONBody[LocalIdentifier],
        request: Request[Any, Any, Any],
        local_auth_service: NamedDependency[SkipValidation[LocalAuthService[Any]]],
    ) -> Response[LifecycleAccepted]:
        """Return the common recovery-request response for every identifier."""
        return await _request_recovery(data, request, local_auth_service)

    @post(
        "/password/reset",
        name="local.password.reset",
        operation_id="LocalPasswordReset",
        summary="Reset password",
        description=(
            "Consume one recovery token and replace the account password. The token is single-use, and a "
            "successful reset raises the account security epoch, invalidating every credential issued before it."
        ),
        response_description="The password was replaced.",
        status_code=HTTP_200_OK,
        responses=_LOCAL_BAD_REQUEST_RESPONSES,
        tags=(_PASSWORDS_TAG,),
        auth=public(),
    )
    async def reset(
        self,
        data: JSONBody[LocalPasswordReset],
        request: Request[Any, Any, Any],
        local_auth_service: NamedDependency[SkipValidation[LocalAuthService[Any]]],
    ) -> Response[OperationMessage]:
        """Consume one recovery token and replace its account password."""
        return await _reset_password(data, request, local_auth_service)

    @post(
        "/verification",
        name="local.verification.resend",
        operation_id="LocalVerificationResend",
        summary="Request account verification",
        description=(
            "Request a verification token for an identifier. The response is identical whether or not the "
            "account exists or is already verified, so it never confirms one."
        ),
        response_description="The request was accepted for processing.",
        status_code=HTTP_202_ACCEPTED,
        responses=_LOCAL_BAD_REQUEST_RESPONSES,
        tags=(_VERIFICATION_TAG,),
        auth=public(),
    )
    async def verification(
        self,
        data: JSONBody[LocalIdentifier],
        request: Request[Any, Any, Any],
        local_auth_service: NamedDependency[SkipValidation[LocalAuthService[Any]]],
    ) -> Response[LifecycleAccepted]:
        """Return the common verification-request response for every identifier."""
        return await _resend_verification(data, request, local_auth_service)

    @post(
        "/verification/confirm",
        name="local.verification.confirm",
        operation_id="LocalVerificationConfirm",
        summary="Confirm account verification",
        description="Consume one single-use verification token and mark its account verified.",
        response_description="The account was verified.",
        status_code=HTTP_200_OK,
        responses=_LOCAL_BAD_REQUEST_RESPONSES,
        tags=(_VERIFICATION_TAG,),
        auth=public(),
    )
    async def confirm_verification(
        self,
        data: JSONBody[LocalToken],
        request: Request[Any, Any, Any],
        local_auth_service: NamedDependency[SkipValidation[LocalAuthService[Any]]],
    ) -> Response[OperationMessage]:
        """Consume one account-verification token."""
        return await _confirm_verification(data, request, local_auth_service)


def _make_registration_controller(*, invite_only: bool) -> type[Controller]:
    class_name = "_LocalInviteRegistrationController" if invite_only else "_LocalPublicRegistrationController"
    summary = "Register with an invitation" if invite_only else "Register"
    description = (
        "Create an account with a single-use invitation token under the invite-only registration "
        "policy. The response is identical for a rejected token and a taken identifier."
        if invite_only
        else "Create an account under the public registration policy. The response is identical whether or "
        "not the identifier was already taken, so it never confirms an existing account."
    )

    async def register(
        self: Controller,
        data: JSONBody[LocalRegistration | LocalInvitationRegistration],
        request: Request[Any, Any, Any],
        local_auth_service: NamedDependency[SkipValidation[LocalAuthService[Any]]],
    ) -> Response[LifecycleAccepted]:
        """Apply the configured registration policy."""
        del self
        token = data.invitation_token if isinstance(data, LocalInvitationRegistration) else None
        return await _register_account(data, request, local_auth_service, invitation_token=token)

    body_type: Any = JSONBody
    register.__annotations__["data"] = (
        body_type[LocalInvitationRegistration] if invite_only else body_type[LocalRegistration]
    )
    register.__qualname__ = f"{class_name}.register"
    handler = post(
        "/register",
        name="local.registration",
        operation_id="LocalRegister",
        summary=summary,
        description=description,
        response_description="The registration was accepted for processing.",
        status_code=HTTP_202_ACCEPTED,
        responses=_LOCAL_BAD_REQUEST_RESPONSES,
        auth=public(),
    )(register)
    return cast(
        "type[Controller]",
        type(
            class_name,
            (Controller,),
            {"__module__": __name__, "path": "/", "tags": (_REGISTRATION_TAG,), "register": handler},
        ),
    )


_LOCAL_PUBLIC_REGISTRATION_CONTROLLER = _make_registration_controller(invite_only=False)
_LOCAL_INVITE_REGISTRATION_CONTROLLER = _make_registration_controller(invite_only=True)


class _LocalSessionPasswordController(Controller):
    path = "/"
    tags = (_PASSWORDS_TAG,)

    @post(
        "/password/change",
        name="local.session.password.change",
        operation_id="LocalPasswordChange",
        summary="Change password",
        description=(
            "Replace the caller's password after re-verifying the current one. The caller's own session is "
            "rebound and stays usable; every other session and credential for the account is invalidated."
        ),
        response_description="The password was replaced.",
        status_code=HTTP_200_OK,
        responses=_LOCAL_REAUTHENTICATION_RESPONSES,
        auth=required("session"),
    )
    async def change(
        self,
        data: JSONBody[LocalPasswordChange],
        request: Request[Any, Any, Any],
        principal: NamedDependency[Principal[Any]],
        local_auth_service: NamedDependency[SkipValidation[LocalAuthService[Any]]],
    ) -> Response[OperationMessage]:
        """Change the session caller's password and rebind its session."""
        account_id = principal_id(principal)
        if account_id is None:
            route_error(InvalidCredentials(), credentials=True)
        result = await local_auth_service.change_session_password(request, account_id, data)
        return _password_change_response(result)


def _make_token_password_controller(*, route_path: str, operation_id: str, summary: str) -> type[Controller]:
    class_name = f"_{operation_id}Controller"

    async def change(
        self: Controller,
        data: JSONBody[LocalPasswordChange],
        principal: NamedDependency[Principal[Any]],
        local_auth_service: NamedDependency[SkipValidation[LocalAuthService[Any]]],
    ) -> Response[OperationMessage]:
        """Change the local bearer caller's password."""
        del self
        return await _change_token_password(data, principal, local_auth_service)

    change.__qualname__ = f"{class_name}.change"
    handler = post(
        route_path,
        name="local.token.password.change",
        operation_id=operation_id,
        summary=summary,
        description=(
            "Replace the password of the account named by the caller's access token, after re-verifying "
            "the current one. Every credential for the account, including the caller's own, is invalidated."
        ),
        response_description="The password was replaced.",
        status_code=HTTP_200_OK,
        guards=(require_local_bearer,),
        responses=_LOCAL_REAUTHENTICATION_RESPONSES,
        auth=required("bearer"),
    )(change)
    return cast(
        "type[Controller]",
        type(
            class_name,
            (Controller,),
            {"__module__": __name__, "path": "/", "tags": (_PASSWORDS_TAG,), "change": handler},
        ),
    )


_LOCAL_TOKEN_PASSWORD_CONTROLLER = _make_token_password_controller(
    route_path="/token/password/change", operation_id="LocalTokenPasswordChange", summary="Change password (bearer)"
)
_LOCAL_TOKEN_ONLY_PASSWORD_CONTROLLER = _make_token_password_controller(
    route_path="/password/change", operation_id="LocalPasswordChange", summary="Change password"
)


async def _change_token_password(
    data: LocalPasswordChange, principal: Principal[Any], local_auth_service: LocalAuthService[Any]
) -> Response[OperationMessage]:
    account_id = principal_id(principal)
    if account_id is None:
        route_error(InvalidCredentials(), credentials=True)
    result = await local_auth_service.change_token_password(account_id, data)
    return _password_change_response(result)


def _password_change_response(result: object) -> Response[OperationMessage]:
    if isinstance(result, PasswordChangeOutcome) and result.status is PasswordChangeStatus.CHANGED:
        return Response(content=OperationMessage(detail="Password changed."), status_code=HTTP_200_OK)
    route_error(result)

from collections.abc import Mapping
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from typing import Any, cast
from urllib.parse import parse_qs, urlsplit

import pytest
from litestar import Litestar, Request, Response, post
from litestar.config.app import AppConfig
from litestar.config.csrf import CSRFConfig
from litestar.datastructures import Cookie
from litestar.di import Provide
from litestar.exceptions import (
    ImproperlyConfiguredException,
    InternalServerException,
    NotAuthorizedException,
    PermissionDeniedException,
    ServiceUnavailableException,
    TooManyRequestsException,
)
from litestar.stores.memory import MemoryStore
from litestar.testing import AsyncTestClient

from litestar_security import SecurityConfig, SecurityPlugin, any_of
from litestar_security.accounts import (
    LocalAccount,
    PasswordReauthenticationProof,
    RateLimitGuard,
    RateLimitPolicy,
    StepUpCredential,
    StepUpService,
    StoreRateLimiter,
    TokenPair,
    build_mfa_routes,
)
from litestar_security.authentication import (
    Authenticated,
    AuthenticationEvidence,
    AuthenticationMechanism,
    InvalidCredentials,
    NoCredentials,
    PresentedCredential,
    VerificationUnavailable,
)
from litestar_security.context import Principal
from litestar_security.providers.oauth import (
    OAUTH_BINDING_COOKIE_NAME,
    AccountLinkError,
    InvalidOAuthCallback,
    InvalidProviderGrantError,
    LinkedProviderAccount,
    MemoryOAuthAccountStore,
    MemoryOAuthTransactionStore,
    OAuthAccountError,
    OAuthAccountService,
    OAuthAuthorization,
    OAuthCallbackOutcome,
    OAuthConfig,
    OAuthLifecycleService,
    OAuthLink,
    OAuthLocalAuthTransport,
    OAuthLogout,
    OAuthOperation,
    OAuthOperationSummary,
    OAuthProviderError,
    OAuthProviderRegistration,
    OAuthReauthenticationOutcome,
    OAuthRedirectPolicy,
    OAuthRevalidationOutcome,
    OAuthScopeUpgrade,
    OAuthStepUp,
    OAuthStepUpAuthorization,
    OAuthTransactionService,
    OAuthTransactionUnavailable,
    OIDCBackchannelLogout,
    OIDCLogoutIdentity,
    OIDCLogoutLifecycleService,
    OIDCReauthenticationPolicy,
    ProtectedOAuthSecret,
    ProviderIdentity,
    ProviderTokenSet,
    SecretStr,
    StepUpOAuthAuthorizer,
    build_oauth_routes,
)
from litestar_security.testing import FakeOAuthProvider, InMemoryStepUpStore

NOW = datetime(2026, 7, 28, tzinfo=timezone.utc)


def oauth_fake_provider() -> FakeOAuthProvider:
    return FakeOAuthProvider(
        name="example",
        tokens=ProviderTokenSet(
            access_token=SecretStr("access"),
            token_type="Bearer",  # noqa: S106 - standardized OAuth token type
            scopes=frozenset({"profile"}),
            expires_at=NOW + timedelta(hours=1),
        ),
        identity=ProviderIdentity(
            provider="example",
            issuer="https://issuer.example",
            subject="subject",
            display_name="User",
            email=None,
            email_verified=False,
            raw_claims={},
        ),
    )


class RouteService:
    provider_names = frozenset({"example"})

    def __init__(self) -> None:
        self.operations: list[OAuthOperation] = []
        self.logout_redirect = False

    async def begin(  # noqa: PLR0913 - fake mirrors the explicit public service contract
        self,
        *,
        provider: str,
        operation: OAuthOperation,
        account_id: str | None,
        provider_account_id: str | None,
        return_to: str,
        scopes: frozenset[str] | None,
        step_up_grant: str | None,
        request: Request[Any, Any, Any],
    ) -> OAuthAuthorization:
        del account_id, provider_account_id, return_to, scopes, step_up_grant, request
        self.operations.append(operation)
        return OAuthAuthorization(
            url=f"https://issuer.example/authorize?provider={provider}",
            binding_cookie=Cookie(
                key="__Host-litestar-security-oauth",
                value="binding",
                path="/",
                secure=True,
                httponly=True,
                samesite="lax",
            ),
        )

    async def complete_callback(
        self, *, provider: str, code: str, state: str, request: Request[Any, Any, Any]
    ) -> object:
        del code, state, request
        return SimpleNamespace(operation=OAuthOperation.LOGIN, provider=provider, return_to="/")

    async def cancel_callback(self, *, provider: str, state: str, request: Request[Any, Any, Any]) -> str:
        del provider, state, request
        return "/"

    async def establish_login(self, outcome: object, *, request: Request[Any, Any, Any]) -> OAuthOperationSummary:
        del request
        return OAuthOperationSummary(
            detail="Authenticated.", provider_account_id=f"{cast('Any', outcome).provider}-account"
        )

    async def revalidate(self, **kwargs: object) -> OAuthAuthorization:
        provider = cast("str", kwargs["provider"])
        return OAuthAuthorization(
            url=f"https://issuer.example/authorize?provider={provider}",
            binding_cookie=Cookie(
                key="__Host-litestar-security-oauth",
                value="binding",
                path="/",
                secure=True,
                httponly=True,
                samesite="lax",
            ),
        )

    async def reauthenticate(self, **kwargs: object) -> OAuthAuthorization:
        return await self.revalidate(**kwargs)

    async def unlink(self, **kwargs: object) -> OAuthOperationSummary:
        del kwargs
        return OAuthOperationSummary(detail="Unlinked.")

    async def revoke(self, **kwargs: object) -> OAuthOperationSummary:
        del kwargs
        return OAuthOperationSummary(detail="Revoked.")

    async def logout(self, **kwargs: object) -> OAuthLogout:
        del kwargs
        return OAuthLogout(redirect_url="https://issuer.example/logout" if self.logout_redirect else None)


class Protector:
    active_key_version = "v1"

    async def protect(self, secret: bytes, *, associated_data: bytes) -> ProtectedOAuthSecret:
        del associated_data
        return ProtectedOAuthSecret(ciphertext=secret[::-1], key_version=self.active_key_version)

    async def unprotect(self, protected: ProtectedOAuthSecret, *, associated_data: bytes) -> bytes:
        del associated_data
        return protected.ciphertext[::-1]


class LocalTransport:
    def __init__(self) -> None:
        self.established: list[str] = []
        self.logged_out: list[str] = []

    async def establish(
        self,
        *,
        account_id: str,
        identity: ProviderIdentity,
        request: Request[Any, Any, Any],
        authenticated_at: datetime,
    ) -> OAuthOperationSummary:
        del identity, request, authenticated_at
        self.established.append(account_id)
        return OAuthOperationSummary(detail="Authenticated.", provider_account_id=account_id)

    async def logout(self, *, account_id: str, request: Request[Any, Any, Any]) -> None:
        del request
        self.logged_out.append(account_id)


class SessionLogout:
    async def logout(self, request: Request[Any, Any, Any]) -> None:
        del request


class VerifiedLocalServices:
    refresh_tokens = None

    def __init__(self) -> None:
        self.session_auth = SessionLogout()
        self.established: list[str] = []

    async def verified_login(self, request: Request[Any, Any, Any], account_id: str, **kwargs: object) -> object:
        del request, kwargs
        self.established.append(account_id)
        return LocalAccount(account_id=account_id, display_name="User")


class ConfigurableLocalServices:
    def __init__(
        self, result: object, *, session_auth: object | None = None, refresh_tokens: object | None = None
    ) -> None:
        self.result = result
        self.session_auth = session_auth
        self.refresh_tokens = refresh_tokens

    async def verified_login(self, request: Request[Any, Any, Any], account_id: str, **kwargs: object) -> object:
        del request, account_id, kwargs
        return self.result


class StepUpAuthorizer:
    def __init__(self, *, epoch: int = 2) -> None:
        self.epoch = epoch
        self.purposes: list[str] = []
        self.issued_purposes: list[str] = []

    async def authorize(
        self, *, grant: str, account_id: str, purpose: str, request: Request[Any, Any, Any]
    ) -> OAuthStepUpAuthorization:
        del grant, account_id, request
        self.purposes.append(purpose)
        return OAuthStepUpAuthorization(security_epoch=self.epoch, session_binding="session-binding")

    async def current_security_epoch(self, account_id: str) -> int:
        del account_id
        return self.epoch

    def session_binding(self, request: Request[Any, Any, Any]) -> str:
        del request
        return "session-binding"

    async def issue(self, *, purpose: str, **kwargs: object) -> StepUpCredential:
        del kwargs
        self.issued_purposes.append(purpose)
        return StepUpCredential(
            token="provider-step-up",  # noqa: S106 - fixed opaque test credential
            purpose=purpose,
            expires_at=NOW + timedelta(minutes=5),
        )


class ReauthenticationProvider(FakeOAuthProvider):
    def build_reauthentication_url(self, start: object, *, max_age: int) -> str:
        return f"{self.build_authorization_url(cast('Any', start))}&max_age={max_age}"


class CallbackStepUpService:
    """Return one controlled step-up callback result."""

    def __init__(self, result: object) -> None:
        self.result = result

    async def consume(self, _grant: str, **kwargs: object) -> object:
        del kwargs
        return self.result


class BrokenCallbackStepUpService:
    """Simulate an unavailable application-owned step-up service."""

    async def consume(self, _grant: str, **kwargs: object) -> object:
        del _grant, kwargs
        raise RuntimeError


def step_up_oauth_authorizer(
    *, epochs: dict[str, int | None], transport_binding: bytes = b"transport-binding"
) -> tuple[StepUpOAuthAuthorizer, StepUpService]:
    async def current_epoch(account_id: str) -> int | None:
        return epochs.get(account_id)

    service = StepUpService(InMemoryStepUpStore(), clock=lambda: NOW, entropy=lambda _size: b"s" * 32)
    return (
        StepUpOAuthAuthorizer(
            service=service,
            current_epoch=current_epoch,
            transport_binding=lambda _request: transport_binding,
            session_binding=lambda _request: "session-binding",
        ),
        service,
    )


async def issue_step_up_grant(
    service: StepUpService, *, epoch: int, purpose: str, transport_binding: bytes = b"transport-binding"
) -> str:
    grant = await service.issue(
        principal_id="account-1",
        security_epoch=epoch,
        purpose=purpose,
        transport_binding=transport_binding,
        evidence=AuthenticationEvidence(
            mechanism="totp", slot="mfa", authenticated_at=NOW, methods=frozenset({"totp"})
        ),
    )
    assert isinstance(grant, StepUpCredential)
    return grant.token


class LogoutConsumer:
    def __init__(self) -> None:
        self.tokens: list[str] = []
        self.verified_token_ids: list[str] = []

    async def consume(self, provider: str, logout_token: str, *, now: datetime) -> OIDCLogoutIdentity:
        del now
        self.tokens.append(logout_token)
        identity = OIDCLogoutIdentity(
            provider, "https://issuer.example", "subject", "sid-1", "jti-1", NOW + timedelta(minutes=5)
        )
        self.verified_token_ids.append(identity.token_id)
        return identity


class LogoutSessions:
    def __init__(self) -> None:
        self.calls: list[str] = []
        self.consumed: set[str] = set()
        self.frontchannel_owners: dict[tuple[str, str, str], str] = {}
        self.frontchannel_consumed: set[tuple[str, str, str]] = set()

    async def consume_backchannel(self, identity: OIDCLogoutIdentity, *, now: datetime) -> int | None:
        del now
        if identity.token_id in self.consumed:
            return None
        self.consumed.add(identity.token_id)
        self.calls.append(cast("str", identity.session_id))
        return 1

    async def revoke_frontchannel(
        self, provider: str, issuer: str, session_id: str, *, binding: str, now: datetime
    ) -> int | None:
        del now
        key = (provider, issuer, session_id)
        if key in self.frontchannel_consumed or self.frontchannel_owners.get(key) != binding:
            return None
        self.frontchannel_consumed.add(key)
        self.calls.append(session_id)
        return 1


def oauth_config(*, register_routes: bool = True) -> OAuthConfig:
    return OAuthConfig(oauth_service=RouteService(), register_routes=register_routes)


def lifecycle_service(  # noqa: PLR0913 - test builder mirrors explicit lifecycle dependencies
    *,
    provider: FakeOAuthProvider,
    store: MemoryOAuthAccountStore | None = None,
    step_up: StepUpAuthorizer | None = None,
    local: LocalTransport | OAuthLocalAuthTransport | None = None,
    return_to: frozenset[str] = frozenset({"/"}),
    rp_logout: bool = True,
    retain_tokens: bool = False,
    reauthentication: Mapping[str, OIDCReauthenticationPolicy] | None = None,
    clock: object = lambda: NOW,
) -> OAuthLifecycleService:
    return OAuthLifecycleService(
        registrations=(
            OAuthProviderRegistration(
                provider=provider,
                redirect_uri="https://app.example/auth/oauth/example/callback",
                default_scopes=frozenset({"profile"}),
                expected_issuer="https://issuer.example",
                end_session_endpoint="https://issuer.example/logout" if rp_logout else None,
                post_logout_redirect_uri="https://app.example/logged-out" if rp_logout else None,
                retain_tokens=retain_tokens,
                reauthentication=reauthentication or {},
            ),
        ),
        transactions=OAuthTransactionService(
            store=MemoryOAuthTransactionStore(protector=Protector()),
            pepper=b"p" * 32,
            redirects=OAuthRedirectPolicy(
                callback_uris={"example": frozenset({"https://app.example/auth/oauth/example/callback"})},
                return_to=return_to,
            ),
        ),
        accounts=OAuthAccountService(store=store or MemoryOAuthAccountStore(), provision_unknown=True),
        local=local or LocalTransport(),
        step_up=step_up,
        clock=cast("Any", clock),
    )


def oauth_app(*, openapi: bool, oauth_service: RouteService | None = None, authenticated: bool = True) -> Litestar:
    config = OAuthConfig(oauth_service=oauth_service or RouteService())

    def provide_principal() -> Principal[object]:
        return Principal(id="account-1") if authenticated else Principal[object].anonymous()

    kwargs = {
        "route_handlers": [build_oauth_routes(config)],
        "dependencies": {"principal": Provide(provide_principal, sync_to_thread=False)},
    }
    return Litestar(**kwargs) if openapi else Litestar(**kwargs, openapi_config=None)  # type: ignore[arg-type]


async def test_step_up_oauth_authorizer_consumes_one_grant_once() -> None:
    authorizer, service = step_up_oauth_authorizer(epochs={"account-1": 2})
    request = cast("Request[Any, Any, Any]", type("BrowserRequest", (), {})())
    grant = await issue_step_up_grant(service, epoch=2, purpose="oauth-link")

    authorization = await authorizer.authorize(
        grant=grant, account_id="account-1", purpose="oauth-link", request=request
    )

    assert authorization == OAuthStepUpAuthorization(security_epoch=2, session_binding="session-binding")
    with pytest.raises(NotAuthorizedException, match="Fresh step-up") as consumed:
        await authorizer.authorize(grant=grant, account_id="account-1", purpose="oauth-link", request=request)
    assert consumed.value.status_code == 401


@pytest.mark.parametrize(
    ("issued_purpose", "requested_purpose", "issued_binding"),
    [("oauth-link", "oauth-unlink", b"transport-binding"), ("oauth-link", "oauth-link", b"other-binding")],
)
async def test_step_up_oauth_authorizer_rejects_wrong_purpose_or_transport_binding(
    issued_purpose: str, requested_purpose: str, issued_binding: bytes
) -> None:
    authorizer, service = step_up_oauth_authorizer(epochs={"account-1": 2})
    request = cast("Request[Any, Any, Any]", type("BrowserRequest", (), {})())
    grant = await issue_step_up_grant(service, epoch=2, purpose=issued_purpose, transport_binding=issued_binding)

    with pytest.raises(NotAuthorizedException, match="Fresh step-up") as denied:
        await authorizer.authorize(grant=grant, account_id="account-1", purpose=requested_purpose, request=request)

    assert denied.value.status_code == 401


async def test_step_up_oauth_authorizer_rechecks_epoch_for_callback_proof() -> None:
    epochs: dict[str, int | None] = {"account-1": 2}
    authorizer, step_up = step_up_oauth_authorizer(epochs=epochs)
    service = lifecycle_service(provider=oauth_fake_provider(), step_up=cast("Any", authorizer))
    request = cast("Request[Any, Any, Any]", type("BrowserRequest", (), {"cookies": {}, "scope": {}})())
    grant = await issue_step_up_grant(step_up, epoch=2, purpose="oauth-link")

    start = await service.begin(
        provider="example",
        operation=OAuthOperation.LINK,
        account_id="account-1",
        provider_account_id=None,
        return_to="/",
        scopes=None,
        step_up_grant=grant,
        request=request,
    )
    epochs["account-1"] = 3
    request.cookies["__Host-litestar-security-oauth"] = start.binding_cookie.value

    with pytest.raises(OAuthAccountError):
        await service.callback(
            provider="example", code="code", state=parse_qs(urlsplit(start.url).query)["state"][0], request=request
        )


async def test_step_up_oauth_authorizer_maps_epoch_callback_failure_to_503() -> None:
    async def broken_epoch(_account_id: str) -> int | None:
        raise OSError

    service = StepUpService(InMemoryStepUpStore(), clock=lambda: NOW, entropy=lambda _size: b"s" * 32)
    authorizer = StepUpOAuthAuthorizer(
        service=service,
        current_epoch=broken_epoch,
        transport_binding=lambda _request: b"transport-binding",
        session_binding=lambda _request: "session-binding",
    )

    with pytest.raises(ServiceUnavailableException, match="Step-up authentication is unavailable") as unavailable:
        await authorizer.current_security_epoch("account-1")

    assert unavailable.value.status_code == 503


@pytest.mark.parametrize("invalid_dependency", ["service", "current_epoch", "transport_binding", "session_binding"])
def test_step_up_oauth_authorizer_rejects_malformed_configuration(invalid_dependency: str) -> None:
    async def current_epoch(_account_id: str) -> int:
        return 2

    values: dict[str, object] = {
        "service": CallbackStepUpService(object()),
        "current_epoch": current_epoch,
        "transport_binding": lambda _request: b"transport-binding",
        "session_binding": lambda _request: "session-binding",
    }
    values[invalid_dependency] = object()

    with pytest.raises(ImproperlyConfiguredException, match="authorizer configuration"):
        StepUpOAuthAuthorizer(**values)  # type: ignore[arg-type]


@pytest.mark.parametrize("epoch", [None, True, -1, 1 << 64])
async def test_step_up_oauth_authorizer_rejects_malformed_epoch_callback(epoch: object) -> None:
    async def current_epoch(_account_id: str) -> object:
        return epoch

    authorizer = StepUpOAuthAuthorizer(
        service=CallbackStepUpService(object()),
        current_epoch=current_epoch,  # type: ignore[arg-type]
        transport_binding=lambda _request: b"transport-binding",
        session_binding=lambda _request: "session-binding",
    )
    request = cast("Request[Any, Any, Any]", object())

    with pytest.raises(ServiceUnavailableException, match="Step-up authentication is unavailable"):
        await authorizer.authorize(grant="grant", account_id="account-1", purpose="oauth-link", request=request)


@pytest.mark.parametrize(
    ("transport_binding", "result", "exception"),
    [
        (None, object(), NotAuthorizedException),
        (b"", object(), NotAuthorizedException),
        (bytearray(b"binding"), object(), NotAuthorizedException),
        (b"binding", InvalidCredentials(), NotAuthorizedException),
        (b"binding", VerificationUnavailable(), ServiceUnavailableException),
    ],
)
async def test_step_up_oauth_authorizer_sanitizes_transport_and_consume_results(
    transport_binding: object, result: object, exception: type[Exception]
) -> None:
    async def current_epoch(_account_id: str) -> int:
        return 2

    authorizer = StepUpOAuthAuthorizer(
        service=CallbackStepUpService(result),
        current_epoch=current_epoch,
        transport_binding=lambda _request: transport_binding,  # type: ignore[return-value]
        session_binding=lambda _request: "session-binding",
    )
    request = cast("Request[Any, Any, Any]", object())

    with pytest.raises(exception):
        await authorizer.authorize(grant="grant", account_id="account-1", purpose="oauth-link", request=request)


@pytest.mark.parametrize("session_binding", ["", b"session-binding"])
async def test_step_up_oauth_authorizer_rejects_malformed_session_callback(session_binding: object) -> None:
    async def current_epoch(_account_id: str) -> int:
        return 2

    authorizer = StepUpOAuthAuthorizer(
        service=CallbackStepUpService(object()),
        current_epoch=current_epoch,
        transport_binding=lambda _request: b"transport-binding",
        session_binding=lambda _request: session_binding,  # type: ignore[return-value]
    )
    request = cast("Request[Any, Any, Any]", object())

    with pytest.raises(ServiceUnavailableException, match="Step-up authentication is unavailable"):
        await authorizer.authorize(grant="grant", account_id="account-1", purpose="oauth-link", request=request)


@pytest.mark.parametrize("failing_callback", ["transport", "session"])
async def test_step_up_oauth_authorizer_sanitizes_binding_callback_failures(failing_callback: str) -> None:
    async def current_epoch(_account_id: str) -> int:
        return 2

    def broken_callback(_request: Request[Any, Any, Any]) -> bytes | str:
        raise RuntimeError

    authorizer = StepUpOAuthAuthorizer(
        service=CallbackStepUpService(object()),
        current_epoch=current_epoch,
        transport_binding=(
            broken_callback if failing_callback == "transport" else lambda _request: b"transport-binding"
        ),
        session_binding=(broken_callback if failing_callback == "session" else lambda _request: "session-binding"),
    )
    request = cast("Request[Any, Any, Any]", object())

    with pytest.raises(ServiceUnavailableException, match="Step-up authentication is unavailable"):
        await authorizer.authorize(grant="grant", account_id="account-1", purpose="oauth-link", request=request)


async def test_step_up_oauth_authorizer_sanitizes_consume_failure() -> None:
    async def current_epoch(_account_id: str) -> int:
        return 2

    authorizer = StepUpOAuthAuthorizer(
        service=BrokenCallbackStepUpService(),
        current_epoch=current_epoch,
        transport_binding=lambda _request: b"transport-binding",
        session_binding=lambda _request: "session-binding",
    )
    request = cast("Request[Any, Any, Any]", object())

    with pytest.raises(ServiceUnavailableException, match="Step-up authentication is unavailable"):
        await authorizer.authorize(grant="grant", account_id="account-1", purpose="oauth-link", request=request)


def test_oauth_config_caches_routes_and_plugin_registers_once() -> None:
    config = oauth_config()
    assert config.build_route_handlers() is config.build_route_handlers()
    assert set(config.build_route_handlers()[0].dependencies) == {"oauth_service", "oauth_callback_redirects"}

    plugin: SecurityPlugin[object] = SecurityPlugin(SecurityConfig(oauth=config))
    app_config = plugin.on_app_init(AppConfig())
    second = plugin.on_app_init(app_config)

    assert second.route_handlers.count(config.build_route_handlers()[0]) == 1


def test_oauth_config_can_disable_generated_routes() -> None:
    config = oauth_config(register_routes=False)

    assert config.build_route_handlers() == ()
    assert SecurityPlugin(SecurityConfig[object](oauth=config)).on_app_init(AppConfig()).route_handlers == []


async def test_concrete_lifecycle_composes_login_transaction_provider_account_and_local_transport() -> None:
    provider = FakeOAuthProvider(
        name="example",
        tokens=ProviderTokenSet(
            access_token=SecretStr("access"),
            token_type="Bearer",  # noqa: S106 - standardized OAuth token type
            scopes=frozenset({"profile"}),
            expires_at=NOW + timedelta(hours=1),
        ),
        identity=ProviderIdentity(
            provider="example",
            issuer="https://issuer.example",
            subject="subject",
            display_name="User",
            email=None,
            email_verified=False,
            raw_claims={"sub": "subject"},
        ),
    )

    local_services = VerifiedLocalServices()
    local = OAuthLocalAuthTransport(local_auth_service=cast("Any", local_services), transport="session")
    service = OAuthLifecycleService(
        registrations=(
            OAuthProviderRegistration(
                provider=provider,
                redirect_uri="https://app.example/auth/oauth/example/callback",
                default_scopes=frozenset({"profile"}),
                expected_issuer="https://issuer.example",
            ),
        ),
        transactions=OAuthTransactionService(
            store=MemoryOAuthTransactionStore(protector=Protector()),
            pepper=b"p" * 32,
            redirects=OAuthRedirectPolicy(
                callback_uris={"example": frozenset({"https://app.example/auth/oauth/example/callback"})}
            ),
        ),
        accounts=OAuthAccountService(store=MemoryOAuthAccountStore(), provision_unknown=True),
        local=local,
        step_up=StepUpAuthorizer(),
        clock=lambda: NOW,
    )
    app = Litestar(
        route_handlers=[build_oauth_routes(OAuthConfig(oauth_service=service))],
        dependencies={"principal": Provide(Principal.anonymous, sync_to_thread=False)},
        openapi_config=None,
    )

    async with AsyncTestClient(app=app, base_url="https://app.example") as client:
        login = await client.get("/auth/oauth/example/login", follow_redirects=False)
        state = parse_qs(urlsplit(login.headers["location"]).query)["state"][0]
        callback = await client.get(
            "/auth/oauth/example/callback", params={"code": "code", "state": state}, follow_redirects=False
        )

    assert callback.status_code == 303
    assert callback.headers["location"] == "/"
    assert local_services.established == ["account-1"]
    assert provider.calls == ["authorize", "exchange", "identity"]


async def test_custom_callback_completion_is_presentation_neutral_until_login_is_established() -> None:
    provider = oauth_fake_provider()
    local = LocalTransport()
    service = lifecycle_service(provider=provider, local=local)
    request = cast("Request[Any, Any, Any]", type("BrowserRequest", (), {"cookies": {}, "scope": {}})())
    start = await service.begin(
        provider="example",
        operation=OAuthOperation.LOGIN,
        account_id=None,
        provider_account_id=None,
        return_to="/",
        scopes=None,
        step_up_grant=None,
        request=request,
    )
    request.cookies["__Host-litestar-security-oauth"] = start.binding_cookie.value

    outcome = await service.complete_callback(
        provider="example", code="code", state=parse_qs(urlsplit(start.url).query)["state"][0], request=request
    )

    assert isinstance(outcome, OAuthCallbackOutcome)
    assert (outcome.operation, outcome.return_to, outcome.provisioned) == (OAuthOperation.LOGIN, "/", True)
    assert local.established == []
    await service.establish_login(outcome, request=request)
    assert local.established == ["account-1"]


async def test_concrete_lifecycle_composes_link_scope_revoke_unlink_and_logout() -> None:
    provider = FakeOAuthProvider(
        name="example",
        tokens=ProviderTokenSet(
            access_token=SecretStr("access"),
            token_type="Bearer",  # noqa: S106 - standardized OAuth token type
            scopes=frozenset({"profile"}),
            expires_at=NOW + timedelta(hours=1),
            id_token=SecretStr("header.payload.signature"),
        ),
        identity=ProviderIdentity(
            provider="example",
            issuer="https://issuer.example",
            subject="subject",
            display_name="User",
            email=None,
            email_verified=False,
            raw_claims={"sub": "subject"},
        ),
    )
    store = MemoryOAuthAccountStore(login_method_counts={"account-1": 1}, protector=Protector())
    step_up = StepUpAuthorizer()
    local = LocalTransport()
    service = lifecycle_service(provider=provider, store=store, step_up=step_up, local=local, retain_tokens=True)
    request = cast("Request[Any, Any, Any]", type("BrowserRequest", (), {"cookies": {}, "scope": {}})())

    link_start = await service.begin(
        provider="example",
        operation=OAuthOperation.LINK,
        account_id="account-1",
        provider_account_id=None,
        return_to="/",
        scopes=None,
        step_up_grant="grant",
        request=request,
    )
    request.cookies["__Host-litestar-security-oauth"] = link_start.binding_cookie.value
    linked = await service.callback(
        provider="example", code="code", state=parse_qs(urlsplit(link_start.url).query)["state"][0], request=request
    )
    assert isinstance(linked, OAuthOperationSummary)
    provider_account_id = cast("str", linked.provider_account_id)
    provider.tokens = replace(provider.tokens, scopes=frozenset({"profile", "email"}))

    scope_start = await service.begin(
        provider="example",
        operation=OAuthOperation.SCOPE_UPGRADE,
        account_id="account-1",
        provider_account_id=provider_account_id,
        return_to="/",
        scopes=frozenset({"email"}),
        step_up_grant="grant",
        request=request,
    )
    updated = await service.callback(
        provider="example", code="code", state=parse_qs(urlsplit(scope_start.url).query)["state"][0], request=request
    )
    assert isinstance(updated, OAuthOperationSummary)
    assert updated.detail == "Scopes updated."
    with pytest.raises(OAuthAccountError):
        await service.begin(
            provider="example",
            operation=OAuthOperation.SCOPE_UPGRADE,
            account_id="account-1",
            provider_account_id="another-provider-account",
            return_to="/",
            scopes=frozenset({"calendar"}),
            step_up_grant="grant",
            request=request,
        )
    with pytest.raises(OAuthAccountError):
        await service.begin(
            provider="example",
            operation=OAuthOperation.SCOPE_UPGRADE,
            account_id="account-1",
            provider_account_id=provider_account_id,
            return_to="/",
            scopes=frozenset({"email"}),
            step_up_grant="grant",
            request=request,
        )
    logout = await service.logout(provider="example", account_id="account-1", request=request)
    assert logout.redirect_url is not None
    assert "post_logout_redirect_uri=https%3A%2F%2Fapp.example%2Flogged-out" in logout.redirect_url
    assert "id_token_hint=header.payload.signature" in logout.redirect_url
    assert "header.payload.signature" not in repr(logout)
    assert (
        await service.revoke(provider="example", account_id="account-1", step_up_grant="grant", request=request)
    ).detail == "Revoked."
    assert (
        await service.unlink(
            provider="example",
            provider_account_id=provider_account_id,
            account_id="account-1",
            step_up_grant="grant",
            request=request,
        )
    ).detail == "Unlinked."
    assert local.logged_out == ["account-1"]
    assert step_up.purposes == ["oauth-link", "oauth-scope-upgrade", "oauth-provider-token-management", "oauth-unlink"]


async def test_revalidation_never_issues_freshness_but_oidc_reauthentication_issues_exact_purpose() -> None:
    provider = ReauthenticationProvider(
        name="example",
        tokens=ProviderTokenSet(
            access_token=SecretStr("access"),
            token_type="Bearer",  # noqa: S106 - standardized OAuth token type
            scopes=frozenset({"profile"}),
            expires_at=NOW + timedelta(hours=1),
        ),
        identity=ProviderIdentity(
            provider="example",
            issuer="https://issuer.example",
            subject="subject",
            display_name="User",
            email=None,
            email_verified=False,
            raw_claims={"auth_time": int(NOW.timestamp()), "acr": "gold", "amr": ["pwd", "mfa"]},
            acr="gold",
            amr=("pwd", "mfa"),
            authenticated_at=NOW,
        ),
    )
    step_up = StepUpAuthorizer()
    service = lifecycle_service(
        provider=provider,
        store=MemoryOAuthAccountStore(login_method_counts={"account-1": 1}),
        step_up=step_up,
        reauthentication={
            "disable-mfa": OIDCReauthenticationPolicy(
                max_age=0, acr_values=frozenset({"gold"}), amr_values=frozenset({"mfa"})
            )
        },
    )
    request = cast("Request[Any, Any, Any]", type("BrowserRequest", (), {"cookies": {}, "scope": {}})())
    link = await service.begin(
        provider="example",
        operation=OAuthOperation.LINK,
        account_id="account-1",
        provider_account_id=None,
        return_to="/",
        scopes=None,
        step_up_grant="grant",
        request=request,
    )
    request.cookies["__Host-litestar-security-oauth"] = link.binding_cookie.value
    await service.complete_callback(
        provider="example", code="code", state=parse_qs(urlsplit(link.url).query)["state"][0], request=request
    )

    revalidation = await service.revalidate(provider="example", account_id="account-1", return_to="/", request=request)
    revalidated = await service.complete_callback(
        provider="example", code="code", state=parse_qs(urlsplit(revalidation.url).query)["state"][0], request=request
    )
    assert isinstance(revalidated, OAuthRevalidationOutcome)
    assert step_up.issued_purposes == []

    reauthentication = await service.reauthenticate(
        provider="example", purpose="disable-mfa", account_id="account-1", return_to="/", request=request
    )
    assert parse_qs(urlsplit(reauthentication.url).query)["max_age"] == ["0"]
    reauthenticated = await service.complete_callback(
        provider="example",
        code="code",
        state=parse_qs(urlsplit(reauthentication.url).query)["state"][0],
        request=request,
    )
    assert isinstance(reauthenticated, OAuthReauthenticationOutcome)
    assert reauthenticated.credential.purpose == "disable-mfa"
    assert step_up.issued_purposes == ["disable-mfa"]


async def test_lifecycle_and_local_transport_reject_invalid_or_unavailable_paths() -> None:
    provider = FakeOAuthProvider(
        name="example",
        tokens=ProviderTokenSet(
            access_token=SecretStr("access"),
            token_type="Bearer",  # noqa: S106 - standardized OAuth token type
            scopes=frozenset({"profile"}),
            expires_at=NOW + timedelta(hours=1),
        ),
        identity=ProviderIdentity(
            provider="example",
            issuer="https://issuer.example",
            subject="subject",
            display_name="User",
            email=None,
            email_verified=False,
            raw_claims={},
        ),
    )
    request = cast("Request[Any, Any, Any]", type("BrowserRequest", (), {"cookies": {}, "scope": {}})())
    service = lifecycle_service(provider=provider)

    with pytest.raises(NotAuthorizedException):
        await service.begin(
            provider="example",
            operation=OAuthOperation.LINK,
            account_id=None,
            provider_account_id=None,
            return_to="/",
            scopes=None,
            step_up_grant=None,
            request=request,
        )
    with pytest.raises(NotAuthorizedException, match="step-up"):
        await service.begin(
            provider="example",
            operation=OAuthOperation.LINK,
            account_id="account-1",
            provider_account_id=None,
            return_to="/",
            scopes=None,
            step_up_grant="grant",
            request=request,
        )
    with pytest.raises(OAuthAccountError):
        await lifecycle_service(provider=provider, step_up=StepUpAuthorizer()).revoke(
            provider="example", account_id="account-1", step_up_grant="grant", request=request
        )
    with pytest.raises(NotAuthorizedException):
        await service.begin(
            provider="unknown",
            operation=OAuthOperation.LOGIN,
            account_id=None,
            provider_account_id=None,
            return_to="/",
            scopes=None,
            step_up_grant=None,
            request=request,
        )
    naive_clock_service = lifecycle_service(provider=provider, clock=lambda: NOW.replace(tzinfo=None))
    with pytest.raises(ImproperlyConfiguredException, match="clock"):
        await naive_clock_service.begin(
            provider="example",
            operation=OAuthOperation.LOGIN,
            account_id=None,
            provider_account_id=None,
            return_to="/",
            scopes=None,
            step_up_grant=None,
            request=request,
        )

    refresh_response = TokenPair(
        access_token="e30.e30.YQ",  # noqa: S106 - compact JWT fixture
        refresh_token="rt_aWlpaWlpaWlpaWlpaWlpaQ.c3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3M",  # noqa: S106
        expires_in=600,
    )
    token_calls: list[str] = []

    async def token_logout(account_id: str) -> None:
        token_calls.append(account_id)

    token_transport = OAuthLocalAuthTransport(
        local_auth_service=cast("Any", ConfigurableLocalServices(refresh_response, refresh_tokens=object())),
        transport="tokens",
        token_logout=token_logout,
    )
    assert isinstance(
        await token_transport.establish(
            account_id="account-1", identity=provider.identity, request=request, authenticated_at=NOW
        ),
        Response,
    )
    await token_transport.logout(account_id="account-1", request=request)
    assert token_calls == ["account-1"]


@pytest.mark.parametrize(
    ("result", "exception"),
    [(VerificationUnavailable(), ServiceUnavailableException), (object(), NotAuthorizedException)],
    ids=["verification-unavailable", "unexpected-result"],
)
async def test_local_transport_rejects_failed_or_unexpected_session_login_results(
    result: object, exception: type[Exception]
) -> None:
    provider = oauth_fake_provider()
    request = cast("Request[Any, Any, Any]", type("BrowserRequest", (), {"cookies": {}, "scope": {}})())
    transport = OAuthLocalAuthTransport(
        local_auth_service=cast("Any", ConfigurableLocalServices(result, session_auth=SessionLogout())),
        transport="session",
    )
    with pytest.raises(exception):
        await transport.establish(
            account_id="account-1", identity=provider.identity, request=request, authenticated_at=NOW
        )


async def test_lifecycle_rejects_scope_upgrade_without_an_owned_unsatisfied_target() -> None:
    provider = FakeOAuthProvider(
        name="example",
        tokens=ProviderTokenSet(
            access_token=SecretStr("access"),
            token_type="Bearer",  # noqa: S106 - standardized OAuth token type
            scopes=frozenset({"profile"}),
            expires_at=NOW + timedelta(hours=1),
        ),
        identity=ProviderIdentity(
            provider="example",
            issuer="https://issuer.example",
            subject="subject",
            display_name="User",
            email=None,
            email_verified=False,
            raw_claims={},
        ),
    )
    step_up = StepUpAuthorizer()
    service = lifecycle_service(provider=provider, step_up=step_up)
    request = cast("Request[Any, Any, Any]", type("BrowserRequest", (), {"cookies": {}, "scope": {}})())
    with pytest.raises(OAuthAccountError):
        await service.begin(
            provider="example",
            operation=OAuthOperation.SCOPE_UPGRADE,
            account_id="account-1",
            provider_account_id=None,
            return_to="/",
            scopes=frozenset({"email"}),
            step_up_grant="grant",
            request=request,
        )

    result = await service.unlink(
        provider="example",
        provider_account_id="missing",
        account_id="account-1",
        step_up_grant="grant",
        request=request,
    )
    assert result.detail == "Provider account not unlinked."


async def test_lifecycle_callback_requires_original_step_up_context() -> None:
    provider = oauth_fake_provider()
    service = lifecycle_service(provider=provider)
    request = cast("Request[Any, Any, Any]", type("BrowserRequest", (), {"cookies": {}, "scope": {}})())
    start = await service.transactions.start(
        operation=OAuthOperation.LINK,
        provider="example",
        redirect_uri="https://app.example/auth/oauth/example/callback",
        return_to="/",
        requested_scopes=frozenset({"profile"}),
        account_id="account-1",
        now=NOW,
        include_nonce=False,
    )
    request.cookies["__Host-litestar-security-oauth"] = start.browser_binding.get_secret_value()

    with pytest.raises(OAuthAccountError):
        await service.callback(provider="example", code="code", state=start.state.get_secret_value(), request=request)


@pytest.mark.parametrize(
    "kwargs",
    [
        {"redirect_uri": "http://app.example/callback"},
        {"default_scopes": frozenset()},
        {"default_scopes": frozenset({""})},
        {"expected_issuer": "http://issuer.example"},
        {"include_nonce": 1},
        {"end_session_endpoint": "http://issuer.example/logout"},
        {"end_session_endpoint": "https://issuer.example/logout?next=https://evil.example"},
        {"post_logout_redirect_uri": "http://app.example/logged-out"},
        {"end_session_endpoint": "https://issuer.example/logout"},
    ],
)
def test_oauth_provider_registration_rejects_invalid_metadata(kwargs: dict[str, object]) -> None:
    values: dict[str, object] = {
        "provider": oauth_fake_provider(),
        "redirect_uri": "https://app.example/callback",
        "default_scopes": frozenset({"profile"}),
    }
    values.update(kwargs)
    with pytest.raises(ImproperlyConfiguredException, match="registration"):
        OAuthProviderRegistration(**values)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("value", "valid"),
    [
        ("https://app.example/callback", True),
        (" https://app.example/callback", False),
        ("https://app.example/*", False),
        ("https://app.example\\callback", False),
        ("https://app.example:65536/callback", False),
        ("https://user@app.example/callback", False),
        ("https://app.example/callback?next=/", False),
        ("https://app.example/callback#fragment", False),
        (object(), False),
    ],
)
def test_exact_https_url_rejects_noncanonical_or_malformed_values(value: object, *, valid: bool) -> None:
    if valid:
        registration = OAuthProviderRegistration(
            provider=oauth_fake_provider(), redirect_uri=cast("str", value), default_scopes=frozenset({"profile"})
        )
        assert registration.redirect_uri == value
    else:
        with pytest.raises(ImproperlyConfiguredException, match="OAuth provider registration is invalid"):
            OAuthProviderRegistration(
                provider=oauth_fake_provider(), redirect_uri=cast("str", value), default_scopes=frozenset({"profile"})
            )


def test_oauth_lifecycle_rejects_invalid_dependency_graph() -> None:
    provider = oauth_fake_provider()
    valid = lifecycle_service(provider=provider)
    registration = OAuthProviderRegistration(
        provider=provider, redirect_uri="https://app.example/callback", default_scopes=frozenset({"profile"})
    )
    with pytest.raises(ImproperlyConfiguredException, match="lifecycle"):
        OAuthLifecycleService(
            registrations=(registration, registration),
            transactions=valid.transactions,
            accounts=valid.accounts,
            local=valid.local,
        )


async def test_lifecycle_logout_omits_unsupported_route_and_survives_provider_state_outage() -> None:
    provider = oauth_fake_provider()
    request = cast("Request[Any, Any, Any]", object())
    unsupported = lifecycle_service(provider=provider, rp_logout=False)
    assert (await unsupported.logout(provider="example", account_id="account-1", request=request)).redirect_url is None

    class FailingAccountStore(MemoryOAuthAccountStore):
        async def resolve_provider_account(self, account_id: str, provider: str) -> LinkedProviderAccount | None:
            del account_id, provider
            raise RuntimeError

    unavailable = lifecycle_service(provider=provider, store=FailingAccountStore())
    result = await unavailable.logout(provider="example", account_id="account-1", request=request)
    assert result.redirect_url == (
        "https://issuer.example/logout?post_logout_redirect_uri=https%3A%2F%2Fapp.example%2Flogged-out"
    )


@pytest.mark.parametrize(
    ("local_auth_service", "transport", "token_logout"),
    [
        (object(), None, None),
        (ConfigurableLocalServices(object()), "invalid", None),
        (ConfigurableLocalServices(object()), "session", None),
        (ConfigurableLocalServices(object()), "tokens", None),
        (ConfigurableLocalServices(object(), refresh_tokens=object()), None, None),
    ],
)
def test_local_transport_rejects_incomplete_configuration(
    local_auth_service: object, transport: str | None, token_logout: object
) -> None:
    with pytest.raises(ImproperlyConfiguredException, match="transport"):
        OAuthLocalAuthTransport(
            local_auth_service=cast("Any", local_auth_service),
            transport=transport,
            token_logout=cast("Any", token_logout),
        )


async def test_local_transport_logout_reports_each_unavailable_transport() -> None:
    request = cast("Request[Any, Any, Any]", object())

    class UnavailableSession:
        async def logout(self, request: Request[Any, Any, Any]) -> VerificationUnavailable:
            del request
            return VerificationUnavailable()

    async def failing_token_logout(account_id: str) -> None:
        del account_id
        raise RuntimeError

    transport = OAuthLocalAuthTransport(
        local_auth_service=cast(
            "Any", ConfigurableLocalServices(object(), session_auth=UnavailableSession(), refresh_tokens=object())
        ),
        token_logout=failing_token_logout,
    )
    with pytest.raises(ServiceUnavailableException, match="logout"):
        await transport.logout(account_id="account-1", request=request)

    async def successful_token_logout(account_id: str) -> None:
        del account_id

    session_unavailable = OAuthLocalAuthTransport(
        local_auth_service=cast(
            "Any", ConfigurableLocalServices(object(), session_auth=UnavailableSession(), refresh_tokens=object())
        ),
        token_logout=successful_token_logout,
    )
    with pytest.raises(ServiceUnavailableException, match="logout"):
        await session_unavailable.logout(account_id="account-1", request=request)

    session_only = OAuthLocalAuthTransport(
        local_auth_service=cast("Any", ConfigurableLocalServices(object(), session_auth=UnavailableSession())),
        transport="session",
    )
    with pytest.raises(ServiceUnavailableException, match="logout"):
        await session_only.logout(account_id="account-1", request=request)


async def test_oidc_front_and_backchannel_logout_routes_delegate_verified_lifecycle() -> None:
    consumer = LogoutConsumer()
    sessions = LogoutSessions()
    sessions.frontchannel_owners[("example", "https://issuer.example", "sid-front")] = "front-binding"
    oidc_logout = OIDCLogoutLifecycleService(
        provider_issuers={"example": "https://issuer.example"}, consumer=consumer, sessions=sessions, clock=lambda: NOW
    )
    config = OAuthConfig(oauth_service=RouteService(), oidc_service=oidc_logout)
    router = build_oauth_routes(config)
    assert set(router.dependencies) == {"oauth_service", "oauth_callback_redirects", "oidc_service"}
    app = Litestar(
        route_handlers=[router],
        dependencies={"principal": Provide(Principal.anonymous, sync_to_thread=False)},
        openapi_config=None,
    )

    async with AsyncTestClient(app=app) as client:
        client.cookies.set("__Host-litestar-security-oauth", "front-binding")
        front = await client.get(
            "/auth/oidc/example/frontchannel-logout", params={"iss": "https://issuer.example", "sid": "sid-front"}
        )
        back = await client.post("/auth/oidc/example/backchannel-logout", data={"logout_token": "signed-token"})
        replay = await client.post("/auth/oidc/example/backchannel-logout", data={"logout_token": "signed-token"})

    assert front.status_code == 200
    assert back.status_code == 200
    assert replay.status_code == 401
    assert consumer.tokens == ["signed-token", "signed-token"]
    assert consumer.verified_token_ids == ["jti-1", "jti-1"]
    assert sessions.consumed == {"jti-1"}
    assert sessions.calls == ["sid-front", "sid-1"]


async def test_frontchannel_logout_requires_ownership_binding_and_consumes_replay_marker() -> None:
    """Verify front-channel logout requires the bound browser cookie so a bare cross-site GET revokes nothing."""
    sessions = LogoutSessions()
    sessions.frontchannel_owners[("example", "https://issuer.example", "sid-front")] = "front-binding"
    oidc_logout = OIDCLogoutLifecycleService(
        provider_issuers={"example": "https://issuer.example"},
        consumer=LogoutConsumer(),
        sessions=sessions,
        clock=lambda: NOW,
    )
    config = OAuthConfig(oauth_service=RouteService(), oidc_service=oidc_logout)
    app = Litestar(
        route_handlers=[build_oauth_routes(config)],
        dependencies={"principal": Provide(Principal.anonymous, sync_to_thread=False)},
        openapi_config=None,
    )
    params = {"iss": "https://issuer.example", "sid": "sid-front"}

    async with AsyncTestClient(app=app) as client:
        unbound = await client.get("/auth/oidc/example/frontchannel-logout", params=params)
        client.cookies.set("__Host-litestar-security-oauth", "foreign-binding")
        foreign = await client.get("/auth/oidc/example/frontchannel-logout", params=params)
        client.cookies.set("__Host-litestar-security-oauth", "front-binding")
        owned = await client.get("/auth/oidc/example/frontchannel-logout", params=params)
        replayed = await client.get("/auth/oidc/example/frontchannel-logout", params=params)

    assert unbound.status_code == 401
    assert foreign.status_code == 401
    assert owned.status_code == 200
    assert owned.json() == {"detail": "OIDC sessions revoked.", "revoked_sessions": 1}
    assert replayed.status_code == 401
    assert sessions.calls == ["sid-front"]


async def test_frontchannel_logout_consumes_budget_and_rejects_bursts_with_retry_after() -> None:
    """Verify rejected front-channel logout attempts consume budget so sid probing is bounded."""
    guard = RateLimitGuard(
        limiter=StoreRateLimiter(
            policies={"oidc.logout.frontchannel": RateLimitPolicy(limit=2, window=timedelta(minutes=5))},
            store=MemoryStore(),
            clock=lambda: NOW,
        ),
        pepper=b"p" * 32,
    )
    oidc_logout = OIDCLogoutLifecycleService(
        provider_issuers={"example": "https://issuer.example"},
        consumer=LogoutConsumer(),
        sessions=LogoutSessions(),
        rate_limits=guard,
        clock=lambda: NOW,
    )
    config = OAuthConfig(oauth_service=RouteService(), oidc_service=oidc_logout)
    app = Litestar(
        route_handlers=[build_oauth_routes(config)],
        dependencies={"principal": Provide(Principal.anonymous, sync_to_thread=False)},
        openapi_config=None,
    )
    params = {"iss": "https://issuer.example", "sid": "sid-front"}

    async with AsyncTestClient(app=app) as client:
        statuses = [
            (await client.get("/auth/oidc/example/frontchannel-logout", params=params)).status_code for _ in range(3)
        ]
        limited = await client.get("/auth/oidc/example/frontchannel-logout", params=params)

    assert statuses == [401, 401, 429]
    assert limited.status_code == 429
    assert int(limited.headers["retry-after"]) >= 1


async def test_frontchannel_logout_fails_closed_when_the_limiter_is_unavailable() -> None:
    class BrokenLimiter:
        async def acquire(self, request: object) -> object:
            del request
            raise RuntimeError

    oidc_logout = OIDCLogoutLifecycleService(
        provider_issuers={"example": "https://issuer.example"},
        consumer=LogoutConsumer(),
        sessions=LogoutSessions(),
        rate_limits=RateLimitGuard(limiter=BrokenLimiter(), pepper=b"p" * 32),
        clock=lambda: NOW,
    )
    config = OAuthConfig(oauth_service=RouteService(), oidc_service=oidc_logout)
    app = Litestar(
        route_handlers=[build_oauth_routes(config)],
        dependencies={"principal": Provide(Principal.anonymous, sync_to_thread=False)},
        openapi_config=None,
    )

    async with AsyncTestClient(app=app) as client:
        client.cookies.set("__Host-litestar-security-oauth", "front-binding")
        response = await client.get(
            "/auth/oidc/example/frontchannel-logout", params={"iss": "https://issuer.example", "sid": "sid-front"}
        )

    assert response.status_code == 503


async def test_frontchannel_logout_degrades_to_subject_limiting_when_client_key_extraction_fails() -> None:
    guard = RateLimitGuard(
        limiter=StoreRateLimiter(
            policies={"oidc.logout.frontchannel": RateLimitPolicy(limit=2, window=timedelta(minutes=5))},
            store=MemoryStore(),
            clock=lambda: NOW,
        ),
        pepper=b"p" * 32,
    )
    oidc_logout = OIDCLogoutLifecycleService(
        provider_issuers={"example": "https://issuer.example"},
        consumer=LogoutConsumer(),
        sessions=LogoutSessions(),
        rate_limits=guard,
        client_key=lambda _request: 1 / 0,
        clock=lambda: NOW,
    )
    request = cast("Request[Any, Any, Any]", type("BrowserRequest", (), {"cookies": {}, "scope": {}})())

    with pytest.raises(NotAuthorizedException, match="request"):
        await oidc_logout.frontchannel("example", "https://issuer.example", "sid-front", request=request)


@pytest.mark.parametrize(
    "kwargs",
    [
        {"provider_issuers": {}},
        {"provider_issuers": {"example": "http://issuer.example"}},
        {"consumer": object()},
        {"sessions": object()},
        {"rate_limits": object()},
        {"client_key": object()},
        {"clock": None},
    ],
)
def test_oidc_logout_lifecycle_rejects_invalid_configuration(kwargs: dict[str, object]) -> None:
    values: dict[str, object] = {
        "provider_issuers": {"example": "https://issuer.example"},
        "consumer": LogoutConsumer(),
        "sessions": LogoutSessions(),
        "clock": lambda: NOW,
    }
    values.update(kwargs)
    with pytest.raises(ImproperlyConfiguredException, match="logout service configuration"):
        OIDCLogoutLifecycleService(**values)  # type: ignore[arg-type]


async def test_oidc_logout_lifecycle_rejects_mismatches_unknown_provider_and_naive_clock() -> None:
    """Verify OIDC logout lifecycle failures reject identically across invalid inputs.

    Covers mismatched claims, unknown providers, unowned bindings, store outages, and naive clocks.
    """
    sessions = LogoutSessions()
    request = cast(
        "Request[Any, Any, Any]",
        type("BrowserRequest", (), {"cookies": {"__Host-litestar-security-oauth": "front-binding"}})(),
    )
    unbound_request = cast("Request[Any, Any, Any]", type("BrowserRequest", (), {"cookies": {}, "scope": {}})())

    class MismatchedConsumer(LogoutConsumer):
        async def consume(self, provider: str, logout_token: str, *, now: datetime) -> OIDCLogoutIdentity:
            del provider, logout_token, now
            return OIDCLogoutIdentity("other", "https://issuer.example", None, "sid", "jti", NOW + timedelta(minutes=5))

    service = OIDCLogoutLifecycleService(
        provider_issuers={"example": "https://issuer.example"},
        consumer=MismatchedConsumer(),
        sessions=sessions,
        clock=lambda: NOW,
    )
    with pytest.raises(NotAuthorizedException, match="token"):
        await service.backchannel("example", "signed")
    with pytest.raises(NotAuthorizedException, match="request"):
        await service.frontchannel("example", "https://wrong.example", "sid", request=request)
    with pytest.raises(NotAuthorizedException, match="provider"):
        await service.frontchannel("missing", "https://issuer.example", "sid", request=request)
    with pytest.raises(NotAuthorizedException, match="request"):
        await service.frontchannel("example", "https://issuer.example", " ", request=request)
    with pytest.raises(NotAuthorizedException, match="request"):
        await service.frontchannel("example", "https://issuer.example", "sid", request=unbound_request)
    with pytest.raises(NotAuthorizedException, match="request"):
        await service.frontchannel("example", "https://issuer.example", "sid", request=request)

    class BrokenSessions(LogoutSessions):
        async def revoke_frontchannel(
            self, provider: str, issuer: str, session_id: str, *, binding: str, now: datetime
        ) -> int | None:
            del provider, issuer, session_id, binding, now
            raise RuntimeError

    unavailable = OIDCLogoutLifecycleService(
        provider_issuers={"example": "https://issuer.example"},
        consumer=LogoutConsumer(),
        sessions=BrokenSessions(),
        clock=lambda: NOW,
    )
    with pytest.raises(ServiceUnavailableException, match="unavailable"):
        await unavailable.frontchannel("example", "https://issuer.example", "sid", request=request)

    naive = OIDCLogoutLifecycleService(
        provider_issuers={"example": "https://issuer.example"},
        consumer=LogoutConsumer(),
        sessions=sessions,
        clock=lambda: NOW.replace(tzinfo=None),
    )
    with pytest.raises(ImproperlyConfiguredException, match="clock"):
        await naive.frontchannel("example", "https://issuer.example", "sid", request=request)


async def test_plugin_closes_lifecycle_owned_oauth_providers() -> None:
    events: list[str] = []

    class ClosableService(RouteService):
        async def aclose(self) -> None:
            events.append("close")

    config = OAuthConfig(oauth_service=ClosableService(), register_routes=False)
    plugin = SecurityPlugin[object](SecurityConfig[object](oauth=config))
    app_config = plugin.on_app_init(AppConfig())
    assert plugin.on_app_init(app_config).lifespan == app_config.lifespan
    app = Litestar(route_handlers=[], plugins=[plugin])

    async with AsyncTestClient(app=app):
        assert events == []

    assert events == ["close"]


async def test_plugin_reports_oauth_provider_shutdown_failure() -> None:
    class BrokenService(RouteService):
        async def aclose(self) -> None:
            raise RuntimeError

    config = OAuthConfig(oauth_service=BrokenService(), register_routes=False)
    app = Litestar(route_handlers=[], plugins=[SecurityPlugin[object](SecurityConfig[object](oauth=config))])

    with pytest.RaisesGroup(pytest.RaisesExc(ImproperlyConfiguredException, match="shutdown")):
        async with AsyncTestClient(app=app):
            pass


@pytest.mark.parametrize(
    "kwargs",
    [
        {"oauth_service": object()},
        {"route_prefix": "auth"},
        {"register_routes": 1},
        {"callback_redirect": 1},
        {"failure_redirect": 1},
        {"failure_redirect": "login"},
        {"failure_redirect": "//evil.example/login"},
        {"failure_redirect": "https://evil.example/login"},
        {"failure_redirect": "/login#fragment"},
        {"failure_redirect": "/login\\evil"},
    ],
)
def test_oauth_config_rejects_invalid_startup(kwargs: dict[str, object]) -> None:
    values: dict[str, object] = {"oauth_service": RouteService()}
    values.update(kwargs)

    with pytest.raises(ImproperlyConfiguredException, match="OAuth"):
        OAuthConfig(**values)  # type: ignore[arg-type]


def test_oauth_config_rejects_mismatched_oidc_logout_providers() -> None:
    oidc_logout = OIDCLogoutLifecycleService(
        provider_issuers={"other": "https://issuer.example"},
        consumer=LogoutConsumer(),
        sessions=LogoutSessions(),
        clock=lambda: NOW,
    )
    with pytest.raises(ImproperlyConfiguredException, match="OIDC logout providers"):
        OAuthConfig(oauth_service=RouteService(), oidc_service=oidc_logout)


async def test_public_login_and_callback_have_binding_and_no_store_headers() -> None:
    app = oauth_app(openapi=False)

    async with AsyncTestClient(app=app) as client:
        login = await client.get("/auth/oauth/example/login", follow_redirects=False)
        callback = await client.get("/auth/oauth/example/callback?code=code&state=state", follow_redirects=False)

    assert login.status_code == 302
    assert login.headers["location"] == "https://issuer.example/authorize?provider=example"
    assert "__Host-litestar-security-oauth=binding" in login.headers["set-cookie"]
    assert "HttpOnly" in login.headers["set-cookie"]
    assert "Secure" in login.headers["set-cookie"]
    assert login.headers["cache-control"] == "no-store"
    assert callback.status_code == 303
    assert callback.headers["location"] == "/"
    assert callback.headers["cache-control"] == "no-store"


def test_oauth_dtos_redact_step_up_secrets() -> None:
    link = OAuthLink(step_up_grant="secret", return_to="/")
    scope = OAuthScopeUpgrade(
        provider_account_id="provider-account", scopes=frozenset({"email"}), step_up_grant="secret"
    )
    action = OAuthStepUp(step_up_grant="secret")

    assert "secret" not in repr(link)
    assert "secret" not in repr(scope)
    assert "secret" not in repr(action)
    assert "secret" not in repr(
        OIDCBackchannelLogout(logout_token="secret")  # noqa: S106 - redaction fixture
    )


async def test_authenticated_routes_delegate_to_shared_service() -> None:
    """Verify authenticated OAuth routes delegate without creating resources or nulling absent IDs.

    Revoking tokens and logging out return 200, and operations without resolved identifiers omit the field.
    """
    service = RouteService()
    app = oauth_app(openapi=False, oauth_service=service)

    async with AsyncTestClient(app=app) as client:
        link = await client.post(
            "/auth/oauth/example/link", json={"step_up_grant": "grant", "return_to": "/"}, follow_redirects=False
        )
        scope = await client.post(
            "/auth/oauth/example/scopes",
            json={
                "provider_account_id": "provider-account",
                "scopes": ["email"],
                "step_up_grant": "grant",
                "return_to": "/",
            },
            follow_redirects=False,
        )
        unlink = await client.post("/auth/oauth/example/links/provider-account/unlink", json={"step_up_grant": "grant"})
        revoke = await client.post("/auth/oauth/example/revoke", json={"step_up_grant": "grant"})
        logout = await client.post("/auth/oauth/example/logout")
        service.logout_redirect = True
        redirected_logout = await client.post("/auth/oauth/example/logout", follow_redirects=False)

    assert link.status_code == 302
    assert scope.status_code == 302
    assert (unlink.status_code, revoke.status_code, logout.status_code) == (200, 200, 200)
    assert unlink.json() == {"detail": "Unlinked."}
    assert revoke.json() == {"detail": "Revoked."}
    assert logout.json() == {"detail": "Logged out."}
    assert redirected_logout.headers["location"] == "https://issuer.example/logout"
    assert service.operations == [OAuthOperation.LINK, OAuthOperation.SCOPE_UPGRADE]


async def test_lifecycle_response_names_each_identifier_it_carries() -> None:
    """Verify back-channel logout returns revoked_sessions as a count rather than an account identifier."""
    oidc_logout = OIDCLogoutLifecycleService(
        provider_issuers={"example": "https://issuer.example"},
        consumer=LogoutConsumer(),
        sessions=LogoutSessions(),
        clock=lambda: NOW,
    )
    config = OAuthConfig(oauth_service=RouteService(), oidc_service=oidc_logout)
    app = Litestar(
        route_handlers=[build_oauth_routes(config)],
        dependencies={"principal": Provide(Principal.anonymous, sync_to_thread=False)},
        openapi_config=None,
    )

    async with AsyncTestClient(app=app) as client:
        logout = await client.post("/auth/oidc/example/backchannel-logout", data={"logout_token": "signed-token"})

    assert logout.json() == {"detail": "OIDC sessions revoked.", "revoked_sessions": 1}


async def test_backchannel_logout_form_rejects_unknown_members() -> None:
    oidc_logout = OIDCLogoutLifecycleService(
        provider_issuers={"example": "https://issuer.example"},
        consumer=LogoutConsumer(),
        sessions=LogoutSessions(),
        clock=lambda: NOW,
    )
    config = OAuthConfig(oauth_service=RouteService(), oidc_service=oidc_logout)
    app = Litestar(
        route_handlers=[build_oauth_routes(config)],
        dependencies={"principal": Provide(Principal.anonymous, sync_to_thread=False)},
        openapi_config=None,
    )

    async with AsyncTestClient(app=app) as client:
        accepted = await client.post("/auth/oidc/example/backchannel-logout", data={"logout_token": "signed-token"})
        rejected = await client.post(
            "/auth/oidc/example/backchannel-logout", data={"logout_token": "signed-token", "state": "extra"}
        )

    assert accepted.status_code == 200, accepted.text
    assert rejected.status_code == 400, rejected.text


async def test_route_service_rejects_anonymous_principal() -> None:
    app = oauth_app(openapi=False, authenticated=False)

    async with AsyncTestClient(app=app) as client:
        response = await client.post(
            "/auth/oauth/example/link", json={"step_up_grant": "grant", "return_to": "/"}, follow_redirects=False
        )

    assert response.status_code == 401


class RaisingRouteService(RouteService):
    def __init__(self, exception: Exception) -> None:
        super().__init__()
        self.exception = exception

    async def complete_callback(
        self, *, provider: str, code: str, state: str, request: Request[Any, Any, Any]
    ) -> object:
        del provider, code, state, request
        raise self.exception


def raising_oauth_app(
    exception: Exception, *, exception_handlers: Mapping[Any, Any] | None = None, failure_redirect: str | None = None
) -> Litestar:
    """Build one OAuth application whose callback raises the given domain failure.

    Args:
        exception: The failure the callback route raises.
        exception_handlers: Application-level handlers, when a test needs to
            observe whether its own error format reaches the OAuth routes.
        failure_redirect: Where the callback redirects a failure it cannot
            attribute to a transaction.

    Returns:
        One application exposing only the generated OAuth route tree.
    """
    config = OAuthConfig(oauth_service=RaisingRouteService(exception), failure_redirect=failure_redirect)
    return Litestar(
        route_handlers=[build_oauth_routes(config)],
        dependencies={"principal": Provide(Principal.anonymous, sync_to_thread=False)},
        exception_handlers=dict(exception_handlers or {}),
        openapi_config=None,
        debug=True,
    )


@pytest.mark.parametrize(
    ("exception", "status", "retry_after"),
    [
        (InvalidOAuthCallback(), 401, None),
        (OAuthTransactionUnavailable(), 503, None),
        (OAuthProviderError(), 503, None),
        (OAuthProviderError(retry_after=30), 503, "30"),
        (InvalidProviderGrantError(), 503, None),
        (AccountLinkError(), 409, None),
        (OAuthAccountError(), 400, None),
    ],
)
async def test_oauth_routes_classify_domain_exceptions_without_tracebacks(
    exception: Exception, status: int, retry_after: str | None
) -> None:
    app = raising_oauth_app(exception)

    async with AsyncTestClient(app=app) as client:
        response = await client.get("/auth/oauth/example/callback", params={"code": "code", "state": "state"})

    assert response.status_code == status, response.text
    assert response.headers.get("retry-after") == retry_after
    assert "Traceback" not in response.text
    assert type(exception).__name__ not in response.text


@pytest.mark.parametrize(
    ("exception", "reason"),
    [
        (InvalidOAuthCallback(), "invalid_callback"),
        (NotAuthorizedException(), "invalid_callback"),
        (OAuthTransactionUnavailable(), "unavailable"),
        (ServiceUnavailableException(), "unavailable"),
        (OAuthProviderError(), "provider_error"),
        (InvalidProviderGrantError(), "provider_error"),
        (AccountLinkError(), "account_conflict"),
        (OAuthAccountError(), "account_error"),
    ],
)
async def test_callback_failures_redirect_with_a_fixed_reason(exception: Exception, reason: str) -> None:
    app = raising_oauth_app(exception, failure_redirect="/login")

    async with AsyncTestClient(app=app) as client:
        response = await client.get(
            "/auth/oauth/example/callback", params={"code": "code", "state": "state"}, follow_redirects=False
        )

    assert response.status_code == 303, response.text
    assert response.headers["location"] == f"/login?error={reason}"


@pytest.mark.parametrize(
    ("exception", "status", "retry_after"),
    [
        (InternalServerException(), 500, None),
        (ImproperlyConfiguredException(), 500, None),
        (TooManyRequestsException(headers={"Retry-After": "30"}), 429, "30"),
        (PermissionDeniedException(), 403, None),
    ],
)
async def test_callback_failures_outside_the_reason_table_keep_their_http_status(
    exception: Exception, status: int, retry_after: str | None
) -> None:
    app = raising_oauth_app(exception, failure_redirect="/login")

    async with AsyncTestClient(app=app) as client:
        response = await client.get(
            "/auth/oauth/example/callback", params={"code": "code", "state": "state"}, follow_redirects=False
        )

    assert response.status_code == status, response.text
    assert response.headers.get("retry-after") == retry_after
    assert "location" not in response.headers


@pytest.mark.parametrize(
    ("exception", "status", "retry_after"),
    [(InternalServerException(), 500, None), (TooManyRequestsException(headers={"Retry-After": "45"}), 429, "45")],
    ids=["internal-server-error", "too-many-requests"],
)
async def test_establish_login_failures_outside_the_reason_table_do_not_redirect_after_consume(
    exception: Exception, status: int, retry_after: str | None
) -> None:
    provider = oauth_fake_provider()
    base_service = lifecycle_service(provider=provider, return_to=frozenset({"/", RETURN_TO}))

    class FailingEstablishService(RouteService):
        async def begin(self, **kwargs: Any) -> Any:
            return await base_service.begin(**kwargs)

        async def complete_callback(self, **kwargs: Any) -> Any:
            return await base_service.complete_callback(**kwargs)

        async def establish_login(self, _outcome: object, *, request: object) -> object:
            del request
            raise exception

    app = redirecting_callback_app(provider, service=cast("Any", FailingEstablishService()), failure_redirect="/login")

    async with AsyncTestClient(app=app, base_url="https://app.example") as client:
        state = await begin_login(client)
        response = await client.get(
            "/auth/oauth/example/callback", params={"code": "code", "state": state}, follow_redirects=False
        )

    assert response.status_code == status, response.text
    assert response.headers.get("retry-after") == retry_after
    assert "location" not in response.headers


@pytest.mark.parametrize("empty", ["code", "state"])
async def test_empty_code_or_state_callback_classifies_as_unauthorized(empty: str) -> None:
    provider = oauth_fake_provider()
    service = lifecycle_service(provider=provider)
    app = Litestar(
        route_handlers=[build_oauth_routes(OAuthConfig(oauth_service=service))],
        dependencies={"principal": Provide(Principal.anonymous, sync_to_thread=False)},
        openapi_config=None,
        debug=True,
    )

    async with AsyncTestClient(app=app, base_url="https://app.example") as client:
        login = await client.get("/auth/oauth/example/login", follow_redirects=False)
        state = parse_qs(urlsplit(login.headers["location"]).query)["state"][0]
        params = {"code": "code", "state": state, empty: ""}
        response = await client.get("/auth/oauth/example/callback", params=params)

    assert response.status_code == 401, response.text
    assert "Traceback" not in response.text


async def test_empty_cookie_binding_on_login_behaves_as_absent() -> None:
    provider = oauth_fake_provider()
    service = lifecycle_service(provider=provider)
    app = Litestar(
        route_handlers=[build_oauth_routes(OAuthConfig(oauth_service=service))],
        dependencies={"principal": Provide(Principal.anonymous, sync_to_thread=False)},
        openapi_config=None,
        debug=True,
    )

    async with AsyncTestClient(app=app, base_url="https://app.example") as client:
        response = await client.get(
            "/auth/oauth/example/login", follow_redirects=False, headers={"cookie": "__Host-litestar-security-oauth="}
        )

    assert response.status_code == 302, response.text


async def test_replayed_callback_state_classifies_as_unauthorized() -> None:
    provider = oauth_fake_provider()
    service = lifecycle_service(provider=provider)
    app = Litestar(
        route_handlers=[build_oauth_routes(OAuthConfig(oauth_service=service))],
        dependencies={"principal": Provide(Principal.anonymous, sync_to_thread=False)},
        openapi_config=None,
        debug=True,
    )

    async with AsyncTestClient(app=app, base_url="https://app.example") as client:
        login = await client.get("/auth/oauth/example/login", follow_redirects=False)
        state = parse_qs(urlsplit(login.headers["location"]).query)["state"][0]
        first = await client.get(
            "/auth/oauth/example/callback", params={"code": "code", "state": state}, follow_redirects=False
        )
        replayed = await client.get("/auth/oauth/example/callback", params={"code": "code", "state": state})

    assert first.status_code == 303
    assert replayed.status_code == 401, replayed.text
    assert "Traceback" not in replayed.text


RETURN_TO = "/dashboard?tab=1"


class FailingExchangeProvider(FakeOAuthProvider):
    async def exchange_code(self, **kwargs: object) -> ProviderTokenSet:
        del kwargs
        raise OAuthProviderError


def redirecting_callback_app(
    provider: FakeOAuthProvider,
    *,
    principal: Principal[object] | None = None,
    service: OAuthLifecycleService | None = None,
    **config: Any,
) -> Litestar:
    lifecycle = service or lifecycle_service(provider=provider, return_to=frozenset({"/", RETURN_TO}))
    resolved = principal or Principal[object].anonymous()
    return Litestar(
        route_handlers=[build_oauth_routes(OAuthConfig(oauth_service=lifecycle, **config))],
        dependencies={"principal": Provide(lambda: resolved, sync_to_thread=False)},
        openapi_config=None,
    )


async def begin_login(client: AsyncTestClient[Litestar], *, return_to: str = RETURN_TO) -> str:
    login = await client.get("/auth/oauth/example/login", params={"return_to": return_to}, follow_redirects=False)
    return parse_qs(urlsplit(login.headers["location"]).query)["state"][0]


async def test_callback_redirects_the_browser_to_the_transaction_return_to() -> None:
    app = redirecting_callback_app(oauth_fake_provider())

    async with AsyncTestClient(app=app, base_url="https://app.example") as client:
        state = await begin_login(client)
        callback = await client.get(
            "/auth/oauth/example/callback", params={"code": "code", "state": state}, follow_redirects=False
        )

    assert callback.status_code == 303
    assert callback.headers["location"] == RETURN_TO
    assert callback.headers["cache-control"] == "no-store"


@pytest.mark.parametrize(
    ("params", "provider_factory", "location"),
    [
        pytest.param(
            {"error": "access_denied"}, FakeOAuthProvider, f"{RETURN_TO}&error=access_denied", id="consent-denied"
        ),
        pytest.param(
            {"error": "server_error", "error_description": "<script>"},
            FakeOAuthProvider,
            f"{RETURN_TO}&error=provider_error",
            id="provider-error",
        ),
        pytest.param({"code": "code"}, FailingExchangeProvider, f"{RETURN_TO}&error=provider_error", id="exchange"),
    ],
)
async def test_callback_failure_redirects_to_return_to_and_consumes_the_transaction(
    params: dict[str, str], provider_factory: type[FakeOAuthProvider], location: str
) -> None:
    base = oauth_fake_provider()
    app = redirecting_callback_app(provider_factory(name="example", tokens=base.tokens, identity=base.identity))

    async with AsyncTestClient(app=app, base_url="https://app.example") as client:
        state = await begin_login(client)
        callback = await client.get(
            "/auth/oauth/example/callback", params={**params, "state": state}, follow_redirects=False
        )
        replayed = await client.get("/auth/oauth/example/callback", params={"code": "code", "state": state})

    assert callback.status_code == 303
    assert callback.headers["location"] == location
    assert replayed.status_code == 401, replayed.text


@pytest.mark.parametrize("params", [{"error": "access_denied"}, {"code": "code"}], ids=["provider-error", "code"])
@pytest.mark.parametrize("state", [{"state": "forged"}, {}], ids=["forged-state", "missing-state"])
@pytest.mark.parametrize(
    ("failure_redirect", "status", "location"),
    [("/login?next=%2F", 303, "/login?next=%2F&error=invalid_callback"), (None, 401, None)],
    ids=["fallback", "classified"],
)
async def test_unresolved_callback_uses_failure_redirect_or_the_classified_error(
    params: dict[str, str], state: dict[str, str], failure_redirect: str | None, status: int, location: str | None
) -> None:
    app = redirecting_callback_app(oauth_fake_provider(), failure_redirect=failure_redirect)

    async with AsyncTestClient(app=app, base_url="https://app.example") as client:
        await begin_login(client)
        callback = await client.get("/auth/oauth/example/callback", params={**params, **state}, follow_redirects=False)

    assert callback.status_code == status, callback.text
    assert callback.headers.get("location") == location


async def test_callback_without_redirects_consumes_a_refused_transaction_and_answers_401() -> None:
    app = redirecting_callback_app(oauth_fake_provider(), callback_redirect=False, failure_redirect="/login")

    async with AsyncTestClient(app=app, base_url="https://app.example") as client:
        state = await begin_login(client)
        refused = await client.get("/auth/oauth/example/callback", params={"error": "access_denied", "state": state})
        replayed = await client.get("/auth/oauth/example/callback", params={"code": "code", "state": state})

    assert refused.status_code == 401, refused.text
    assert replayed.status_code == 401, replayed.text


async def test_token_login_callback_keeps_the_token_pair_in_the_body() -> None:
    tokens = TokenPair(
        access_token="e30.e30.YQ",  # noqa: S106 - compact JWT fixture
        refresh_token="rt_aWlpaWlpaWlpaWlpaWlpaQ.c3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3M",  # noqa: S106
        expires_in=600,
    )

    async def token_logout(_account_id: str) -> None:
        return None

    local = OAuthLocalAuthTransport(
        local_auth_service=cast("Any", ConfigurableLocalServices(tokens, refresh_tokens=object())),
        transport="tokens",
        token_logout=token_logout,
    )
    provider = oauth_fake_provider()
    service = lifecycle_service(provider=provider, local=local, return_to=frozenset({"/", RETURN_TO}))
    app = redirecting_callback_app(provider, service=service)

    async with AsyncTestClient(app=app, base_url="https://app.example") as client:
        state = await begin_login(client)
        callback = await client.get(
            "/auth/oauth/example/callback", params={"code": "code", "state": state}, follow_redirects=False
        )

    assert callback.status_code == 200
    assert callback.json()["access_token"] == tokens.access_token
    assert "location" not in callback.headers


async def test_confirmation_callbacks_redirect_except_reauthentication_credentials() -> None:
    base = oauth_fake_provider()
    provider = ReauthenticationProvider(
        name="example",
        tokens=base.tokens,
        identity=replace(base.identity, acr="gold", amr=("pwd", "mfa"), authenticated_at=NOW),
    )
    service = lifecycle_service(
        provider=provider,
        store=MemoryOAuthAccountStore(login_method_counts={"account-1": 1}),
        step_up=StepUpAuthorizer(),
        return_to=frozenset({"/", RETURN_TO}),
        reauthentication={
            "disable-mfa": OIDCReauthenticationPolicy(
                max_age=0, acr_values=frozenset({"gold"}), amr_values=frozenset({"mfa"})
            )
        },
    )
    app = redirecting_callback_app(provider, service=service, principal=Principal(id="account-1"))

    async def complete(client: AsyncTestClient[Litestar], start_path: str, body: dict[str, str]) -> Any:
        start = await client.post(start_path, json=body, follow_redirects=False)
        assert start.status_code == 302, start.text
        state = parse_qs(urlsplit(start.headers["location"]).query)["state"][0]
        return await client.get(
            "/auth/oauth/example/callback", params={"code": "code", "state": state}, follow_redirects=False
        )

    async with AsyncTestClient(app=app, base_url="https://app.example") as client:
        linked = await complete(client, "/auth/oauth/example/link", {"step_up_grant": "grant", "return_to": RETURN_TO})
        revalidated = await complete(client, "/auth/oauth/example/revalidate", {"return_to": RETURN_TO})
        reauthenticated = await complete(
            client, "/auth/oauth/example/reauthenticate/disable-mfa", {"return_to": RETURN_TO}
        )

    assert (linked.status_code, linked.headers["location"]) == (303, RETURN_TO)
    assert (revalidated.status_code, revalidated.headers["location"]) == (303, RETURN_TO)
    assert reauthenticated.status_code == 200, reauthenticated.text
    assert reauthenticated.json()["credential"]["purpose"] == "disable-mfa"


@pytest.fixture(scope="module")
def oauth_openapi_document() -> str:
    return str(oauth_app(openapi=True).openapi_schema.to_schema()).lower()


@pytest.mark.parametrize(
    "forbidden", ["client_secret", "access_token", "refresh_token", "raw_claims", "nonce", "state"]
)
def test_openapi_never_contains_provider_secrets_or_protocol_credentials(
    forbidden: str, oauth_openapi_document: str
) -> None:
    assert forbidden not in oauth_openapi_document


class _EpochStore:
    def __init__(self, epochs: dict[str, int | None]) -> None:
        self._epochs = epochs

    async def current_epoch(self, account_id: str) -> int | None:
        return self._epochs.get(account_id)


def _step_up_oauth_bridge_app(
    *,
    provider: FakeOAuthProvider,
    store: MemoryOAuthAccountStore,
    epochs: _EpochStore,
    step_up_service: StepUpService,
    retain_tokens: bool = True,
) -> Litestar:
    authorizer = StepUpOAuthAuthorizer.from_step_up_service(step_up_service, epochs=epochs)
    oauth_service = lifecycle_service(
        provider=provider, store=store, step_up=cast("Any", authorizer), retain_tokens=retain_tokens
    )

    async def verify_password(account_id: str, credential: str) -> PasswordReauthenticationProof | InvalidCredentials:
        if account_id == "account-1" and credential == "pw":
            return PasswordReauthenticationProof(
                account_id=account_id, security_epoch=2, authenticated_at=NOW, expires_at=NOW + timedelta(minutes=5)
            )
        return InvalidCredentials()

    local_auth = SimpleNamespace(password_reauthentication=SimpleNamespace(verify=verify_password))
    mfa_router = build_mfa_routes(
        step_up=step_up_service, epochs=epochs, mfa=cast("Any", object()), local_auth=cast("Any", local_auth)
    )
    oauth_router = build_oauth_routes(OAuthConfig(oauth_service=oauth_service, callback_redirect=False))

    def provide_principal() -> Principal[object]:
        return Principal(id="account-1")

    return Litestar(
        route_handlers=[mfa_router, oauth_router],
        dependencies={"principal": Provide(provide_principal, sync_to_thread=False)},
        openapi_config=None,
    )


@pytest.mark.parametrize("transport_mode", ["bearer", "cookie"])
async def test_step_up_controller_grants_work_end_to_end_with_from_step_up_service(transport_mode: str) -> None:
    """Verify /auth/step-up/oauth-* grants work end to end with StepUpOAuthAuthorizer.from_step_up_service."""
    provider = oauth_fake_provider()
    store = MemoryOAuthAccountStore(login_method_counts={"account-1": 1}, protector=Protector())
    epochs = _EpochStore({"account-1": 2})
    step_up_service = StepUpService(InMemoryStepUpStore(), clock=lambda: NOW)
    app = _step_up_oauth_bridge_app(provider=provider, store=store, epochs=epochs, step_up_service=step_up_service)
    transport_headers = {"authorization": "Bearer access-token"} if transport_mode == "bearer" else {}

    async with AsyncTestClient(app=app, base_url="https://app.example") as client:
        if transport_mode == "cookie":
            client.cookies.set("session", "browser-session")
        link_step_up = await client.post(
            "/auth/step-up/oauth-link", headers=transport_headers, json={"method": "password", "credential": "pw"}
        )
        assert link_step_up.status_code == 200
        link_grant = link_step_up.json()["grant"]

        link_start = await client.post(
            "/auth/oauth/example/link",
            headers=transport_headers,
            json={"step_up_grant": link_grant},
            follow_redirects=False,
        )
        assert link_start.status_code == 302
        link_state = parse_qs(urlsplit(link_start.headers["location"]).query)["state"][0]
        link_callback = await client.get("/auth/oauth/example/callback", params={"code": "code", "state": link_state})
        assert link_callback.status_code == 200
        provider_account_id = link_callback.json()["provider_account_id"]

        provider.tokens = replace(provider.tokens, scopes=frozenset({"profile", "email"}))
        scope_step_up = await client.post(
            "/auth/step-up/oauth-scope-upgrade",
            headers=transport_headers,
            json={"method": "password", "credential": "pw"},
        )
        assert scope_step_up.status_code == 200
        scope_start = await client.post(
            "/auth/oauth/example/scopes",
            headers=transport_headers,
            json={
                "provider_account_id": provider_account_id,
                "scopes": ["email"],
                "step_up_grant": scope_step_up.json()["grant"],
            },
            follow_redirects=False,
        )
        assert scope_start.status_code == 302
        scope_state = parse_qs(urlsplit(scope_start.headers["location"]).query)["state"][0]
        scope_callback = await client.get("/auth/oauth/example/callback", params={"code": "code", "state": scope_state})
        assert scope_callback.status_code == 200
        assert scope_callback.json()["detail"] == "Scopes updated."

        revoke_step_up = await client.post(
            "/auth/step-up/oauth-provider-token-management",
            headers=transport_headers,
            json={"method": "password", "credential": "pw"},
        )
        assert revoke_step_up.status_code == 200
        revoked = await client.post(
            "/auth/oauth/example/revoke",
            headers=transport_headers,
            json={"step_up_grant": revoke_step_up.json()["grant"]},
        )
        assert revoked.status_code == 200
        assert revoked.json()["detail"] == "Revoked."

        unlink_step_up = await client.post(
            "/auth/step-up/oauth-unlink", headers=transport_headers, json={"method": "password", "credential": "pw"}
        )
        assert unlink_step_up.status_code == 200
        unlinked = await client.post(
            f"/auth/oauth/example/links/{provider_account_id}/unlink",
            headers=transport_headers,
            json={"step_up_grant": unlink_step_up.json()["grant"]},
        )
        assert unlinked.status_code == 200
        assert unlinked.json()["detail"] == "Unlinked."


async def test_from_step_up_service_rejects_wrong_purpose_missing_transport_and_invalid_epochs() -> None:
    """Verify from_step_up_service fails closed on wrong purpose, absent transport headers, and invalid epochs."""
    step_up_service = StepUpService(InMemoryStepUpStore(), clock=lambda: NOW)
    with pytest.raises(ImproperlyConfiguredException, match="SecurityEpochStore"):
        StepUpOAuthAuthorizer.from_step_up_service(step_up_service, epochs=cast("Any", object()))

    provider = oauth_fake_provider()
    store = MemoryOAuthAccountStore(login_method_counts={"account-1": 1}, protector=Protector())
    epochs = _EpochStore({"account-1": 2})
    app = _step_up_oauth_bridge_app(provider=provider, store=store, epochs=epochs, step_up_service=step_up_service)
    headers = {"authorization": "Bearer access-token"}

    async with AsyncTestClient(app=app, base_url="https://app.example") as client:
        issued = await client.post(
            "/auth/step-up/oauth-link", headers=headers, json={"method": "password", "credential": "pw"}
        )
        assert issued.status_code == 200
        wrong_purpose = await client.post(
            "/auth/oauth/example/revoke", headers=headers, json={"step_up_grant": issued.json()["grant"]}
        )
        assert wrong_purpose.status_code == 401

        issued_for_link = await client.post(
            "/auth/step-up/oauth-link", headers=headers, json={"method": "password", "credential": "pw"}
        )
        assert issued_for_link.status_code == 200
        missing_headers = await client.post(
            "/auth/oauth/example/link", json={"step_up_grant": issued_for_link.json()["grant"]}, follow_redirects=False
        )
        assert missing_headers.status_code == 401


async def test_header_csrf_exemption_enforces_csrf_when_oauth_binding_cookie_is_present() -> None:
    class _HeaderSlot:
        name = "slot-header"

        def extract(self, connection: Any) -> object:
            value = connection.headers.get("x-auth-token")
            return PresentedCredential(value) if value is not None else NoCredentials()

    class _SessionSlot:
        name = "slot-session"

        def extract(self, connection: Any) -> object:
            del connection
            return NoCredentials()

    class _Auth:
        def __init__(self, name: str, slot: str) -> None:
            self.name = name
            self.slot = slot
            self.participates_by_default = True

        async def authenticate(self, credential: object, connection: Any) -> object:
            del connection
            if credential != "valid":
                return InvalidCredentials()
            return Authenticated(
                claims="account-1",
                evidence=AuthenticationEvidence(mechanism=self.name, slot=self.slot, authenticated_at=NOW),
            )

    class _Resolver:
        async def resolve(self, claims: object) -> Principal[object]:
            return Principal(id=str(claims))

    @post("/hybrid", auth=any_of("header", "session"))
    async def hybrid() -> None:
        return None

    app = Litestar(
        route_handlers=[hybrid],
        csrf_config=CSRFConfig(secret="s" * 32),
        openapi_config=None,
        plugins=[
            SecurityPlugin(
                SecurityConfig(
                    oauth=oauth_config(register_routes=False),
                    slots=(_HeaderSlot(), _SessionSlot()),  # type: ignore[arg-type]
                    mechanisms=(
                        AuthenticationMechanism(
                            authenticator=_Auth("header", "slot-header"),  # type: ignore[arg-type]
                            resolver=_Resolver(),
                            header_credential=True,
                        ),
                        AuthenticationMechanism(
                            authenticator=_Auth("session", "slot-session"),  # type: ignore[arg-type]
                            resolver=_Resolver(),
                            session_capable=True,
                        ),
                    ),
                    csrf_exempt_header_credentials=True,
                )
            )
        ],
    )
    async with AsyncTestClient(app=app, base_url="https://app.example") as client:
        assert (await client.post("/hybrid", headers={"x-auth-token": "valid"})).status_code == 201
        client.cookies.set(OAUTH_BINDING_COOKIE_NAME, "binding-value")
        assert (await client.post("/hybrid", headers={"x-auth-token": "valid"})).status_code == 403

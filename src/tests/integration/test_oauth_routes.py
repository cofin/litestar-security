import ast
import json
from collections.abc import Mapping, Sequence
from dataclasses import FrozenInstanceError, is_dataclass, replace
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace
from typing import Annotated, Any, cast
from urllib.parse import parse_qs, urlsplit

import httpx
import jwt
import pytest
from litestar import Litestar, Request, Response, post
from litestar.config.app import AppConfig
from litestar.config.csrf import CSRFConfig
from litestar.datastructures import Cookie
from litestar.enums import RequestEncodingType
from litestar.exceptions import (
    ImproperlyConfiguredException,
    InternalServerException,
    NotAuthorizedException,
    PermissionDeniedException,
    ServiceUnavailableException,
    TooManyRequestsException,
)
from litestar.middleware.session.client_side import CookieBackendConfig
from litestar.params import Body, JSONBody
from litestar.stores.memory import MemoryStore
from litestar.testing import AsyncTestClient

from litestar_security import SecurityConfig, SecurityPlugin, any_of, public
from litestar_security._crypto import SecretKeyRing
from litestar_security._store import BaseSecurityStore, resolve_security_store
from litestar_security.accounts import (
    CreateSessionCommand,
    CredentialState,
    LocalAccount,
    LocalAuthConfig,
    LocalAuthMode,
    PasswordReauthenticationProof,
    RateLimitGuard,
    RateLimitPolicy,
    SecurityEvent,
    SessionBindingConfig,
    StepUpCredential,
    StepUpService,
    StoreRateLimiter,
    TokenPair,
    build_mfa_routes,
)
from litestar_security.accounts._internal import LOOKUP_BYTES, SESSION_ID_BYTES, encode_random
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
from litestar_security.providers.jwt import VerificationKey
from litestar_security.providers.oauth import (
    APPLE_ISSUER,
    OAUTH_BINDING_COOKIE_NAME,
    AccountLinkError,
    AppleClientSecretSigner,
    AppleNativeExchange,
    AppleOAuthProvider,
    AppleServerNotification,
    AppleServerNotificationEventType,
    AppleServerNotificationPayload,
    AppleServerNotificationVerifier,
    InvalidOAuthCallback,
    InvalidProviderGrantError,
    OAuthAccountError,
    OAuthAccountService,
    OAuthAuthorization,
    OAuthCallbackOutcome,
    OAuthConfig,
    OAuthFormPostCallback,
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
from litestar_security.providers.oauth._routes import OAuthController
from litestar_security.schema import WirePolicy
from litestar_security.testing import (
    FakeOAuthProvider,
    InMemoryAccountStore,
    InMemoryCredentialStore,
    InMemorySessionStore,
)
from tests.fixtures.auth_stubs import build_provider

NOW = datetime(2026, 7, 28, tzinfo=timezone.utc)


def oauth_fake_provider() -> FakeOAuthProvider:
    return FakeOAuthProvider(
        name="example",
        tokens=ProviderTokenSet(
            access_token=SecretStr("access"),
            token_type="Bearer",  # noqa: S106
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

    async def begin(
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
            token="provider-step-up",  # noqa: S106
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

    service = StepUpService(MemoryStore(), clock=lambda: NOW, entropy=lambda _size: b"s" * 32)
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


def _test_event(event_id: str = "evt-test") -> SecurityEvent:
    return SecurityEvent(event_id=event_id, occurred_at=NOW, operation="test.seed", outcome="created")


async def _seed_account_with_password(
    accounts: InMemoryAccountStore,
    credentials: InMemoryCredentialStore,
    *,
    account_id: str = "account-1",
    security_epoch: int = 2,
) -> None:
    accounts.seed_account(
        account_id=account_id,
        normalized_identifier=f"{account_id}@example.com",
        display_name="User",
        security_epoch=security_epoch,
    )
    await credentials.create(
        CredentialState(
            credential_id=f"pw-{account_id}",
            account_id=account_id,
            kind="password",
            data={"password_hash": "hash-placeholder"},
            created_at=NOW,
        ),
        event=_test_event(f"evt-pw-{account_id}"),
    )


async def _seed_oidc_session(
    sessions: InMemorySessionStore,
    *,
    session_id_seed: bytes,
    external_subject: str | None = "subject",
    external_sid: str | None = None,
) -> str:
    session_id = encode_random(session_id_seed.ljust(SESSION_ID_BYTES, b"\x00")[:SESSION_ID_BYTES])
    binding_id = f"sb_{encode_random(session_id_seed.ljust(LOOKUP_BYTES, b'b')[:LOOKUP_BYTES])}"
    await sessions.create(
        CreateSessionCommand(
            session_id=session_id,
            binding_id=binding_id,
            binding_digest=sha256(session_id.encode()).digest(),
            account_id="account-1",
            security_epoch=1,
            created_at=NOW,
            authenticated_at=NOW,
            expires_at=NOW + timedelta(hours=1),
            external_provider="example",
            external_issuer="https://issuer.example",
            external_subject=external_subject,
            external_sid=external_sid,
        ),
        event=_test_event(f"evt-sess-{session_id}"),
    )
    return session_id


def _account_service(
    *,
    accounts: InMemoryAccountStore | None = None,
    credentials: InMemoryCredentialStore | None = None,
    protector: Protector | None = None,
) -> OAuthAccountService:
    return OAuthAccountService(
        accounts=accounts or InMemoryAccountStore(clock=lambda: NOW),
        credentials=credentials or InMemoryCredentialStore(),
        protector=protector,
        provision_unknown=True,
    )


def oauth_config(*, register_routes: bool = True) -> OAuthConfig:
    return OAuthConfig(oauth_service=RouteService(), register_routes=register_routes)


def lifecycle_service(
    *,
    provider: FakeOAuthProvider,
    accounts: InMemoryAccountStore | None = None,
    credentials: InMemoryCredentialStore | None = None,
    protector: Protector | None = None,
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
            store=resolve_security_store(MemoryStore(), clock=cast("Any", clock)),
            pepper=b"p" * 32,
            protector=Protector(),
            redirects=OAuthRedirectPolicy(
                callback_uris={"example": frozenset({"https://app.example/auth/oauth/example/callback"})},
                return_to=return_to,
            ),
        ),
        accounts=_account_service(accounts=accounts, credentials=credentials, protector=protector),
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
        "dependencies": {"principal": build_provider(provide_principal, key="principal", sync_to_thread=False)},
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
        await service.complete_callback(
            provider="example", code="code", state=parse_qs(urlsplit(start.url).query)["state"][0], request=request
        )


async def test_step_up_oauth_authorizer_maps_epoch_callback_failure_to_503() -> None:
    async def broken_epoch(_account_id: str) -> int | None:
        raise OSError

    service = StepUpService(MemoryStore(), clock=lambda: NOW, entropy=lambda _size: b"s" * 32)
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

    class _StubSlot:
        name = "slot-bearer"

        def extract(self, _connection: Any) -> object:
            return NoCredentials()

    class _StubAuthenticator:
        name = "bearer"
        slot = "slot-bearer"
        participates_by_default = True

        async def authenticate(self, _credential: object, _connection: object) -> object:
            return InvalidCredentials()

    class _StubResolver:
        async def resolve(self, claims: str) -> Principal[object]:
            return Principal(id=claims)

    plugin: SecurityPlugin[object] = SecurityPlugin(
        SecurityConfig(
            slots=(_StubSlot(),),  # type: ignore[arg-type]
            mechanisms=(
                AuthenticationMechanism(
                    authenticator=_StubAuthenticator(),  # type: ignore[arg-type]
                    resolver=_StubResolver(),
                ),
            ),
            oauth=config,
        )
    )
    app_config = plugin.on_app_init(AppConfig())
    first_handlers = list(app_config.route_handlers)
    second = plugin.on_app_init(app_config)

    assert len(second.route_handlers) == 1
    assert second.route_handlers == first_handlers


def test_oauth_config_can_disable_generated_routes() -> None:
    config = oauth_config(register_routes=False)

    assert config.build_route_handlers() == ()
    assert SecurityPlugin(SecurityConfig[object](oauth=config)).on_app_init(AppConfig()).route_handlers == []


async def test_concrete_lifecycle_composes_login_transaction_provider_account_and_local_transport() -> None:
    provider = FakeOAuthProvider(
        name="example",
        tokens=ProviderTokenSet(
            access_token=SecretStr("access"),
            token_type="Bearer",  # noqa: S106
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
            store=resolve_security_store(MemoryStore(), clock=lambda: NOW),
            pepper=b"p" * 32,
            protector=Protector(),
            redirects=OAuthRedirectPolicy(
                callback_uris={"example": frozenset({"https://app.example/auth/oauth/example/callback"})}
            ),
        ),
        accounts=_account_service(accounts=InMemoryAccountStore(clock=lambda: NOW, identifiers=lambda ns: f"{ns}-1")),
        local=local,
        step_up=StepUpAuthorizer(),
        clock=lambda: NOW,
    )
    app = Litestar(
        route_handlers=[build_oauth_routes(OAuthConfig(oauth_service=service))],
        dependencies={"principal": build_provider(Principal.anonymous, key="principal", sync_to_thread=False)},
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
    service = lifecycle_service(
        provider=provider,
        accounts=InMemoryAccountStore(clock=lambda: NOW, identifiers=lambda ns: f"{ns}-1"),
        local=local,
    )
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
            token_type="Bearer",  # noqa: S106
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
    accounts = InMemoryAccountStore(clock=lambda: NOW, identifiers=lambda ns: f"{ns}-1")
    credentials = InMemoryCredentialStore()
    await _seed_account_with_password(accounts, credentials)
    step_up = StepUpAuthorizer()
    local = LocalTransport()
    service = lifecycle_service(
        provider=provider,
        accounts=accounts,
        credentials=credentials,
        protector=Protector(),
        step_up=step_up,
        local=local,
        retain_tokens=True,
    )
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
    linked = await service.complete_callback(
        provider="example", code="code", state=parse_qs(urlsplit(link_start.url).query)["state"][0], request=request
    )
    assert isinstance(linked, OAuthCallbackOutcome)
    assert linked.operation is OAuthOperation.LINK
    provider_account_id = linked.linked.provider_account_id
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
    updated = await service.complete_callback(
        provider="example", code="code", state=parse_qs(urlsplit(scope_start.url).query)["state"][0], request=request
    )
    assert isinstance(updated, OAuthCallbackOutcome)
    assert updated.operation is OAuthOperation.SCOPE_UPGRADE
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
            token_type="Bearer",  # noqa: S106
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
    accounts = InMemoryAccountStore(clock=lambda: NOW, identifiers=lambda ns: f"{ns}-1")
    credentials = InMemoryCredentialStore()
    await _seed_account_with_password(accounts, credentials)
    step_up = StepUpAuthorizer()
    service = lifecycle_service(
        provider=provider,
        accounts=accounts,
        credentials=credentials,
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
            token_type="Bearer",  # noqa: S106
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
        access_token="e30.e30.YQ",  # noqa: S106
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
            token_type="Bearer",  # noqa: S106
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
        await service.complete_callback(
            provider="example", code="code", state=start.state.get_secret_value(), request=request
        )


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

    class FailingCredentialStore(InMemoryCredentialStore):
        async def list_for_account(self, account_id: str, *, kind: Any = None) -> tuple[CredentialState, ...]:
            del account_id, kind
            raise RuntimeError

    unavailable = lifecycle_service(provider=provider, credentials=FailingCredentialStore())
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
    sessions = InMemorySessionStore(clock=lambda: NOW)
    store = MemoryStore()
    store_view = resolve_security_store(store, clock=lambda: NOW)
    front_session_id = await _seed_oidc_session(sessions, session_id_seed=b"front-sid", external_sid="sid-front")
    back_session_id = await _seed_oidc_session(
        sessions, session_id_seed=b"back-sid", external_subject="subject", external_sid="sid-1"
    )
    oidc_logout = OIDCLogoutLifecycleService(
        provider_issuers={"example": "https://issuer.example"},
        consumer=consumer,
        sessions=sessions,
        store=store,
        clock=lambda: NOW,
    )
    await oidc_logout.register_frontchannel_marker(
        "example", "https://issuer.example", "sid-front", binding="front-binding", ttl=timedelta(hours=1)
    )
    config = OAuthConfig(oauth_service=RouteService(), oidc_service=oidc_logout)
    router = build_oauth_routes(config)
    assert set(router.dependencies) == {"oauth_service", "oauth_callback_redirects", "oidc_service"}
    app = Litestar(
        route_handlers=[router],
        dependencies={"principal": build_provider(Principal.anonymous, key="principal", sync_to_thread=False)},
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
    assert front.json() == {"detail": "OIDC sessions revoked.", "revoked_sessions": 1}
    assert back.status_code == 200
    assert back.json() == {"detail": "OIDC sessions revoked.", "revoked_sessions": 1}
    assert replay.status_code == 401
    assert consumer.tokens == ["signed-token", "signed-token"]
    assert consumer.verified_token_ids == ["jti-1", "jti-1"]
    assert await store_view.get("oidc_logout", "jti:example:jti-1") == b"1"
    assert await sessions.get(front_session_id) is None
    assert await sessions.get(back_session_id) is None


async def test_frontchannel_logout_requires_ownership_binding_and_consumes_replay_marker() -> None:
    """Verify front-channel logout requires the bound browser cookie so a bare cross-site GET revokes nothing."""
    sessions = InMemorySessionStore(clock=lambda: NOW)
    store = MemoryStore()
    front_session_id = await _seed_oidc_session(sessions, session_id_seed=b"front-sid", external_sid="sid-front")
    oidc_logout = OIDCLogoutLifecycleService(
        provider_issuers={"example": "https://issuer.example"},
        consumer=LogoutConsumer(),
        sessions=sessions,
        store=store,
        clock=lambda: NOW,
    )
    await oidc_logout.register_frontchannel_marker(
        "example", "https://issuer.example", "sid-front", binding="front-binding", ttl=timedelta(hours=1)
    )
    config = OAuthConfig(oauth_service=RouteService(), oidc_service=oidc_logout)
    app = Litestar(
        route_handlers=[build_oauth_routes(config)],
        dependencies={"principal": build_provider(Principal.anonymous, key="principal", sync_to_thread=False)},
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
    assert await sessions.get(front_session_id) is None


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
        sessions=InMemorySessionStore(clock=lambda: NOW),
        store=MemoryStore(),
        rate_limits=guard,
        clock=lambda: NOW,
    )
    config = OAuthConfig(oauth_service=RouteService(), oidc_service=oidc_logout)
    app = Litestar(
        route_handlers=[build_oauth_routes(config)],
        dependencies={"principal": build_provider(Principal.anonymous, key="principal", sync_to_thread=False)},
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
        sessions=InMemorySessionStore(clock=lambda: NOW),
        store=MemoryStore(),
        rate_limits=RateLimitGuard(limiter=BrokenLimiter(), pepper=b"p" * 32),
        clock=lambda: NOW,
    )
    config = OAuthConfig(oauth_service=RouteService(), oidc_service=oidc_logout)
    app = Litestar(
        route_handlers=[build_oauth_routes(config)],
        dependencies={"principal": build_provider(Principal.anonymous, key="principal", sync_to_thread=False)},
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
        sessions=InMemorySessionStore(clock=lambda: NOW),
        store=MemoryStore(),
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
        {"store": object()},
        {"rate_limits": object()},
        {"client_key": object()},
        {"clock": None},
        {"event_ids": None},
    ],
)
def test_oidc_logout_lifecycle_rejects_invalid_configuration(kwargs: dict[str, object]) -> None:
    values: dict[str, object] = {
        "provider_issuers": {"example": "https://issuer.example"},
        "consumer": LogoutConsumer(),
        "sessions": InMemorySessionStore(clock=lambda: NOW),
        "store": MemoryStore(),
        "clock": lambda: NOW,
    }
    values.update(kwargs)
    with pytest.raises(ImproperlyConfiguredException, match=r"logout service configuration|Litestar Store"):
        OIDCLogoutLifecycleService(**values)  # type: ignore[arg-type]


class _BrokenOIDCSecurityStore(BaseSecurityStore):
    async def get(self, key: str, renew_for: int | timedelta | None = None) -> bytes | None:
        del key, renew_for
        raise RuntimeError

    async def set(self, key: str, value: str | bytes, expires_in: int | timedelta | None = None) -> None:
        del key, value, expires_in
        raise RuntimeError

    async def delete(self, key: str) -> None:
        del key

    async def delete_all(self) -> None:
        return None

    async def exists(self, key: str) -> bool:
        del key
        return False

    async def expires_in(self, key: str) -> int | None:
        del key
        return None

    async def set_if_absent(self, key: str, value: bytes, *, expires_in: timedelta) -> bool:
        del key, value, expires_in
        raise RuntimeError

    async def pop(self, key: str) -> bytes | None:
        del key
        raise RuntimeError


async def test_oidc_logout_lifecycle_rejects_mismatches_unknown_provider_and_naive_clock() -> None:
    """Verify OIDC logout lifecycle failures reject identically across invalid inputs.

    Covers mismatched claims, expired tokens, unknown providers, unowned bindings, store outages, and naive clocks.
    """
    sessions = InMemorySessionStore(clock=lambda: NOW)
    store = MemoryStore()
    request = cast(
        "Request[Any, Any, Any]",
        type("BrowserRequest", (), {"cookies": {"__Host-litestar-security-oauth": "front-binding"}})(),
    )
    unbound_request = cast("Request[Any, Any, Any]", type("BrowserRequest", (), {"cookies": {}, "scope": {}})())

    class MismatchedConsumer(LogoutConsumer):
        async def consume(self, provider: str, logout_token: str, *, now: datetime) -> OIDCLogoutIdentity:
            del provider, logout_token, now
            return OIDCLogoutIdentity("other", "https://issuer.example", None, "sid", "jti", NOW + timedelta(minutes=5))

    class ExpiredConsumer(LogoutConsumer):
        async def consume(self, provider: str, logout_token: str, *, now: datetime) -> OIDCLogoutIdentity:
            del provider, logout_token, now
            return OIDCLogoutIdentity("example", "https://issuer.example", None, "sid", "jti", NOW)

    service = OIDCLogoutLifecycleService(
        provider_issuers={"example": "https://issuer.example"},
        consumer=MismatchedConsumer(),
        sessions=sessions,
        store=store,
        clock=lambda: NOW,
    )
    with pytest.raises(NotAuthorizedException, match="token"):
        await service.backchannel("example", "signed")
    expired = OIDCLogoutLifecycleService(
        provider_issuers={"example": "https://issuer.example"},
        consumer=ExpiredConsumer(),
        sessions=sessions,
        store=store,
        clock=lambda: NOW,
    )
    with pytest.raises(NotAuthorizedException, match="token"):
        await expired.backchannel("example", "signed")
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

    store_unavailable = OIDCLogoutLifecycleService(
        provider_issuers={"example": "https://issuer.example"},
        consumer=LogoutConsumer(),
        sessions=sessions,
        store=_BrokenOIDCSecurityStore(),
        clock=lambda: NOW,
    )
    with pytest.raises(ServiceUnavailableException, match="unavailable"):
        await store_unavailable.backchannel("example", "signed")
    with pytest.raises(ServiceUnavailableException, match="unavailable"):
        await store_unavailable.frontchannel("example", "https://issuer.example", "sid", request=request)

    class BrokenSessions(InMemorySessionStore):
        async def revoke_by_external_sid(
            self,
            *,
            provider: str,
            issuer: str,
            subject: str | None = None,
            external_sid: str | None = None,
            event: SecurityEvent,
        ) -> int:
            del provider, issuer, subject, external_sid, event
            raise RuntimeError

    unavailable_store = MemoryStore()
    unavailable = OIDCLogoutLifecycleService(
        provider_issuers={"example": "https://issuer.example"},
        consumer=LogoutConsumer(),
        sessions=BrokenSessions(clock=lambda: NOW),
        store=unavailable_store,
        clock=lambda: NOW,
    )
    await unavailable.register_frontchannel_marker(
        "example", "https://issuer.example", "sid", binding="front-binding", ttl=timedelta(hours=1)
    )
    with pytest.raises(ServiceUnavailableException, match="unavailable"):
        await unavailable.backchannel("example", "signed")
    with pytest.raises(ServiceUnavailableException, match="unavailable"):
        await unavailable.frontchannel("example", "https://issuer.example", "sid", request=request)

    naive = OIDCLogoutLifecycleService(
        provider_issuers={"example": "https://issuer.example"},
        consumer=LogoutConsumer(),
        sessions=sessions,
        store=store,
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

    with pytest.RaisesGroup(
        pytest.RaisesExc(ImproperlyConfiguredException, match="shutdown"), flatten_subgroups=True, allow_unwrapped=True
    ):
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
        sessions=InMemorySessionStore(clock=lambda: NOW),
        store=MemoryStore(),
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


@pytest.mark.parametrize(
    ("model_type", "fields", "secret_values", "expected_redacted"),
    [
        (
            OAuthLink,
            {"step_up_grant": "test-grant-placeholder", "return_to": "/"},
            ("test-grant-placeholder",),
            ("step_up_grant=<redacted>",),
        ),
        (
            OAuthScopeUpgrade,
            {
                "provider_account_id": "provider-account",
                "scopes": frozenset({"email"}),
                "step_up_grant": "test-grant-placeholder",
            },
            ("test-grant-placeholder",),
            ("step_up_grant=<redacted>",),
        ),
        (
            OAuthStepUp,
            {"step_up_grant": "test-grant-placeholder"},
            ("test-grant-placeholder",),
            ("step_up_grant=<redacted>",),
        ),
        (
            OAuthFormPostCallback,
            {
                "state": "test-state-placeholder",
                "code": "test-code-placeholder",
                "id_token": "test-id-token-placeholder",
                "user": "test-user-placeholder",
            },
            ("test-state-placeholder", "test-code-placeholder", "test-id-token-placeholder", "test-user-placeholder"),
            ("state=<redacted>", "code=<redacted>", "id_token=<redacted>", "user=<redacted>"),
        ),
        (
            OIDCBackchannelLogout,
            {"logout_token": "test-token-placeholder"},
            ("test-token-placeholder",),
            ("logout_token=<redacted>",),
        ),
    ],
    ids=["link", "scope-upgrade", "step-up", "form-post-callback", "backchannel-logout"],
)
def test_oauth_dtos_redact_step_up_secrets(
    model_type: type[Any], fields: dict[str, Any], secret_values: tuple[str, ...], expected_redacted: tuple[str, ...]
) -> None:
    rendered = repr(model_type(**fields))
    for secret in secret_values:
        assert secret not in rendered
    for token in expected_redacted:
        assert token in rendered


def test_oauth_value_dataclasses_and_providers_without_msgspec() -> None:
    auth = OAuthAuthorization(
        url="https://issuer.example/authorize", binding_cookie=Cookie(key="binding", value="token")
    )
    logout = OAuthLogout(redirect_url="https://issuer.example/logout?id_token_hint=secret-hint")
    plain_logout = OAuthLogout()

    assert is_dataclass(OAuthAuthorization)
    assert is_dataclass(OAuthLogout)
    assert "__slots__" in OAuthAuthorization.__dict__
    assert "__slots__" in OAuthLogout.__dict__
    assert not hasattr(OAuthLifecycleService, "callback")

    with pytest.raises(FrozenInstanceError):
        cast("Any", auth).url = "https://other.example"
    with pytest.raises(FrozenInstanceError):
        cast("Any", logout).detail = "Changed."

    assert "secret-hint" not in repr(logout)
    assert "redirect_url=<redacted>" in repr(logout)
    assert "redirect_url=None" in repr(plain_logout)

    providers_root = Path(__file__).resolve().parents[2] / "litestar_security" / "providers"
    for path in providers_root.rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                assert all(alias.name.split(".")[0] != "msgspec" for alias in node.names), path
            elif isinstance(node, ast.ImportFrom) and node.module is not None:
                assert node.module.split(".")[0] != "msgspec", path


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
    assert redirected_logout.status_code == 302
    assert redirected_logout.json() == {"detail": "Logged out."}
    assert redirected_logout.headers["location"] == "https://issuer.example/logout"
    assert service.operations == [OAuthOperation.LINK, OAuthOperation.SCOPE_UPGRADE]


async def test_lifecycle_response_names_each_identifier_it_carries() -> None:
    """Verify back-channel logout returns revoked_sessions as a count rather than an account identifier."""
    sessions = InMemorySessionStore(clock=lambda: NOW)
    await _seed_oidc_session(sessions, session_id_seed=b"back-sid", external_subject="subject", external_sid="sid-1")
    oidc_logout = OIDCLogoutLifecycleService(
        provider_issuers={"example": "https://issuer.example"},
        consumer=LogoutConsumer(),
        sessions=sessions,
        store=MemoryStore(),
        clock=lambda: NOW,
    )
    config = OAuthConfig(oauth_service=RouteService(), oidc_service=oidc_logout)
    app = Litestar(
        route_handlers=[build_oauth_routes(config)],
        dependencies={"principal": build_provider(Principal.anonymous, key="principal", sync_to_thread=False)},
        openapi_config=None,
    )

    async with AsyncTestClient(app=app) as client:
        logout = await client.post("/auth/oidc/example/backchannel-logout", data={"logout_token": "signed-token"})

    assert logout.json() == {"detail": "OIDC sessions revoked.", "revoked_sessions": 1}


async def test_backchannel_logout_form_rejects_unknown_members() -> None:
    sessions = InMemorySessionStore(clock=lambda: NOW)
    await _seed_oidc_session(sessions, session_id_seed=b"back-sid", external_subject="subject", external_sid="sid-1")
    oidc_logout = OIDCLogoutLifecycleService(
        provider_issuers={"example": "https://issuer.example"},
        consumer=LogoutConsumer(),
        sessions=sessions,
        store=MemoryStore(),
        clock=lambda: NOW,
    )
    config = OAuthConfig(oauth_service=RouteService(), oidc_service=oidc_logout)
    app = Litestar(
        route_handlers=[build_oauth_routes(config)],
        dependencies={"principal": build_provider(Principal.anonymous, key="principal", sync_to_thread=False)},
        openapi_config=None,
    )

    async with AsyncTestClient(app=app) as client:
        accepted = await client.post("/auth/oidc/example/backchannel-logout", data={"logout_token": "signed-token"})
        rejected = await client.post(
            "/auth/oidc/example/backchannel-logout", data={"logout_token": "signed-token", "state": "extra"}
        )

    assert accepted.status_code == 200, accepted.text
    assert rejected.status_code == 400, rejected.text


async def test_oauth_config_declarative_bind_runtime_and_full_lifecycle() -> None:
    live_now = datetime.now(timezone.utc)
    provider = FakeOAuthProvider(
        name="example",
        tokens=ProviderTokenSet(
            access_token=SecretStr("access"),
            token_type="Bearer",  # noqa: S106
            scopes=frozenset({"profile"}),
            expires_at=live_now + timedelta(hours=1),
        ),
        identity=ProviderIdentity(
            provider="example",
            issuer="https://issuer.example",
            subject="subject-declarative",
            display_name="User",
            email="user@example.com",
            email_verified=True,
            raw_claims={"sub": "subject-declarative", "sid": "sid-decl"},
        ),
    )
    accounts = InMemoryAccountStore()
    credentials = InMemoryCredentialStore()
    sessions = InMemorySessionStore(accounts=accounts)
    store = MemoryStore()
    secret = SecretKeyRing(active_version="v1", active_secret=b"k" * 32)
    step_up = StepUpService(store)
    await _seed_account_with_password(accounts, credentials, account_id="account-1", security_epoch=2)
    local_config = LocalAuthConfig(
        mode=LocalAuthMode.SESSION,
        accounts=accounts,
        credentials=credentials,
        sessions=sessions,
        store=store,
        secret=secret,
        binding=SessionBindingConfig(pepper=secret.pepper("session-binding")),
    )

    with pytest.raises(ImproperlyConfiguredException, match="exactly one"):
        OAuthConfig()
    with pytest.raises(ImproperlyConfiguredException, match="exactly one"):
        OAuthConfig(
            oauth_service=RouteService(),
            providers=(
                OAuthProviderRegistration(
                    provider=provider,
                    redirect_uri="https://app.example/auth/oauth/example/callback",
                    default_scopes=frozenset({"profile"}),
                    expected_issuer="https://issuer.example",
                ),
            ),
        )

    declarative = OAuthConfig(
        providers=(
            OAuthProviderRegistration(
                provider=provider,
                redirect_uri="https://app.example/auth/oauth/example/callback",
                default_scopes=frozenset({"profile"}),
                expected_issuer="https://issuer.example",
            ),
        ),
        allowed_return_to=("/", "/dashboard"),
        provision_unknown=True,
        transport="session",
    )
    with pytest.raises(ImproperlyConfiguredException, match="bind_runtime"):
        declarative.build_route_handlers()

    bound = declarative.bind_runtime(
        secret=secret,
        store=store,
        accounts=accounts,
        credentials=credentials,
        sessions=sessions,
        local_auth=local_config.local_auth_service,
        step_up=step_up,
    )
    with pytest.raises(ImproperlyConfiguredException, match="already bound"):
        bound.bind_runtime(
            secret=secret,
            store=store,
            accounts=accounts,
            credentials=credentials,
            sessions=sessions,
            local_auth=local_config.local_auth_service,
        )

    session_mw = CookieBackendConfig(secret=b"s" * 32).middleware
    app = Litestar(
        route_handlers=[build_oauth_routes(bound)],
        middleware=[session_mw],
        dependencies={"principal": build_provider(Principal.anonymous, key="principal", sync_to_thread=False)},
        openapi_config=None,
    )
    async with AsyncTestClient(app=app, base_url="https://app.example") as client:
        login = await client.get(
            "/auth/oauth/example/login", params={"return_to": "/dashboard"}, follow_redirects=False
        )
        assert login.status_code == 302
        state = parse_qs(urlsplit(login.headers["location"]).query)["state"][0]
        callback = await client.get(
            "/auth/oauth/example/callback", params={"code": "code", "state": state}, follow_redirects=False
        )
        assert callback.status_code == 303
        assert callback.headers["location"] == "/dashboard"
        revoked = await sessions.revoke_by_external_sid(
            provider="example",
            issuer="https://issuer.example",
            subject="subject-declarative",
            external_sid="sid-decl",
            event=_test_event("evt-revoke-declarative"),
        )
        assert revoked == 1


async def test_public_oauth_controller_subclass_mounts_and_logout_returns_response() -> None:
    service = RouteService()

    class CustomOAuthController(OAuthController):
        path = "/custom-oauth/{provider:str}"

    def provide_service() -> RouteService:
        return service

    def provide_principal() -> Principal[object]:
        return Principal(id="account-1")

    app = Litestar(
        route_handlers=[CustomOAuthController],
        dependencies={
            "oauth_service": build_provider(provide_service, key="oauth_service", sync_to_thread=False),
            "principal": build_provider(provide_principal, key="principal", sync_to_thread=False),
        },
        openapi_config=None,
    )

    async with AsyncTestClient(app=app, base_url="https://app.example") as client:
        ok = await client.post("/custom-oauth/example/logout")
        service.logout_redirect = True
        redirect = await client.post("/custom-oauth/example/logout", follow_redirects=False)

    assert ok.status_code == 200
    assert ok.json() == {"detail": "Logged out."}
    assert redirect.status_code == 302
    assert redirect.json() == {"detail": "Logged out."}
    assert redirect.headers["location"] == "https://issuer.example/logout"
    assert OAuthController.logout.fn.__annotations__["return"] == Response[OAuthOperationSummary]


async def test_oauth_config_normalizes_route_prefix_and_rejects_root() -> None:
    config = OAuthConfig(oauth_service=RouteService(), route_prefix="/api/auth/")
    assert config.route_prefix == "/api/auth"
    with pytest.raises(ImproperlyConfiguredException, match="OAuth"):
        OAuthConfig(oauth_service=RouteService(), route_prefix="/")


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
        dependencies={"principal": build_provider(Principal.anonymous, key="principal", sync_to_thread=False)},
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
        dependencies={"principal": build_provider(Principal.anonymous, key="principal", sync_to_thread=False)},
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
        dependencies={"principal": build_provider(Principal.anonymous, key="principal", sync_to_thread=False)},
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
        dependencies={"principal": build_provider(Principal.anonymous, key="principal", sync_to_thread=False)},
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
        dependencies={"principal": build_provider(lambda: resolved, key="principal", sync_to_thread=False)},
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
        access_token="e30.e30.YQ",  # noqa: S106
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
    accounts = InMemoryAccountStore(clock=lambda: NOW, identifiers=lambda ns: f"{ns}-1")
    credentials = InMemoryCredentialStore()
    await _seed_account_with_password(accounts, credentials)
    service = lifecycle_service(
        provider=provider,
        accounts=accounts,
        credentials=credentials,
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


async def _step_up_oauth_bridge_app(
    *,
    provider: FakeOAuthProvider,
    step_up_service: StepUpService,
    extra_handlers: Sequence[Any] = (),
    middleware: Sequence[Any] = (),
) -> Litestar:
    accounts = InMemoryAccountStore(clock=lambda: NOW, identifiers=lambda ns: f"{ns}-1")
    credentials = InMemoryCredentialStore()
    await _seed_account_with_password(accounts, credentials, security_epoch=2)
    authorizer = StepUpOAuthAuthorizer.from_step_up_service(step_up_service, epochs=accounts)
    oauth_service = lifecycle_service(
        provider=provider,
        accounts=accounts,
        credentials=credentials,
        protector=Protector(),
        step_up=cast("Any", authorizer),
    )

    async def verify_password(account_id: str, credential: str) -> PasswordReauthenticationProof | InvalidCredentials:
        if account_id == "account-1" and credential == "pw":
            return PasswordReauthenticationProof(
                account_id=account_id, security_epoch=2, authenticated_at=NOW, expires_at=NOW + timedelta(minutes=5)
            )
        return InvalidCredentials()

    local_auth = SimpleNamespace(password_reauthentication=SimpleNamespace(verify=verify_password))
    mfa_router = build_mfa_routes(
        step_up=step_up_service, epochs=accounts, mfa=cast("Any", object()), local_auth=cast("Any", local_auth)
    )
    oauth_router = build_oauth_routes(OAuthConfig(oauth_service=oauth_service, callback_redirect=False))

    def provide_principal() -> Principal[object]:
        return Principal(id="account-1")

    return Litestar(
        route_handlers=[*extra_handlers, mfa_router, oauth_router],
        middleware=list(middleware),
        dependencies={"principal": build_provider(provide_principal, key="principal", sync_to_thread=False)},
        openapi_config=None,
    )


@pytest.mark.parametrize("transport_mode", ["bearer", "cookie"])
async def test_step_up_controller_grants_work_end_to_end_with_from_step_up_service(transport_mode: str) -> None:
    """Verify /auth/step-up/oauth-* grants work end to end with StepUpOAuthAuthorizer.from_step_up_service."""
    provider = oauth_fake_provider()
    step_up_service = StepUpService(MemoryStore(), clock=lambda: NOW)
    app = await _step_up_oauth_bridge_app(provider=provider, step_up_service=step_up_service)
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
    step_up_service = StepUpService(MemoryStore(), clock=lambda: NOW)
    with pytest.raises(ImproperlyConfiguredException, match="AccountStore"):
        StepUpOAuthAuthorizer.from_step_up_service(step_up_service, epochs=cast("Any", object()))

    provider = oauth_fake_provider()
    app = await _step_up_oauth_bridge_app(provider=provider, step_up_service=step_up_service)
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


async def test_step_up_controller_and_oauth_authorizer_survive_cookie_backend_reencryption() -> None:
    """Verify OAuth step-up grants match across CookieBackendConfig AES-GCM nonce rotations."""
    provider = oauth_fake_provider()
    step_up_service = StepUpService(MemoryStore(), clock=lambda: NOW)

    @post("/seed-session")
    async def seed_session(request: Request[Any, Any, Any], data: JSONBody[dict[str, str]]) -> dict[str, str]:
        request.session.clear()
        request.session.update(data)
        return {"ok": "true"}

    app = await _step_up_oauth_bridge_app(
        provider=provider,
        step_up_service=step_up_service,
        extra_handlers=(seed_session,),
        middleware=(CookieBackendConfig(secret=bytes(range(16)), secure=True, httponly=True).middleware,),
    )

    async with (
        app.lifespan(),
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://app.example") as first_client,
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://app.example") as second_client,
    ):
        assert (
            await first_client.post("/seed-session", json={"user_id": "account-1", "sid": "one"})
        ).status_code == 201
        assert (
            await second_client.post("/seed-session", json={"user_id": "account-1", "sid": "two"})
        ).status_code == 201
        cookie_before = first_client.cookies.get("session")
        assert cookie_before is not None

        issued = await first_client.post("/auth/step-up/oauth-link", json={"method": "password", "credential": "pw"})
        assert issued.status_code == 200
        cookie_after = first_client.cookies.get("session")
        assert cookie_after is not None
        assert cookie_after != cookie_before

        link_start = await first_client.post(
            "/auth/oauth/example/link", json={"step_up_grant": issued.json()["grant"]}, follow_redirects=False
        )
        assert link_start.status_code == 302

        second_grant = await first_client.post(
            "/auth/step-up/oauth-link", json={"method": "password", "credential": "pw"}
        )
        assert second_grant.status_code == 200
        stolen = await second_client.post(
            "/auth/oauth/example/link", json={"step_up_grant": second_grant.json()["grant"]}, follow_redirects=False
        )
        assert stolen.status_code == 401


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


class _IntegrationAppleJWKS:
    def __init__(self, public_pem: bytes) -> None:
        self._key = VerificationKey(key_id="apple-int-kid", algorithm="RS256", key=public_pem)

    async def select_key(
        self, issuer: str, jwks_uri: str, kid: str, algorithm: str, *, now: datetime
    ) -> VerificationKey | InvalidCredentials:
        del issuer, jwks_uri, algorithm, now
        return self._key if kid == "apple-int-kid" else InvalidCredentials()

    async def warmup(self, *, now: datetime) -> VerificationUnavailable | None:
        del now
        return None

    async def aclose(self) -> None:
        return None


async def _apple_public_resolver(_host: str, _port: int) -> Sequence[str]:
    return ("17.32.194.37",)


def _sign_integration_apple_jwt(private_pem: bytes, payload: Mapping[str, object], *, omit_typ: bool = True) -> str:
    token = jwt.encode(dict(payload), private_pem, algorithm="RS256", headers={"kid": "apple-int-kid", "typ": "JWT"})
    if not omit_typ:
        return token
    header_b64, payload_b64, _ = token.split(".")
    header = json.loads(jwt.utils.base64url_decode(header_b64.encode("ascii")).decode("utf-8"))
    header.pop("typ", None)
    reencoded_header = jwt.utils.base64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8")).decode(
        "ascii"
    )
    jws_alg = jwt.get_algorithm_by_name("RS256")
    signature = jwt.utils.base64url_encode(
        jws_alg.sign(f"{reencoded_header}.{payload_b64}".encode("ascii"), jws_alg.prepare_key(private_pem))
    ).decode("ascii")
    return f"{reencoded_header}.{payload_b64}.{signature}"


def _build_apple_provider(
    jwt_key_material: Mapping[str, tuple[bytes, bytes]],
    *,
    nonces: list[str],
    subject: str = "001234.apple-user.0001",
    email: str = "relay@privaterelay.appleid.com",
) -> tuple[AppleOAuthProvider, _IntegrationAppleJWKS]:
    es256_private, _ = jwt_key_material["ES256"]
    rs256_private, rs256_public = jwt_key_material["RS256"]
    jwks = _IntegrationAppleJWKS(rs256_public)
    signer = AppleClientSecretSigner(
        team_id="TEAMID1234",
        key_id="KEYID12345",
        client_id="com.example.web",
        private_key=es256_private,
        clock=lambda: NOW,
    )

    def handler(request: httpx.Request) -> httpx.Response:
        form = parse_qs(request.content.decode())
        audience = form["client_id"][0]
        claims: dict[str, object] = {
            "iss": APPLE_ISSUER,
            "sub": subject,
            "aud": audience,
            "iat": int(NOW.timestamp()),
            "exp": int((NOW + timedelta(hours=24)).timestamp()),
            "email": email,
            "email_verified": "true",
            "is_private_email": "true",
        }
        if nonces:
            claims["nonce"] = nonces[-1]
        id_token = _sign_integration_apple_jwt(rs256_private, claims, omit_typ=True)
        return httpx.Response(
            200,
            headers={"content-type": "application/json"},
            content=json.dumps({
                "access_token": "apple-access",
                "refresh_token": "apple-refresh",
                "id_token": id_token,
                "token_type": "Bearer",
                "expires_in": 3600,
            }).encode(),
            request=request,
        )

    provider = AppleOAuthProvider(
        client_id="com.example.web",
        client_secret=signer,
        jwks=jwks,
        native_client_ids=frozenset({"com.example.ios"}),
        transport=httpx.MockTransport(handler),
        resolver=_apple_public_resolver,
    )
    return provider, jwks


class _RecordingLocalTransport:
    def __init__(self) -> None:
        self.identities: list[ProviderIdentity] = []

    async def establish(
        self,
        *,
        account_id: str,
        identity: ProviderIdentity,
        request: Request[Any, Any, Any],
        authenticated_at: datetime,
    ) -> OAuthOperationSummary:
        del request, authenticated_at
        self.identities.append(identity)
        return OAuthOperationSummary(detail="Authenticated.", account_id=account_id)

    async def logout(self, *, account_id: str, request: Request[Any, Any, Any]) -> None:
        del account_id, request


class _DummySessionSlot:
    name = "session"

    def extract(self, connection: Any) -> object:
        del connection
        return NoCredentials()


class _DummySessionAuth:
    name = "session"
    slot = "session"
    participates_by_default = True

    async def authenticate(self, credential: object, connection: Any) -> object:
        del credential, connection
        return InvalidCredentials()


class _DummyResolver:
    async def resolve(self, claims: object) -> Principal[object]:
        return Principal(id=str(claims))


def _default_session_security_config(*, oauth: OAuthConfig, wire: WirePolicy | None = None) -> SecurityConfig[Any]:
    return SecurityConfig(
        oauth=oauth,
        slots=(_DummySessionSlot(),),  # type: ignore[arg-type]
        mechanisms=(
            AuthenticationMechanism(
                authenticator=_DummySessionAuth(),  # type: ignore[arg-type]
                resolver=_DummyResolver(),
                session_capable=True,
            ),
        ),
        wire=wire or WirePolicy(),
    )


async def test_apple_form_post_callback_coexists_with_csrf_and_extracts_first_login_user(
    jwt_key_material: Mapping[str, tuple[bytes, bytes]],
) -> None:
    nonces: list[str] = []
    apple, _ = _build_apple_provider(jwt_key_material, nonces=nonces)
    local = _RecordingLocalTransport()
    transactions = OAuthTransactionService(
        store=resolve_security_store(MemoryStore(), clock=lambda: NOW),
        pepper=b"p" * 32,
        protector=Protector(),
        redirects=OAuthRedirectPolicy(
            callback_uris={"apple": frozenset({"https://app.example/auth/oauth/apple/callback"})},
            return_to=frozenset({"/", "/dashboard"}),
        ),
    )
    accounts = _account_service(protector=Protector())
    registration = OAuthProviderRegistration.apple(
        provider=apple, redirect_uri="https://app.example/auth/oauth/apple/callback"
    )
    service = OAuthLifecycleService(
        registrations=(registration,), transactions=transactions, accounts=accounts, local=local, clock=lambda: NOW
    )
    session_config = CookieBackendConfig(secret=b"s" * 32)
    app = Litestar(
        route_handlers=[],
        middleware=[session_config.middleware],
        csrf_config=CSRFConfig(secret="c" * 32),
        openapi_config=None,
        plugins=[
            SecurityPlugin(
                _default_session_security_config(oauth=OAuthConfig(oauth_service=service, failure_redirect="/login"))
            )
        ],
    )

    async with AsyncTestClient(app=app, base_url="https://app.example") as client:
        start = await client.get("/auth/oauth/apple/login", params={"return_to": "/dashboard"}, follow_redirects=False)
        assert start.status_code == 302
        set_cookie_header = start.headers.get("set-cookie", "").lower()
        assert "samesite=none" in set_cookie_header
        assert "secure" in set_cookie_header
        assert "httponly" in set_cookie_header
        query = parse_qs(urlsplit(start.headers["location"]).query)
        assert query["response_mode"] == ["form_post"]
        assert "code_challenge" not in query
        state = query["state"][0]
        nonces.append(query["nonce"][0])

        first_callback = await client.post(
            "/auth/oauth/apple/callback",
            data={
                "state": state,
                "code": "apple-auth-code",
                "user": json.dumps({
                    "name": {"firstName": "Ada", "lastName": "Lovelace"},
                    "email": "spoofed@attacker.example",
                }),
            },
            headers={"origin": "https://appleid.apple.com"},
            follow_redirects=False,
        )
        assert first_callback.status_code == 303, first_callback.text
        assert first_callback.headers["location"] == "/dashboard"
        assert len(local.identities) == 1
        assert local.identities[0].display_name == "Ada Lovelace"
        assert local.identities[0].email == "relay@privaterelay.appleid.com"
        assert local.identities[0].email_verified is True
        assert local.identities[0].raw_claims["is_private_email"] is True

        second_start = await client.get(
            "/auth/oauth/apple/login", params={"return_to": "/dashboard"}, follow_redirects=False
        )
        second_query = parse_qs(urlsplit(second_start.headers["location"]).query)
        nonces.append(second_query["nonce"][0])
        second_callback = await client.post(
            "/auth/oauth/apple/callback",
            data={"state": second_query["state"][0], "code": "apple-auth-code-2"},
            headers={"origin": "https://appleid.apple.com"},
            follow_redirects=False,
        )
        assert second_callback.status_code == 303
        assert second_callback.headers["location"] == "/dashboard"
        assert local.identities[1].display_name is None

        cancel_start = await client.get(
            "/auth/oauth/apple/login", params={"return_to": "/dashboard"}, follow_redirects=False
        )
        cancel_state = parse_qs(urlsplit(cancel_start.headers["location"]).query)["state"][0]
        cancelled = await client.post(
            "/auth/oauth/apple/callback",
            data={"state": cancel_state, "error": "user_cancelled_authorize"},
            follow_redirects=False,
        )
        assert cancelled.status_code == 303
        assert cancelled.headers["location"] == "/dashboard?error=access_denied"

        bad_user_start = await client.get(
            "/auth/oauth/apple/login", params={"return_to": "/dashboard"}, follow_redirects=False
        )
        bad_user_state = parse_qs(urlsplit(bad_user_start.headers["location"]).query)["state"][0]
        bad_user = await client.post(
            "/auth/oauth/apple/callback",
            data={"state": bad_user_state, "code": "code", "user": "{bad-json"},
            follow_redirects=False,
        )
        assert bad_user.status_code == 303
        assert bad_user.headers["location"] == "/dashboard?error=invalid_callback"

        forged = await client.post(
            "/auth/oauth/apple/callback", data={"state": "forged-state", "code": "code"}, follow_redirects=False
        )
        assert forged.status_code == 303
        assert forged.headers["location"] == "/login?error=invalid_callback"


async def test_mixed_query_and_form_post_providers_enforce_per_provider_callback_methods(
    jwt_key_material: Mapping[str, tuple[bytes, bytes]],
) -> None:
    nonces: list[str] = []
    apple, _ = _build_apple_provider(jwt_key_material, nonces=nonces)
    example = oauth_fake_provider()
    transactions = OAuthTransactionService(
        store=resolve_security_store(MemoryStore(), clock=lambda: NOW),
        pepper=b"p" * 32,
        protector=Protector(),
        redirects=OAuthRedirectPolicy(
            callback_uris={
                "apple": frozenset({"https://app.example/auth/oauth/apple/callback"}),
                "example": frozenset({"https://app.example/auth/oauth/example/callback"}),
            },
            return_to=frozenset({"/", "/dashboard"}),
        ),
    )
    accounts = _account_service(protector=Protector())
    apple_registration = OAuthProviderRegistration.apple(
        provider=apple, redirect_uri="https://app.example/auth/oauth/apple/callback"
    )
    example_registration = OAuthProviderRegistration(
        provider=example,
        redirect_uri="https://app.example/auth/oauth/example/callback",
        default_scopes=frozenset({"profile"}),
    )
    service = OAuthLifecycleService(
        registrations=(example_registration, apple_registration),
        transactions=transactions,
        accounts=accounts,
        local=_RecordingLocalTransport(),
        clock=lambda: NOW,
    )

    assert service.response_modes == frozenset({"query", "form_post"})
    with pytest.raises(ImproperlyConfiguredException, match="response_mode"):
        OAuthConfig(oauth_service=service, response_mode="query")
    with pytest.raises(ImproperlyConfiguredException, match="Apple"):
        OAuthProviderRegistration.apple(
            provider=example, redirect_uri="https://app.example/auth/oauth/example/callback"
        )
    with pytest.raises(ImproperlyConfiguredException, match="response_mode"):
        OAuthProviderRegistration(
            provider=apple,
            redirect_uri="https://app.example/auth/oauth/apple/callback",
            default_scopes=frozenset({"name", "email"}),
            expected_issuer=APPLE_ISSUER,
            include_nonce=True,
            response_mode="query",
        )

    app = Litestar(
        route_handlers=[],
        csrf_config=CSRFConfig(secret="c" * 32),
        openapi_config=None,
        plugins=[
            SecurityPlugin(
                _default_session_security_config(
                    oauth=OAuthConfig(oauth_service=service, callback_redirect=False), wire=WirePolicy(rename="camel")
                )
            )
        ],
    )

    async with AsyncTestClient(app=app, base_url="https://app.example") as client:
        example_start = await client.get("/auth/oauth/example/login", follow_redirects=False)
        assert "samesite=lax" in example_start.headers.get("set-cookie", "").lower()
        example_state = parse_qs(urlsplit(example_start.headers["location"]).query)["state"][0]
        wrong_post_for_query = await client.post(
            "/auth/oauth/example/callback", data={"state": example_state, "code": "code"}
        )
        assert wrong_post_for_query.status_code == 401
        valid_get = await client.get("/auth/oauth/example/callback", params={"state": example_state, "code": "code"})
        assert valid_get.status_code == 200

        apple_start = await client.get("/auth/oauth/apple/login", follow_redirects=False)
        assert "samesite=none" in apple_start.headers.get("set-cookie", "").lower()
        apple_query = parse_qs(urlsplit(apple_start.headers["location"]).query)
        apple_state = apple_query["state"][0]
        nonces.append(apple_query["nonce"][0])
        wrong_get_for_form_post = await client.get(
            "/auth/oauth/apple/callback", params={"state": apple_state, "code": "code"}
        )
        assert wrong_get_for_form_post.status_code == 401
        valid_post = await client.post(
            "/auth/oauth/apple/callback",
            data={"state": apple_state, "code": "code", "id_token": "ignored-form-id-token"},
        )
        assert valid_post.status_code == 200


async def test_apple_native_exchange_and_s2s_webhook_routes_work_end_to_end(
    jwt_key_material: Mapping[str, tuple[bytes, bytes]],
) -> None:
    rs256_private, _ = jwt_key_material["RS256"]
    nonces: list[str] = []
    apple, jwks = _build_apple_provider(jwt_key_material, nonces=nonces)
    notification_verifier = AppleServerNotificationVerifier(
        audiences=frozenset({"com.example.web", "com.example.ios"}), jwks=jwks
    )

    @post("/apple/native", auth=public())
    async def native_login(data: JSONBody[AppleNativeExchange]) -> dict[str, str]:
        outcome = await apple.exchange_native(
            identity_token=data.identity_token,
            authorization_code=data.authorization_code,
            nonce=data.nonce,
            raw_nonce=data.raw_nonce,
            user=data.user,
            now=NOW,
        )
        return {
            "subject": outcome.identity.subject,
            "audience": outcome.audience,
            "display_name": outcome.identity.display_name or "",
        }

    @post("/apple/notifications", auth=public())
    async def apple_webhook(
        data: Annotated[AppleServerNotificationPayload, Body(media_type=RequestEncodingType.JSON)],
    ) -> dict[str, str]:
        result = await notification_verifier.verify(data, now=NOW)
        if not isinstance(result, AppleServerNotification):
            raise NotAuthorizedException(detail="Invalid Apple notification")
        return {"event_type": result.event_type.value, "subject": result.subject}

    app = Litestar(
        route_handlers=[native_login, apple_webhook],
        csrf_config=CSRFConfig(secret="c" * 32),
        openapi_config=None,
        plugins=[SecurityPlugin(SecurityConfig(require_default=False))],
    )

    raw_nonce = "ios-nonce"
    hashed_nonce = sha256(raw_nonce.encode("utf-8")).hexdigest()
    nonces.append(hashed_nonce)
    native_token = _sign_integration_apple_jwt(
        rs256_private,
        {
            "iss": APPLE_ISSUER,
            "sub": "001234.apple-user.0001",
            "aud": "com.example.ios",
            "iat": int(NOW.timestamp()),
            "exp": int((NOW + timedelta(hours=1)).timestamp()),
            "nonce": hashed_nonce,
            "email": "relay@privaterelay.appleid.com",
            "email_verified": "true",
            "is_private_email": "true",
        },
    )
    webhook_token = _sign_integration_apple_jwt(
        rs256_private,
        {
            "iss": APPLE_ISSUER,
            "aud": "com.example.ios",
            "iat": int(NOW.timestamp()),
            "jti": "webhook-jti-1",
            "events": json.dumps({
                "type": AppleServerNotificationEventType.CONSENT_REVOKED.value,
                "sub": "001234.apple-user.0001",
                "event_time": int(NOW.timestamp()),
            }),
        },
    )

    async with AsyncTestClient(app=app, base_url="https://app.example") as client:
        native_resp = await client.post(
            "/apple/native",
            json={
                "identity_token": native_token,
                "authorization_code": "ios-code-1",
                "raw_nonce": raw_nonce,
                "user": {"first_name": "Ada", "last_name": "Lovelace"},
            },
        )
        assert native_resp.status_code == 201, native_resp.text
        assert native_resp.json() == {
            "subject": "001234.apple-user.0001",
            "audience": "com.example.ios",
            "display_name": "Ada Lovelace",
        }

        webhook_resp = await client.post("/apple/notifications", json={"payload": webhook_token})
        assert webhook_resp.status_code == 201, webhook_resp.text
        assert webhook_resp.json() == {"event_type": "consent-revoked", "subject": "001234.apple-user.0001"}

    assert "secret" not in repr(OAuthFormPostCallback(state="secret", code="secret", user="secret"))
    await apple.aclose()


@pytest.mark.parametrize(
    "bad_mode",
    ["fragment", [], ["invalid"], b"query", 123],
    ids=["unknown-str", "empty-list", "invalid-entry", "bytes", "int"],
)
def test_oauth_config_rejects_invalid_response_mode_values(bad_mode: Any) -> None:
    with pytest.raises(ImproperlyConfiguredException, match="response_mode"):
        OAuthConfig(oauth_service=RouteService(), response_mode=bad_mode)


async def test_custom_oauth_lifecycle_supports_explicit_form_post_mode() -> None:
    config = OAuthConfig(oauth_service=RouteService(), response_mode="form_post", callback_redirect=False)
    app = Litestar(
        route_handlers=[build_oauth_routes(config)],
        dependencies={"principal": build_provider(Principal.anonymous, key="principal", sync_to_thread=False)},
        openapi_config=None,
    )

    assert config.response_modes == frozenset({"form_post"})
    async with AsyncTestClient(app=app, base_url="https://app.example") as client:
        ok = await client.post("/auth/oauth/example/callback", data={"state": "s", "code": "c"})
        denied = await client.post(
            "/auth/oauth/example/callback", data={"state": "s", "error": "user_cancelled_authorize"}
        )

    assert ok.status_code == 200
    assert denied.status_code == 401

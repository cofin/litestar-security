"""Bridge verified OAuth identities into explicit local authentication transports."""

from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Protocol, cast, runtime_checkable

from litestar import Request, Response
from litestar.exceptions import ImproperlyConfiguredException, NotAuthorizedException, ServiceUnavailableException
from litestar.status_codes import HTTP_200_OK
from litestar.stores.base import Store

from litestar_security._store import _SecurityStore, coerce_store
from litestar_security._validation import strict_text
from litestar_security.accounts import LocalAccount, TokenPair
from litestar_security.authentication import VerificationUnavailable
from litestar_security.context import AuthenticationEvidence
from litestar_security.providers.oauth._provider import ProviderIdentity
from litestar_security.providers.oauth._routes import OAuthOperationSummary
from litestar_security.providers.oauth._transactions import OAUTH_BINDING_COOKIE_NAME, frontchannel_marker_key

__all__ = ("OAuthLocalAuthTransport",)

_OIDC_LOGOUT_NAMESPACE = "oidc_logout"
_DEFAULT_SESSION_TTL = timedelta(days=14)


@runtime_checkable
class _SessionLogout(Protocol):
    async def logout(self, request: Request[Any, Any, Any], /) -> object: ...  # pragma: no cover


@runtime_checkable
class _VerifiedLocalAuthService(Protocol):
    @property
    def session_auth(self) -> _SessionLogout | None: ...  # pragma: no cover

    @property
    def refresh_tokens(self) -> object | None: ...  # pragma: no cover

    async def verified_login(
        self,
        request: Request[Any, Any, Any],
        account_id: str,
        *,
        transport: str | None,
        evidence: AuthenticationEvidence,
        external_provider: str | None = None,
        external_issuer: str | None = None,
        external_subject: str | None = None,
        external_sid: str | None = None,
    ) -> LocalAccount | TokenPair | VerificationUnavailable | object: ...  # pragma: no cover


@dataclass(frozen=True, slots=True)
class OAuthLocalAuthTransport:
    """Establish session, token, or hybrid local credentials after OAuth login."""

    local_auth_service: _VerifiedLocalAuthService = field(repr=False)
    transport: str | None = None
    token_logout: Callable[[str], Awaitable[None]] | None = field(default=None, repr=False, compare=False)
    store: Store | _SecurityStore | None = field(default=None, repr=False, compare=False)
    session_ttl: timedelta = _DEFAULT_SESSION_TTL
    _store: _SecurityStore | None = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        """Require an explicit valid local transport selection."""
        if (
            not isinstance(cast("object", self.local_auth_service), _VerifiedLocalAuthService)
            or self.transport not in {None, "session", "tokens"}
            or (self.token_logout is not None and not callable(self.token_logout))
            or (self.transport == "session" and self.local_auth_service.session_auth is None)
            or (self.transport == "tokens" and self.local_auth_service.refresh_tokens is None)
            or (self.local_auth_service.refresh_tokens is not None and self.token_logout is None)
            or self.session_ttl.__class__ is not timedelta
            or self.session_ttl <= timedelta()
        ):
            message = "OAuth local authentication transport is invalid"
            raise ImproperlyConfiguredException(detail=message)
        coerced_store = (
            coerce_store(self.store, label="OAuth local authentication store") if self.store is not None else None
        )
        object.__setattr__(self, "_store", coerced_store)

    async def establish(
        self,
        *,
        account_id: str,
        identity: ProviderIdentity,
        request: Request[Any, Any, Any],
        authenticated_at: datetime,
    ) -> OAuthOperationSummary | Response[Any]:
        """Establish the selected local transport with normalized OAuth evidence."""
        evidence = AuthenticationEvidence(
            mechanism=f"oauth:{identity.provider}",
            slot="oauth",
            authenticated_at=authenticated_at,
            methods=frozenset({"oauth"}),
            traits=frozenset({"federated"}),
            acr=identity.acr,
            amr=identity.amr,
        )
        raw_sid = identity.raw_claims.get("sid")
        sid = raw_sid if strict_text(raw_sid) else None
        establishing_session = self.transport == "session" or (
            self.transport is None
            and self.local_auth_service.session_auth is not None
            and self.local_auth_service.refresh_tokens is None
        )
        if establishing_session and sid is not None:
            result = await self.local_auth_service.verified_login(
                request,
                account_id,
                transport=self.transport,
                evidence=evidence,
                external_provider=identity.provider,
                external_issuer=identity.issuer,
                external_subject=identity.subject,
                external_sid=sid,
            )
        else:
            result = await self.local_auth_service.verified_login(
                request, account_id, transport=self.transport, evidence=evidence
            )
        if isinstance(result, LocalAccount):
            if sid is not None and self._store is not None:
                binding = request.cookies.get(OAUTH_BINDING_COOKIE_NAME)
                if strict_text(binding):
                    try:
                        await self._store.put(
                            _OIDC_LOGOUT_NAMESPACE,
                            frontchannel_marker_key(identity.provider, identity.issuer, sid, binding),
                            b"1",
                            ttl=self.session_ttl,
                            overwrite=True,
                        )
                    except Exception:  # noqa: BLE001
                        raise ServiceUnavailableException(detail="Local authentication is unavailable") from None
            return OAuthOperationSummary(detail="Authenticated.", account_id=account_id)
        if isinstance(result, TokenPair):
            return Response(content=result, status_code=HTTP_200_OK)
        if isinstance(result, VerificationUnavailable):
            raise ServiceUnavailableException(detail="Local authentication is unavailable")
        raise NotAuthorizedException(detail="Local authentication was rejected")

    async def logout(self, *, account_id: str, request: Request[Any, Any, Any]) -> None:
        """Invalidate every configured local transport independently."""
        unavailable = False
        if self.local_auth_service.session_auth is not None:
            result = await self.local_auth_service.session_auth.logout(request)
            unavailable = isinstance(result, VerificationUnavailable)
        if self.token_logout is not None:
            try:
                await self.token_logout(account_id)
            except Exception:  # noqa: BLE001
                unavailable = True
        if unavailable:
            raise ServiceUnavailableException(detail="Local logout is unavailable")

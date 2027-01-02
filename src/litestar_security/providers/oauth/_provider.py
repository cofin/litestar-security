"""Generic OAuth provider contracts and hardened async HTTP boundary."""

import asyncio
import json
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum
from hashlib import sha256
from hmac import compare_digest
from inspect import iscoroutinefunction
from typing import Literal, NoReturn, Protocol, TypeAlias, cast, runtime_checkable
from urllib.parse import parse_qsl, quote, urlencode

from litestar.status_codes import HTTP_403_FORBIDDEN, HTTP_429_TOO_MANY_REQUESTS

from litestar_security._internal import FrozenDict, exact_bool, exact_str, is_aware_datetime, strict_text
from litestar_security._typing import Self
from litestar_security._validation import exact_int, strict_trimmed_text
from litestar_security.providers._http import (
    HTTPBackend,
    HTTPOutcome,
    HTTPPolicy,
    HTTPTransport,
    HTTPTransportError,
    HTTPTransportInput,
    _PinnedHTTPClient,
    basic_auth_header,
)
from litestar_security.providers._internal import (
    AddressResolver,
    parse_retry_after,
    raise_config,
    reject_non_finite,
    unique_object,
    validate_depth,
    validate_https_endpoint,
)
from litestar_security.providers.oauth._transactions import OAuthTransaction, OAuthTransactionStart, SecretStr

__all__ = (
    "GitHubOAuthProvider",
    "InvalidProviderGrantError",
    "OAuth2Provider",
    "OAuthClientAuth",
    "OAuthClientSecretFactory",
    "OAuthEndpointConfig",
    "OAuthHTTPPolicy",
    "OAuthProvider",
    "OAuthProviderClient",
    "OAuthProviderError",
    "OAuthReauthenticationProvider",
    "OAuthResponseMode",
    "ProviderGrant",
    "ProviderIdentity",
    "ProviderTokenSet",
)

OAuthResponseMode: TypeAlias = Literal["query", "form_post"]
OAuthClientSecretFactory: TypeAlias = Callable[[], SecretStr]
OAuthHTTPPolicy = HTTPPolicy


_MAXIMUM_EXPIRES_SECONDS = 315_360_000
_MAXIMUM_UNIX_TIMESTAMP = 253_402_300_799
_SCOPE_SEPARATORS = frozenset({" ", ","})
_RESPONSE_MODES = frozenset({"query", "form_post"})
_MAXIMUM_JSON_DEPTH = 16
_SCOPE_ASCII_MINIMUM = 0x21
_SCOPE_ASCII_MAXIMUM = 0x7E
_HTTP_OK = 200
_HTTP_NO_CONTENT = 204
_BEARER_TOKEN_TYPE = "Bearer"  # noqa: S105
_GITHUB_ISSUER = "https://github.com"
_GITHUB_API = "https://api.github.com"
_GITHUB_TOKEN_ENDPOINT = "https://github.com/login/oauth/access_token"  # noqa: S105
_GITHUB_ACCEPT = "application/vnd.github+json"
_GITHUB_API_VERSION = "2022-11-28"
_GITHUB_REQUIRED_SCOPES = frozenset({"read:user", "user:email"})
_GITHUB_MAXIMUM_RETRY_AFTER = 86_400
_RESERVED_AUTHORIZATION_PARAMETERS = frozenset({
    "client_id",
    "code_challenge",
    "code_challenge_method",
    "nonce",
    "redirect_uri",
    "response_mode",
    "response_type",
    "scope",
    "state",
})


class OAuthClientAuth(str, Enum):
    """Supported OAuth token-endpoint client authentication methods."""

    CLIENT_SECRET_BASIC = "client_secret_basic"  # noqa: S105
    CLIENT_SECRET_POST = "client_secret_post"  # noqa: S105
    NONE = "none"


@dataclass(frozen=True, slots=True)
class OAuthEndpointConfig:
    """Normalized operator-controlled endpoints and provider client policy.

    ``response_scope_separator`` splits the ``scope`` member of token
    responses. RFC 6749 uses a space; GitHub uses a comma. ``client_secret``
    accepts either a static :class:`SecretStr` or a synchronous factory returning
    a fresh :class:`SecretStr` per token or revocation request (for example,
    short-lived ``ES256`` client assertions for Sign in with Apple).
    """

    name: str
    client_id: str
    client_secret: SecretStr | OAuthClientSecretFactory | None
    client_auth: OAuthClientAuth
    authorization_endpoint: str
    token_endpoint: str
    revocation_endpoint: str | None
    allowed_scopes: frozenset[str]
    required_scopes: frozenset[str]
    extra_authorization_parameters: Mapping[str, str] = field(default_factory=dict[str, str])
    response_scope_separator: Literal[" ", ","] = " "
    response_mode: OAuthResponseMode = "query"
    use_pkce: bool = True

    def __post_init__(self) -> None:
        """Validate provider identity, fixed endpoints, scopes, PKCE, and client auth."""
        if not strict_text(self.name) or not strict_text(self.client_id):
            raise_config("OAuth provider name and client ID must not be blank")
        self._validate_client_auth_and_mode()
        self._validate_endpoint(self.authorization_endpoint)
        self._validate_endpoint(self.token_endpoint)
        if self.revocation_endpoint is not None:
            self._validate_endpoint(self.revocation_endpoint)
        self._validate_scopes_and_parameters()

    def _validate_client_auth_and_mode(self) -> None:
        if self.client_auth.__class__ is not OAuthClientAuth:
            raise_config("OAuth client authentication method is invalid")
        secret_value = cast("object", self.client_secret)
        has_secret = secret_value is not None and (
            secret_value.__class__ is SecretStr or (callable(secret_value) and not iscoroutinefunction(secret_value))
        )
        if (self.client_auth is OAuthClientAuth.NONE and self.client_secret is not None) or (
            self.client_auth is not OAuthClientAuth.NONE and not has_secret
        ):
            raise_config("OAuth client secret does not match the authentication method")
        if self.response_mode not in _RESPONSE_MODES:
            raise_config("OAuth response mode must be 'query' or 'form_post'")
        if self.use_pkce.__class__ is not bool:
            raise_config("OAuth PKCE flag must be a boolean")
        if not self.use_pkce and self.client_auth is OAuthClientAuth.NONE:
            raise_config("OAuth public clients require PKCE")

    def _validate_scopes_and_parameters(self) -> None:
        if (
            self.allowed_scopes.__class__ is not frozenset
            or not self.allowed_scopes
            or any(not _valid_scope(scope) for scope in self.allowed_scopes)
            or self.required_scopes.__class__ is not frozenset
            or any(not _valid_scope(scope) for scope in self.required_scopes)
            or not self.required_scopes.issubset(self.allowed_scopes)
        ):
            raise_config("OAuth provider scopes must be immutable, valid, and allowlisted")
        if self.response_scope_separator not in _SCOPE_SEPARATORS:
            raise_config("OAuth response scope separator must be a space or a comma")
        parameters = cast("object", self.extra_authorization_parameters)
        if not isinstance(parameters, Mapping):
            raise_config("OAuth authorization parameters must be a mapping")
        normalized_parameters: dict[str, str] = {}
        for key, value in self.extra_authorization_parameters.items():
            if (
                not strict_text(key)
                or not strict_text(value)
                or key in _RESERVED_AUTHORIZATION_PARAMETERS
                or key in normalized_parameters
            ):
                raise_config("OAuth authorization parameters cannot override protocol bindings")
            normalized_parameters[key] = value
        object.__setattr__(self, "extra_authorization_parameters", FrozenDict(normalized_parameters))

    @staticmethod
    def _validate_endpoint(value: str) -> None:
        validate_https_endpoint(value, message="OAuth endpoints must be exact HTTPS URLs")


@dataclass(frozen=True, slots=True)
class ProviderTokenSet:
    """Validated provider credentials kept out of normal representations."""

    access_token: SecretStr = field(repr=False)
    token_type: str
    scopes: frozenset[str]
    expires_at: datetime | None
    refresh_token: SecretStr | None = field(default=None, repr=False)
    id_token: SecretStr | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        """Require bearer credentials, immutable scopes, and an aware or absent expiry."""
        if (
            self.access_token.__class__ is not SecretStr
            or self.token_type != _BEARER_TOKEN_TYPE
            or self.scopes.__class__ is not frozenset
            or any(not _valid_scope(scope) for scope in self.scopes)
            or (self.expires_at is not None and not is_aware_datetime(self.expires_at))
            or (self.refresh_token is not None and self.refresh_token.__class__ is not SecretStr)
            or (self.id_token is not None and self.id_token.__class__ is not SecretStr)
        ):
            message = "Provider token set is invalid"
            raise ValueError(message)


@dataclass(frozen=True, slots=True)
class ProviderGrant:
    """Secret-free provider scope grant projection."""

    scopes: frozenset[str]
    expires_at: datetime | None

    def __post_init__(self) -> None:
        """Require immutable valid scopes and an aware or absent expiry."""
        if (
            self.scopes.__class__ is not frozenset
            or any(not _valid_scope(scope) for scope in self.scopes)
            or (self.expires_at is not None and not is_aware_datetime(self.expires_at))
        ):
            message = "Provider grant is invalid"
            raise ValueError(message)


@dataclass(frozen=True, slots=True)
class ProviderIdentity:
    """Verified immutable provider identity."""

    provider: str
    issuer: str
    subject: str
    display_name: str | None
    email: str | None
    email_verified: bool
    raw_claims: Mapping[str, object] = field(repr=False)
    acr: str | None = None
    amr: tuple[str, ...] = ()
    authenticated_at: datetime | None = None

    def __post_init__(self) -> None:
        """Require stable identity keys and freeze verified raw claims."""
        raw_claims = cast("object", self.raw_claims)
        if (
            not strict_text(self.provider)
            or not strict_text(self.issuer)
            or not strict_text(self.subject)
            or (self.display_name is not None and not strict_text(self.display_name))
            or (self.email is not None and not strict_text(self.email))
            or self.email_verified.__class__ is not bool
            or (self.acr is not None and not strict_text(self.acr))
            or self.amr.__class__ is not tuple
            or any(not strict_text(method) for method in self.amr)
            or len(self.amr) != len(set(self.amr))
            or (self.authenticated_at is not None and not is_aware_datetime(self.authenticated_at))
            or not isinstance(raw_claims, Mapping)
            or any(not strict_text(key) for key in self.raw_claims)
        ):
            message = "Provider identity is invalid"
            raise ValueError(message)
        object.__setattr__(self, "raw_claims", self._freeze_mapping(self.raw_claims))

    @classmethod
    def _freeze_mapping(cls, value: Mapping[str, object]) -> Mapping[str, object]:
        return FrozenDict({key: cls._freeze_value(item) for key, item in value.items()})

    @classmethod
    def _freeze_value(cls, value: object) -> object:
        if isinstance(value, Mapping):
            mapping = cast("Mapping[object, object]", value)
            if any(not strict_text(key) for key in mapping):
                message = "Provider identity is invalid"
                raise ValueError(message)
            return FrozenDict({cast("str", key): cls._freeze_value(item) for key, item in mapping.items()})
        if isinstance(value, (list, tuple)):
            items = cast("list[object] | tuple[object, ...]", value)
            return tuple(cls._freeze_value(item) for item in items)
        return value


@runtime_checkable
class OAuthProvider(Protocol):
    """Interactive OAuth provider lifecycle implemented by configured providers."""

    @property
    def name(self) -> str:
        """Return the stable provider slug."""
        ...  # pragma: no cover

    def build_authorization_url(self, start: OAuthTransactionStart) -> str:
        """Build the provider URL from one ephemeral transaction start.

        Args:
            start: The transaction plus its redacted raw browser values.

        Returns:
            The fixed provider authorization endpoint and bound query.
        """
        ...  # pragma: no cover

    async def exchange_code(
        self, *, code: SecretStr, transaction: OAuthTransaction, now: datetime | None = None
    ) -> ProviderTokenSet:
        """Exchange one callback code.

        Args:
            code: The provider callback code.
            transaction: The atomically consumed transaction.
            now: The authoritative response time.

        Returns:
            Validated provider tokens.
        """
        ...  # pragma: no cover

    async def resolve_identity(
        self, tokens: ProviderTokenSet, *, transaction: OAuthTransaction, now: datetime | None = None
    ) -> ProviderIdentity:
        """Resolve a verified identity from validated tokens.

        Args:
            tokens: Validated provider tokens.
            transaction: The consumed transaction binding this identity lookup.
            now: The authoritative verification time.

        Returns:
            The verified provider identity.
        """
        ...  # pragma: no cover

    async def refresh(
        self, refresh_token: SecretStr, *, current_scopes: frozenset[str] | None = None, now: datetime | None = None
    ) -> ProviderTokenSet:
        """Refresh provider credentials.

        Args:
            refresh_token: The protected stored refresh credential.
            current_scopes: Current grant used when the response omits scope.
            now: The authoritative response time.

        Returns:
            The rotated validated provider token set.
        """
        ...  # pragma: no cover

    async def revoke(self, token: SecretStr, *, token_type_hint: str | None) -> None:
        """Revoke a provider credential.

        Args:
            token: The credential to revoke.
            token_type_hint: The optional standardized token type hint.
        """
        ...  # pragma: no cover


@runtime_checkable
class OAuthReauthenticationProvider(OAuthProvider, Protocol):
    """Provider capable of forcing fresh, signed authentication evidence."""

    def build_reauthentication_url(self, start: OAuthTransactionStart, *, max_age: int) -> str:
        """Build an authorization URL that requires signed provider freshness.

        Args:
            start: The bound authorization transaction.
            max_age: Maximum accepted provider authentication age in seconds.

        Returns:
            The provider authorization URL with its freshness request.
        """
        ...  # pragma: no cover


class OAuthProviderError(RuntimeError):
    """Stable secret-free provider request failure."""

    def __init__(self, *, closed: bool = False, retry_after: int | None = None) -> None:
        """Initialize a closed-client or generic request failure."""
        self.retry_after = retry_after
        super().__init__("OAuth provider client is closed" if closed else "OAuth provider request failed")


class InvalidProviderGrantError(OAuthProviderError):
    """Indicate that refresh requires provider reauthorization."""


class OAuthProviderClient:
    """Lifecycle-owned fixed-endpoint OAuth HTTP client."""

    __slots__ = ("_http", "config", "policy")

    def __init__(
        self,
        config: OAuthEndpointConfig,
        *,
        policy: HTTPPolicy | None = None,
        transport: HTTPTransportInput | None = None,
        resolver: AddressResolver | None = None,
        http_backend: HTTPBackend | None = None,
    ) -> None:
        """Create one bounded async client.

        Args:
            config: Normalized static provider configuration.
            policy: Explicit resource limits.
            transport: Optional test or application transport.
            resolver: Optional asynchronous endpoint address resolver.
            http_backend: Optional HTTP client backend selector.
        """
        if config.__class__ is not OAuthEndpointConfig:
            raise_config("OAuth endpoint configuration is invalid")
        self.config = config
        self._http = _PinnedHTTPClient(policy=policy, transport=transport, resolver=resolver, http_backend=http_backend)
        self.policy = self._http.policy

    @property
    def name(self) -> str:
        """Return the configured provider name."""
        return self.config.name

    @property
    def closed(self) -> bool:
        """Return whether the owned HTTP client has closed."""
        return self._http.closed

    def build_authorization_url(self, start: OAuthTransactionStart) -> str:
        """Build an Authorization Code plus S256 URL.

        Args:
            start: The ephemeral transaction start.

        Returns:
            The fixed authorization endpoint and encoded transaction bindings.

        Raises:
            OAuthProviderError: If the client is closed or the transaction does
                not match the provider configuration.
        """
        self._require_open()
        transaction = start.transaction
        if (
            transaction.provider != self.name
            or not transaction.requested_scopes.issubset(self.config.allowed_scopes)
            or not self.config.required_scopes.issubset(transaction.requested_scopes)
        ):
            raise_provider()
        query: dict[str, str] = {
            "client_id": self.config.client_id,
            "redirect_uri": transaction.redirect_uri,
            "response_type": "code",
            "scope": " ".join(sorted(transaction.requested_scopes)),
            "state": start.state.get_secret_value(),
            **self.config.extra_authorization_parameters,
        }
        if self.config.use_pkce:
            query["code_challenge"] = start.pkce_challenge
            query["code_challenge_method"] = "S256"
        if self.config.response_mode == "form_post":
            query["response_mode"] = "form_post"
        if start.nonce is not None:
            query["nonce"] = start.nonce.get_secret_value()
        return f"{self.config.authorization_endpoint}?{urlencode(query, quote_via=quote)}"

    async def exchange_code(
        self, *, code: SecretStr, transaction: OAuthTransaction, now: datetime | None = None
    ) -> ProviderTokenSet:
        """Exchange one code using the exact redirect URI and configured PKCE policy.

        Args:
            code: The callback authorization code.
            transaction: The atomically consumed transaction.
            now: The authoritative response time.

        Returns:
            Validated provider tokens.

        Raises:
            OAuthProviderError: If the request or response fails validation.
        """
        self._require_open()
        if code.__class__ is not SecretStr or transaction.provider != self.name:
            raise_provider()
        data = {
            "code": code.get_secret_value(),
            "grant_type": "authorization_code",
            "redirect_uri": transaction.redirect_uri,
        }
        if self.config.use_pkce:
            data["code_verifier"] = transaction.pkce_verifier.get_secret_value()
        return await self._token_request(data, fallback_scopes=transaction.requested_scopes, now=_response_time(now))

    async def exchange_authorization_code(
        self,
        *,
        code: SecretStr,
        client_id: str | None = None,
        client_secret: SecretStr | None = None,
        scopes: frozenset[str] = frozenset(),
        now: datetime | None = None,
    ) -> ProviderTokenSet:
        """Exchange one native authorization code without a browser redirect URI.

        Args:
            code: The short-lived authorization code issued to a native client.
            client_id: Optional client identifier override (such as an iOS Bundle ID).
            client_secret: Optional pre-minted client secret matching ``client_id``.
            scopes: Fallback scopes when the provider omits ``scope`` in its response.
            now: The authoritative response time.

        Returns:
            Validated provider tokens.

        Raises:
            OAuthProviderError: If any input, client credential, or token response is invalid.
        """
        self._require_open()
        if (
            code.__class__ is not SecretStr
            or (client_id is not None and not strict_text(client_id))
            or (client_secret is not None and client_secret.__class__ is not SecretStr)
            or scopes.__class__ is not frozenset
            or any(not _valid_scope(scope) for scope in scopes)
        ):
            raise_provider()
        data = {"code": code.get_secret_value(), "grant_type": "authorization_code"}
        return await self._token_request(
            data, fallback_scopes=scopes, now=_response_time(now), client_id=client_id, client_secret=client_secret
        )

    async def refresh(
        self, refresh_token: SecretStr, *, current_scopes: frozenset[str] | None = None, now: datetime | None = None
    ) -> ProviderTokenSet:
        """Refresh provider credentials through the fixed token endpoint.

        Args:
            refresh_token: The protected stored refresh credential.
            current_scopes: Current grant used when the response omits scope.
            now: The authoritative response time.

        Returns:
            Validated rotated tokens.

        Raises:
            OAuthProviderError: If the request or response fails validation.
        """
        self._require_open()
        if refresh_token.__class__ is not SecretStr:
            raise_provider()
        return await self._token_request(
            {"grant_type": "refresh_token", "refresh_token": refresh_token.get_secret_value()},
            fallback_scopes=current_scopes if current_scopes is not None else self.config.required_scopes,
            fallback_refresh_token=refresh_token,
            now=_response_time(now),
        )

    async def revoke(self, token: SecretStr, *, token_type_hint: str | None) -> None:
        """Revoke a provider credential at the configured fixed endpoint.

        Args:
            token: The access or refresh credential.
            token_type_hint: Optional RFC 7009 token type hint.

        Raises:
            OAuthProviderError: If revocation is unsupported or fails.
        """
        self._require_open()
        if (
            self.config.revocation_endpoint is None
            or token.__class__ is not SecretStr
            or (token_type_hint is not None and token_type_hint not in {"access_token", "refresh_token"})
        ):
            raise_provider()
        data = {"token": token.get_secret_value()}
        if token_type_hint is not None:
            data["token_type_hint"] = token_type_hint
        try:
            auth_headers, request_data = self._client_auth(data)
            outcome = await self.exchange_pinned(
                "POST",
                self.config.revocation_endpoint,
                headers={"Accept": "application/json", **auth_headers},
                data=request_data,
            )
            if outcome.status_code != _HTTP_OK:
                raise_provider()
        except OAuthProviderError:
            raise
        except Exception:  # noqa: BLE001
            raise OAuthProviderError from None

    async def exchange_pinned(
        self,
        method: str,
        endpoint: str,
        *,
        headers: Mapping[str, str] | None = None,
        data: Mapping[str, str] | None = None,
        json_body: object | None = None,
    ) -> HTTPOutcome:
        """Execute one bounded request against a DNS-pinned public endpoint."""
        self._require_open()
        try:
            return await self._http.exchange(method, endpoint, headers=headers, data=data, json_body=json_body)
        except HTTPTransportError as exc:
            if exc.reason == "closed":
                raise OAuthProviderError(closed=True) from None
            raise OAuthProviderError from None

    def _bind_default_transport(self, transport: HTTPTransport) -> None:
        self._http.bind_default_transport(transport)

    async def aopen(self) -> None:
        """Re-open the owned client after ``aclose()``."""
        await self._http.aopen()

    async def aclose(self) -> None:
        """Close the owned client idempotently."""
        await self._http.aclose()

    async def __aenter__(self) -> Self:
        """Enter the owned-client context."""
        self._require_open()
        return self

    async def __aexit__(self, *_exc: object) -> None:
        """Close the owned client on context exit."""
        await self.aclose()

    async def _token_request(
        self,
        data: dict[str, str],
        *,
        fallback_scopes: frozenset[str],
        fallback_refresh_token: SecretStr | None = None,
        now: datetime,
        client_id: str | None = None,
        client_secret: SecretStr | None = None,
    ) -> ProviderTokenSet:
        try:
            auth_headers, request_data = self._client_auth(data, client_id=client_id, client_secret=client_secret)
            outcome = await self.exchange_pinned(
                "POST",
                self.config.token_endpoint,
                headers={"Accept": "application/json, application/x-www-form-urlencoded", **auth_headers},
                data=request_data,
            )
            if outcome.status_code != _HTTP_OK:
                if self._is_invalid_grant_response(outcome.headers.get("content-type", ""), outcome.body):
                    raise InvalidProviderGrantError  # noqa: TRY301
                raise_provider()
            document = self._parse_token_document(outcome.headers.get("content-type", ""), outcome.body)
            return self._token_set(
                document, fallback_scopes=fallback_scopes, fallback_refresh_token=fallback_refresh_token, now=now
            )
        except OAuthProviderError:
            raise
        except Exception:  # noqa: BLE001
            raise OAuthProviderError from None

    def _client_auth(
        self, data: dict[str, str], *, client_id: str | None = None, client_secret: SecretStr | None = None
    ) -> tuple[dict[str, str], dict[str, str]]:
        request_data = dict(data)
        effective_client_id = self.config.client_id if client_id is None else client_id
        if self.config.client_auth is OAuthClientAuth.CLIENT_SECRET_BASIC:
            secret = self._resolve_client_secret(client_secret)
            return (
                {"Authorization": basic_auth_header(effective_client_id, secret.get_secret_value(), form_encode=True)},
                request_data,
            )
        request_data["client_id"] = effective_client_id
        if self.config.client_auth is OAuthClientAuth.CLIENT_SECRET_POST:
            secret = self._resolve_client_secret(client_secret)
            request_data["client_secret"] = secret.get_secret_value()
        return {}, request_data

    def _resolve_client_secret(self, override: SecretStr | None = None) -> SecretStr:
        if override is not None:
            return override
        configured = self.config.client_secret
        if callable(configured):
            resolved = configured()
            if resolved.__class__ is not SecretStr:
                raise_provider()
            return resolved
        return cast("SecretStr", configured)

    def _require_open(self) -> None:
        if self._http.closed:
            raise OAuthProviderError(closed=True)

    @staticmethod
    def _parse_token_document(content_type: str, body: bytes) -> dict[str, object]:
        media_type = content_type.partition(";")[0].strip().lower()
        if media_type == "application/json":
            document = json.loads(body, object_pairs_hook=unique_object, parse_constant=reject_non_finite)
            validate_depth(document, maximum=_MAXIMUM_JSON_DEPTH)
            if not isinstance(document, dict):
                raise ValueError
            return cast("dict[str, object]", document)
        if media_type == "application/x-www-form-urlencoded":
            text = body.decode("utf-8")
            pairs = parse_qsl(text, keep_blank_values=True, strict_parsing=True)
            values: dict[str, object] = {}
            for key, value in pairs:
                if key in values:
                    raise ValueError
                values[key] = value
            return values
        return raise_provider()

    @classmethod
    def _is_invalid_grant_response(cls, content_type: str, body: bytes) -> bool:
        try:
            document = cls._parse_token_document(content_type, body)
        except Exception:  # noqa: BLE001
            return False
        return document.get("error") == "invalid_grant"

    def _token_set(
        self,
        document: Mapping[str, object],
        *,
        fallback_scopes: frozenset[str],
        fallback_refresh_token: SecretStr | None = None,
        now: datetime,
    ) -> ProviderTokenSet:
        access_token = self._required_text(document, "access_token")
        token_type = self._required_text(document, "token_type")
        if token_type.lower() != _BEARER_TOKEN_TYPE.lower():
            raise_provider()
        expires_at = (
            now + timedelta(seconds=self._expires_seconds(document["expires_in"])) if "expires_in" in document else None
        )
        scopes = self._response_scopes(
            document.get("scope"), separator=self.config.response_scope_separator, fallback=fallback_scopes
        )
        if not self.config.required_scopes.issubset(scopes) or not scopes.issubset(self.config.allowed_scopes):
            raise_provider()
        refresh_token = self._optional_secret(document, "refresh_token") or fallback_refresh_token
        id_token = self._optional_secret(document, "id_token")
        return ProviderTokenSet(
            access_token=SecretStr(access_token),
            token_type=_BEARER_TOKEN_TYPE,
            scopes=scopes,
            expires_at=expires_at,
            refresh_token=refresh_token,
            id_token=id_token,
        )

    @staticmethod
    def _required_text(document: Mapping[str, object], key: str) -> str:
        value = document.get(key)
        if not strict_text(value):
            raise_provider()
        return value

    @staticmethod
    def _optional_secret(document: Mapping[str, object], key: str) -> SecretStr | None:
        value = document.get(key)
        if value is None:
            return None
        if not strict_text(value):
            raise_provider()
        return SecretStr(value)

    @staticmethod
    def _expires_seconds(value: object) -> int:
        if exact_str(value) and value.isascii() and value.isdigit():
            value = int(value)
        if not isinstance(value, int) or isinstance(value, bool) or not 1 <= value <= _MAXIMUM_EXPIRES_SECONDS:
            raise_provider()
        return value

    @staticmethod
    def _response_scopes(value: object, *, separator: str, fallback: frozenset[str]) -> frozenset[str]:
        if value is None:
            return fallback
        if not strict_text(value):
            raise_provider()
        parts = value.split(separator)
        if any(not _valid_scope(part) for part in parts) or len(parts) != len(set(parts)):
            raise_provider()
        return frozenset(parts)


class OAuth2Provider:
    """Base class for interactive OAuth 2.0 providers sharing standard token flows.

    Subclasses typically override only :meth:`fetch_identity` to resolve a
    :class:`ProviderIdentity` from the validated access token.
    """

    __slots__ = ("expected_issuer", "oauth")

    def __init__(
        self,
        config: OAuthEndpointConfig,
        *,
        expected_issuer: str | None = None,
        policy: OAuthHTTPPolicy | None = None,
        transport: HTTPTransportInput | None = None,
        resolver: AddressResolver | None = None,
        http_backend: HTTPBackend | None = None,
    ) -> None:
        """Initialize an OAuth 2.0 provider over one fixed-endpoint HTTP client.

        Args:
            config: Normalized static provider configuration.
            expected_issuer: Optional fixed issuer required on consumed transactions.
            policy: Bounded shared HTTP policy.
            transport: Optional application or test transport.
            resolver: Optional asynchronous endpoint address resolver.
            http_backend: Optional HTTP client backend selector.
        """
        if expected_issuer is not None and not strict_text(expected_issuer):
            raise_config("OAuth expected issuer must not be blank")
        self.oauth = OAuthProviderClient(
            config, policy=policy, transport=transport, resolver=resolver, http_backend=http_backend
        )
        self.expected_issuer = expected_issuer

    @property
    def name(self) -> str:
        """Return the configured provider name."""
        return self.oauth.name

    def build_authorization_url(self, start: OAuthTransactionStart) -> str:
        """Build the provider authorization URL from a transaction start.

        Args:
            start: The bound transaction start values.

        Returns:
            The fixed provider authorization URL.
        """
        return self.oauth.build_authorization_url(start)

    async def exchange_code(
        self, *, code: SecretStr, transaction: OAuthTransaction, now: datetime | None = None
    ) -> ProviderTokenSet:
        """Exchange one authorization code for validated provider tokens.

        Args:
            code: The callback authorization code.
            transaction: The consumed transaction.
            now: The authoritative response time.

        Returns:
            The validated provider token set.
        """
        return await self.oauth.exchange_code(code=code, transaction=transaction, now=now)

    async def resolve_identity(
        self, tokens: ProviderTokenSet, *, transaction: OAuthTransaction, now: datetime | None = None
    ) -> ProviderIdentity:
        """Validate callback bindings and delegate identity resolution to ``fetch_identity``.

        Args:
            tokens: The validated provider token set.
            transaction: The consumed transaction.
            now: The authoritative identity resolution time.

        Returns:
            The verified provider identity.

        Raises:
            OAuthProviderError: If the time, tokens, transaction, issuer, or scopes are invalid.
        """
        _response_time(now)
        if (
            tokens.__class__ is not ProviderTokenSet
            or transaction.__class__ is not OAuthTransaction
            or transaction.provider != self.name
            or (self.expected_issuer is not None and transaction.expected_issuer != self.expected_issuer)
            or not self.oauth.config.required_scopes.issubset(tokens.scopes)
        ):
            raise_provider()
        return await self.fetch_identity(self.oauth, tokens)

    async def fetch_identity(self, http: OAuthProviderClient, tokens: ProviderTokenSet) -> ProviderIdentity:
        """Fetch and normalize the provider identity for validated tokens.

        Args:
            http: The provider's pinned HTTP client.
            tokens: The validated provider token set.

        Returns:
            The verified provider identity.

        Raises:
            NotImplementedError: When a subclass does not override this method.
        """
        del http, tokens
        message = f"{type(self).__name__} must implement fetch_identity"
        raise NotImplementedError(message)

    async def refresh(
        self, refresh_token: SecretStr, *, current_scopes: frozenset[str] | None = None, now: datetime | None = None
    ) -> ProviderTokenSet:
        """Refresh provider credentials.

        Args:
            refresh_token: The protected provider refresh credential.
            current_scopes: Current grant used when the response omits scope.
            now: The authoritative response time.

        Returns:
            The rotated provider token set.
        """
        return await self.oauth.refresh(refresh_token, current_scopes=current_scopes, now=now)

    async def revoke(self, token: SecretStr, *, token_type_hint: str | None) -> None:
        """Revoke a provider credential at the configured revocation endpoint.

        Args:
            token: The credential to revoke.
            token_type_hint: Optional RFC 7009 token type hint.
        """
        await self.oauth.revoke(token, token_type_hint=token_type_hint)

    def _bind_default_transport(self, transport: HTTPTransport) -> None:
        self.oauth._bind_default_transport(transport)  # noqa: SLF001

    async def aclose(self) -> None:
        """Close the owned provider HTTP client."""
        await self.oauth.aclose()


class GitHubOAuthProvider(OAuth2Provider):
    """GitHub OAuth specialization using current profile and verified-email APIs."""

    __slots__ = ()

    def __init__(
        self,
        *,
        client_id: str,
        client_secret: SecretStr,
        scopes: frozenset[str] = _GITHUB_REQUIRED_SCOPES,
        policy: OAuthHTTPPolicy | None = None,
        transport: HTTPTransportInput | None = None,
        resolver: AddressResolver | None = None,
        http_backend: HTTPBackend | None = None,
    ) -> None:
        """Create a GitHub provider with fixed authorization and API endpoints.

        Args:
            client_id: Registered GitHub OAuth application identifier.
            client_secret: Protected GitHub OAuth application secret.
            scopes: Allowlisted request scopes.
            policy: Bounded shared HTTP policy.
            transport: Optional application or test transport.
            resolver: Optional asynchronous endpoint address resolver.
            http_backend: Optional HTTP client backend selector.
        """
        super().__init__(
            OAuthEndpointConfig(
                name="github",
                client_id=client_id,
                client_secret=client_secret,
                client_auth=OAuthClientAuth.CLIENT_SECRET_BASIC,
                authorization_endpoint="https://github.com/login/oauth/authorize",
                token_endpoint=_GITHUB_TOKEN_ENDPOINT,
                revocation_endpoint=None,
                allowed_scopes=frozenset(scopes),
                required_scopes=_GITHUB_REQUIRED_SCOPES,
                response_scope_separator=",",
            ),
            expected_issuer=_GITHUB_ISSUER,
            policy=policy,
            transport=transport,
            resolver=resolver,
            http_backend=http_backend,
        )

    async def fetch_identity(self, http: OAuthProviderClient, tokens: ProviderTokenSet) -> ProviderIdentity:
        """Re-fetch GitHub profile and verified email for this login.

        Args:
            http: The pinned GitHub OAuth HTTP client.
            tokens: The validated GitHub token set.

        Returns:
            Identity keyed only by GitHub's stable numeric user ID.

        Raises:
            OAuthProviderError: If the GitHub API responses are invalid.
        """
        profile, emails = await asyncio.gather(
            self._api_json(http, "/user", tokens.access_token),
            self._api_json(http, "/user/emails", tokens.access_token),
        )
        if not isinstance(profile, Mapping) or not isinstance(emails, list):
            raise_provider()
        profile_document = cast("Mapping[str, object]", profile)
        user_id = profile_document.get("id")
        login = profile_document.get("login")
        name = profile_document.get("name")
        if (
            not isinstance(user_id, int)
            or isinstance(user_id, bool)
            or user_id < 1
            or not strict_text(login)
            or (name is not None and not strict_text(name))
        ):
            raise_provider()
        email = self._github_verified_email(cast("list[object]", emails))
        raw_claims = dict(profile_document)
        raw_claims["verified_email"] = email
        return ProviderIdentity(
            provider=self.name,
            issuer=_GITHUB_ISSUER,
            subject=str(user_id),
            display_name=name if name is not None else login,
            email=email,
            email_verified=email is not None,
            raw_claims=raw_claims,
        )

    async def revoke(self, token: SecretStr, *, token_type_hint: str | None) -> None:
        """Delete one GitHub OAuth application token grant.

        Args:
            token: The access token to delete.
            token_type_hint: Must be ``access_token`` when supplied.

        Raises:
            OAuthProviderError: If deletion fails.
        """
        if self.oauth.closed:
            raise OAuthProviderError(closed=True)
        if token.__class__ is not SecretStr or token_type_hint not in {None, "access_token"}:
            raise_provider()
        secret = cast("SecretStr", self.oauth.config.client_secret)
        try:
            outcome = await self.oauth.exchange_pinned(
                "DELETE",
                f"{_GITHUB_API}/applications/{quote(self.oauth.config.client_id, safe='')}/token",
                headers={
                    **self._github_headers(),
                    "Authorization": basic_auth_header(
                        self.oauth.config.client_id, secret.get_secret_value(), form_encode=False
                    ),
                },
                json_body={"access_token": token.get_secret_value()},
            )
            if outcome.status_code != _HTTP_NO_CONTENT:
                self._raise_github_response(outcome)
        except OAuthProviderError:
            raise
        except Exception:  # noqa: BLE001
            raise OAuthProviderError from None

    async def _api_json(self, http: OAuthProviderClient, path: str, token: SecretStr) -> object:
        try:
            outcome = await http.exchange_pinned(
                "GET",
                f"{_GITHUB_API}{path}",
                headers={**self._github_headers(), "Authorization": f"Bearer {token.get_secret_value()}"},
            )
            if outcome.status_code != _HTTP_OK:
                self._raise_github_response(outcome)
            if outcome.headers.get("content-type", "").partition(";")[0].strip().lower() != "application/json":
                raise_provider()
            value = json.loads(outcome.body, object_pairs_hook=unique_object, parse_constant=reject_non_finite)
            validate_depth(value, maximum=_MAXIMUM_JSON_DEPTH)
        except OAuthProviderError:
            raise
        except Exception:  # noqa: BLE001
            raise OAuthProviderError from None
        return value

    @classmethod
    def _github_verified_email(cls, values: list[object]) -> str | None:
        verified: list[tuple[bool, str]] = []
        for value in values:
            if not isinstance(value, Mapping):
                raise_provider()
            record = cast("Mapping[str, object]", value)
            email = record.get("email")
            is_verified = record.get("verified")
            is_primary = record.get("primary")
            if not strict_text(email):
                raise_provider()
            verified_value = cls._exact_bool(is_verified)
            primary_value = cls._exact_bool(is_primary)
            if verified_value:
                verified.append((primary_value, email))
        if not verified:
            return None
        verified.sort(key=lambda candidate: not candidate[0])
        return verified[0][1]

    @staticmethod
    def _exact_bool(value: object) -> bool:
        if not exact_bool(value):
            raise_provider()
        return value

    @staticmethod
    def _github_headers() -> dict[str, str]:
        return {"Accept": _GITHUB_ACCEPT, "Accept-Encoding": "identity", "X-GitHub-Api-Version": _GITHUB_API_VERSION}

    @staticmethod
    def _raise_github_response(outcome: HTTPOutcome) -> NoReturn:
        retry_after: int | None = None
        if outcome.status_code in {HTTP_403_FORBIDDEN, HTTP_429_TOO_MANY_REQUESTS}:
            retry_after = parse_retry_after(outcome.headers, maximum_seconds=_GITHUB_MAXIMUM_RETRY_AFTER)
        raise OAuthProviderError(retry_after=retry_after)


def _response_time(value: datetime | None) -> datetime:
    now = value or datetime.now(timezone.utc)
    if not is_aware_datetime(now):
        raise_provider()
    return now


def _valid_scope(value: object) -> bool:
    return strict_text(value) and all(
        _SCOPE_ASCII_MINIMUM <= ord(character) <= _SCOPE_ASCII_MAXIMUM and character not in {'"', "\\"}
        for character in value
    )


def raise_provider() -> NoReturn:
    raise OAuthProviderError


def validate_authorized_party(value: object, *, audiences: frozenset[str], accepted: frozenset[str]) -> None:
    if (len(audiences) > 1 and (not isinstance(value, str) or value not in accepted)) or (
        value is not None and (not isinstance(value, str) or value not in accepted)
    ):
        raise_provider()


def validate_nonce(value: object, expected: str | SecretStr) -> None:
    if not strict_trimmed_text(value):
        raise_provider()
    expected_text = expected.get_secret_value() if isinstance(expected, SecretStr) else expected
    if not strict_trimmed_text(expected_text):
        raise_provider()
    actual_digest = sha256(value.encode("utf-8")).digest()
    expected_digest = sha256(expected_text.encode("utf-8")).digest()
    if not compare_digest(actual_digest, expected_digest):
        raise_provider()


def parse_authentication_methods(value: object) -> tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, (list, tuple)):
        raise_provider()
    methods = cast("list[object] | tuple[object, ...]", value)
    if any(not strict_trimmed_text(method) or any(ch.isspace() for ch in method) for method in methods):
        raise_provider()
    normalized = cast("tuple[str, ...]", tuple(methods))
    if len(normalized) != len(set(normalized)):
        raise_provider()
    return normalized


def parse_authentication_time(value: object) -> datetime | None:
    if value is None:
        return None
    if not exact_int(value) or not 0 <= value <= _MAXIMUM_UNIX_TIMESTAMP:
        raise_provider()
    try:
        return datetime.fromtimestamp(value, timezone.utc)
    except (OverflowError, OSError, ValueError):
        raise_provider()

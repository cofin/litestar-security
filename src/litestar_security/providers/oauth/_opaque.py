"""OAuth 2.0 RFC 7662 token introspection and Google ``tokeninfo`` verifiers.

Both verifiers pin outbound DNS resolution on every request, disable redirects
and proxy environment variables, bound JSON response bodies, and run optional
OIDC ``userinfo_endpoint`` enrichment only after audience and expiry checks
succeed.
"""

from collections.abc import AsyncGenerator, Mapping
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from inspect import iscoroutinefunction
from time import perf_counter
from typing import Literal, cast

import httpx2
from litestar.status_codes import (
    HTTP_200_OK,
    HTTP_400_BAD_REQUEST,
    HTTP_401_UNAUTHORIZED,
    HTTP_403_FORBIDDEN,
    HTTP_429_TOO_MANY_REQUESTS,
    HTTP_500_INTERNAL_SERVER_ERROR,
)
from typing_extensions import Self

from litestar_security.authentication import (
    Authenticated,
    AuthenticationOutcome,
    InvalidCredentials,
    VerificationUnavailable,
)
from litestar_security.context import AuthenticationEvidence
from litestar_security.providers._internal import (
    AddressResolver,
    BoundedBodyError,
    EndpointPinError,
    JSONValue,
    oauth_basic_auth,
    parse_retry_after,
    pin_endpoint,
    raise_config,
    read_bounded_json_object,
    resolve_addresses,
    safe_observe,
    validate_https_endpoint,
    validate_metrics,
)
from litestar_security.providers.jwt import (
    OpaqueTokenClaims,
    OpaqueTokenValidationConfig,
    is_valid_opaque_token,
    normalize_opaque_claims,
)
from litestar_security.providers.jwt._internal import is_strict_identifier, strict_identifier
from litestar_security.providers.oauth._provider import OAuthClientAuth, OAuthClientSecretFactory, OAuthHTTPPolicy
from litestar_security.providers.oauth._transactions import SecretStr
from litestar_security.workers import SecurityMetrics

__all__ = (
    "GOOGLE_ISSUER",
    "GOOGLE_TOKENINFO_ENDPOINT",
    "GOOGLE_USERINFO_ENDPOINT",
    "GoogleTokenInfoVerifier",
    "OAuthIntrospectionVerifier",
)


GOOGLE_ISSUER = "https://accounts.google.com"
GOOGLE_TOKENINFO_ENDPOINT = "https://oauth2.googleapis.com/tokeninfo"
GOOGLE_USERINFO_ENDPOINT = "https://openidconnect.googleapis.com/v1/userinfo"

_INVALID = InvalidCredentials()
_UNAVAILABLE = VerificationUnavailable()
_DEFAULT_MAXIMUM_TOKEN_BYTES = 16_384
_MAXIMUM_JSON_DEPTH = 32
_OPAQUE_METHODS = frozenset({"opaque-token"})
_OPAQUE_TRAITS = frozenset({"federated"})
_VALID_TOKEN_TYPE_HINTS = frozenset({"access_token", "refresh_token"})
_MAX_TIMESTAMP_SECONDS = 253_402_300_799


class OAuthIntrospectionVerifier:
    """Verify opaque OAuth 2.0 bearer tokens against an RFC 7662 introspection endpoint."""

    __slots__ = (
        "_bearer_token",
        "_client_auth",
        "_client_id",
        "_client_secret",
        "_config",
        "_http",
        "_introspection_endpoint",
        "_metrics",
        "_token_type_hint",
        "_userinfo_endpoint",
    )

    def __init__(  # noqa: PLR0913 - explicit trust, client auth, and SSRF transport seams
        self,
        config: OpaqueTokenValidationConfig,
        *,
        introspection_endpoint: str,
        client_id: str | None = None,
        client_secret: SecretStr | OAuthClientSecretFactory | None = None,
        client_auth: OAuthClientAuth = OAuthClientAuth.CLIENT_SECRET_BASIC,
        bearer_token: SecretStr | OAuthClientSecretFactory | None = None,
        token_type_hint: Literal["access_token", "refresh_token"] | None = "access_token",  # noqa: S107 - RFC 7009 hint
        userinfo_endpoint: str | None = None,
        http_policy: OAuthHTTPPolicy | None = None,
        allow_private_hosts: bool = False,
        allow_loopback_http: bool = False,
        transport: httpx2.AsyncBaseTransport | None = None,
        resolver: AddressResolver | None = None,
        metrics: SecurityMetrics | None = None,
    ) -> None:
        """Create a bounded RFC 7662 introspection verifier.

        Args:
            config: Pinned issuer, audience/client, expiry, and scope policy.
            introspection_endpoint: Exact HTTPS (or opted-in loopback HTTP) introspection URL.
            client_id: OAuth client identifier used for Basic or POST introspection auth.
            client_secret: Protected secret or synchronous factory paired with ``client_id``.
            client_auth: Client authentication mode (``CLIENT_SECRET_BASIC`` or ``CLIENT_SECRET_POST``).
            bearer_token: Separate RFC 7662 resource-server bearer credential, mutually exclusive
                with ``client_id`` and ``client_secret``.
            token_type_hint: Optional RFC 7009 hint sent alongside ``token``.
            userinfo_endpoint: Optional OIDC userinfo endpoint queried only after introspection
                confirms ``active``, audience/client, expiry, and scopes.
            http_policy: Bounded timeout, connection, and response-byte policy.
            allow_private_hosts: Allow private/internal network addresses for internal IdPs.
            allow_loopback_http: Allow plain HTTP strictly to ``127.0.0.1``, ``::1``, or ``localhost``.
            transport: Optional application or test ``httpx2`` transport.
            resolver: Optional async DNS resolver for outbound pinning.
            metrics: Optional :class:`~litestar_security.workers.SecurityMetrics` sink.
        """
        if not isinstance(cast("object", config), OpaqueTokenValidationConfig):
            raise_config("OAuth introspection verifier config must be an OpaqueTokenValidationConfig")
        normalized_endpoint = validate_https_endpoint(
            introspection_endpoint,
            allow_loopback_http=allow_loopback_http,
            message="OAuth introspection endpoint must be an exact HTTPS URL",
        )
        normalized_userinfo = (
            None
            if userinfo_endpoint is None
            else validate_https_endpoint(
                userinfo_endpoint,
                allow_loopback_http=allow_loopback_http,
                message="OAuth userinfo endpoint must be an exact HTTPS URL",
            )
        )
        if token_type_hint is not None and token_type_hint not in _VALID_TOKEN_TYPE_HINTS:
            raise_config("OAuth introspection token_type_hint must be 'access_token', 'refresh_token', or None")
        validated_client_id = self._validate_auth_configuration(
            client_id=client_id, client_secret=client_secret, client_auth=client_auth, bearer_token=bearer_token
        )
        self._config = config
        self._introspection_endpoint = normalized_endpoint
        self._userinfo_endpoint = normalized_userinfo
        self._client_id = validated_client_id
        self._client_secret = client_secret
        self._client_auth = client_auth
        self._bearer_token = bearer_token
        self._token_type_hint = token_type_hint
        self._metrics = validate_metrics(metrics, message="OAuth introspection metrics must implement SecurityMetrics")
        self._http = _OpaqueHTTPClient(
            policy=http_policy,
            allow_private_hosts=allow_private_hosts,
            allow_loopback_http=allow_loopback_http,
            transport=transport,
            resolver=resolver,
        )

    @property
    def config(self) -> OpaqueTokenValidationConfig:
        """Return the verifier's pinned opaque-token validation profile."""
        return self._config

    @property
    def closed(self) -> bool:
        """Return whether the owned HTTP client has been closed."""
        return self._http.closed

    async def verify(  # noqa: PLR0911 - explicit fail-closed returns per RFC 7662 boundary
        self, token: str, *, now: datetime
    ) -> AuthenticationOutcome[OpaqueTokenClaims]:
        """Introspect ``token`` and validate the returned claims against ``self.config``.

        Args:
            token: Opaque bearer token presented by the caller.
            now: Timezone-aware verification timestamp.

        Returns:
            ``Authenticated[OpaqueTokenClaims]``, ``InvalidCredentials``, or
            ``VerificationUnavailable``.
        """
        if self._http.closed:
            return _UNAVAILABLE
        if now.tzinfo is None or now.utcoffset() is None or not is_valid_opaque_token(token):
            return _INVALID
        normalized_now = now.astimezone(timezone.utc)
        started = perf_counter()
        try:
            credentials = self._build_request_auth(token)
            if credentials is None:
                return _UNAVAILABLE
            auth, headers, form = credentials
            document = await self._introspect(auth=auth, headers=headers, form=form)
            if isinstance(document, (InvalidCredentials, VerificationUnavailable)):
                return document
            active = document.get("active")
            if active is False:
                return _INVALID
            if active is not True:
                return _UNAVAILABLE
            return await self._http.finalize_claims(
                document, self._config, token=token, now=normalized_now, userinfo_endpoint=self._userinfo_endpoint
            )
        finally:
            safe_observe(self._metrics, "security.opaque.verify_duration", perf_counter() - started)

    async def aclose(self) -> None:
        """Close the owned HTTP client idempotently."""
        await self._http.aclose()

    async def __aenter__(self) -> Self:
        """Enter the verifier lifecycle context."""
        return self

    async def __aexit__(self, *_exc: object) -> None:
        """Close the verifier on context exit."""
        await self.aclose()

    def _build_request_auth(self, token: str) -> tuple[httpx2.Auth | None, dict[str, str], dict[str, str]] | None:
        form: dict[str, str] = {"token": token}
        if self._token_type_hint is not None:
            form["token_type_hint"] = self._token_type_hint
        headers = {"Accept": "application/json", "Accept-Encoding": "identity"}
        if self._bearer_token is not None:
            resolved_bearer = _resolve_secret(self._bearer_token)
            if resolved_bearer is None:
                return None
            headers["Authorization"] = f"Bearer {resolved_bearer.get_secret_value()}"
            return None, headers, form
        resolved_secret = _resolve_secret(cast("SecretStr | OAuthClientSecretFactory", self._client_secret))
        if resolved_secret is None:
            return None
        client_id = cast("str", self._client_id)
        if self._client_auth is OAuthClientAuth.CLIENT_SECRET_BASIC:
            return oauth_basic_auth(client_id, resolved_secret.get_secret_value()), headers, form
        form["client_id"] = client_id
        form["client_secret"] = resolved_secret.get_secret_value()
        return None, headers, form

    async def _introspect(
        self, *, auth: httpx2.Auth | None, headers: Mapping[str, str], form: Mapping[str, str]
    ) -> dict[str, JSONValue] | InvalidCredentials | VerificationUnavailable:
        try:
            async with self._http.stream(
                "POST", self._introspection_endpoint, headers=headers, auth=auth, data=form
            ) as response:
                if response.status_code != HTTP_200_OK:
                    return _unavailable_for_response(response)
                return await read_bounded_json_object(
                    response, maximum_bytes=self._http.policy.maximum_response_bytes, maximum_depth=_MAXIMUM_JSON_DEPTH
                )
        except (BoundedBodyError, EndpointPinError, httpx2.HTTPError, TypeError, ValueError):
            return _UNAVAILABLE

    @staticmethod
    def _validate_auth_configuration(
        *,
        client_id: str | None,
        client_secret: SecretStr | OAuthClientSecretFactory | None,
        client_auth: OAuthClientAuth,
        bearer_token: SecretStr | OAuthClientSecretFactory | None,
    ) -> str | None:
        if bearer_token is not None:
            if client_id is not None or client_secret is not None:
                raise_config("OAuth introspection bearer_token cannot be combined with client_id or client_secret")
            if not _valid_secret_source(bearer_token):
                raise_config("OAuth introspection bearer_token must be a SecretStr or synchronous factory")
            return None
        if client_auth.__class__ is not OAuthClientAuth or client_auth is OAuthClientAuth.NONE:
            raise_config("OAuth introspection requires CLIENT_SECRET_BASIC, CLIENT_SECRET_POST, or bearer_token")
        if client_id is None or not isinstance(cast("object", client_id), str) or not is_strict_identifier(client_id):
            raise_config("OAuth introspection client_id must be a non-empty normalized string")
        if not _valid_secret_source(client_secret):
            raise_config("OAuth introspection client_secret must be a SecretStr or synchronous factory")
        return client_id


class GoogleTokenInfoVerifier:
    """Verify opaque Google OAuth 2.0 access tokens via ``oauth2.googleapis.com/tokeninfo``."""

    __slots__ = ("_config", "_http", "_metrics", "_tokeninfo_endpoint", "_userinfo_endpoint")

    def __init__(  # noqa: PLR0913 - explicit Google audience, scope, and SSRF transport seams
        self,
        *,
        audiences: str | frozenset[str],
        client_ids: str | frozenset[str] = frozenset(),
        required_scopes: frozenset[str] = frozenset(),
        subject_required: bool = True,
        clock_skew: timedelta = timedelta(seconds=30),
        userinfo_endpoint: str | None = None,
        tokeninfo_endpoint: str = GOOGLE_TOKENINFO_ENDPOINT,
        issuer: str = GOOGLE_ISSUER,
        http_policy: OAuthHTTPPolicy | None = None,
        allow_private_hosts: bool = False,
        allow_loopback_http: bool = False,
        transport: httpx2.AsyncBaseTransport | None = None,
        resolver: AddressResolver | None = None,
        metrics: SecurityMetrics | None = None,
    ) -> None:
        """Create a verifier for Google OAuth 2.0 opaque bearer tokens.

        Args:
            audiences: Expected Google OAuth 2.0 client ID(s) matched against ``aud``.
            client_ids: Optional authorized party allowlist matched against ``azp`` / ``client_id``.
            required_scopes: Optional scopes every accepted token must carry.
            subject_required: Require a verified ``sub`` claim (default ``True``).
            clock_skew: Permitted clock skew when checking ``exp``.
            userinfo_endpoint: Optional OIDC userinfo endpoint (for example
                :data:`GOOGLE_USERINFO_ENDPOINT`) queried only after ``tokeninfo`` passes.
            tokeninfo_endpoint: Tokeninfo URL (defaults to :data:`GOOGLE_TOKENINFO_ENDPOINT`).
            issuer: Pinned issuer recorded on verified claims (defaults to :data:`GOOGLE_ISSUER`).
            http_policy: Bounded timeout, connection, and response-byte policy.
            allow_private_hosts: Allow private/internal addresses when pointing to a proxy/emulator.
            allow_loopback_http: Allow plain HTTP strictly to ``127.0.0.1``, ``::1``, or ``localhost``.
            transport: Optional application or test ``httpx2`` transport.
            resolver: Optional async DNS resolver for outbound pinning.
            metrics: Optional :class:`~litestar_security.workers.SecurityMetrics` sink.
        """
        normalized_audiences = _normalize_identifier_set(audiences, label="Google tokeninfo audiences", required=True)
        normalized_client_ids = _normalize_identifier_set(
            client_ids, label="Google tokeninfo client_ids", required=False
        )
        normalized_endpoint = validate_https_endpoint(
            tokeninfo_endpoint,
            allow_loopback_http=allow_loopback_http,
            message="Google tokeninfo endpoint must be an exact HTTPS URL",
        )
        normalized_userinfo = (
            None
            if userinfo_endpoint is None
            else validate_https_endpoint(
                userinfo_endpoint,
                allow_loopback_http=allow_loopback_http,
                message="Google userinfo endpoint must be an exact HTTPS URL",
            )
        )
        self._config = OpaqueTokenValidationConfig(
            issuer=issuer,
            audiences=normalized_audiences,
            client_ids=normalized_client_ids,
            required_scopes=required_scopes,
            subject_required=subject_required,
            allow_missing_expiry=False,
            clock_skew=clock_skew,
        )
        self._tokeninfo_endpoint = normalized_endpoint
        self._userinfo_endpoint = normalized_userinfo
        self._metrics = validate_metrics(metrics, message="Google tokeninfo metrics must implement SecurityMetrics")
        self._http = _OpaqueHTTPClient(
            policy=http_policy,
            allow_private_hosts=allow_private_hosts,
            allow_loopback_http=allow_loopback_http,
            transport=transport,
            resolver=resolver,
        )

    @property
    def config(self) -> OpaqueTokenValidationConfig:
        """Return the verifier's pinned opaque-token validation profile."""
        return self._config

    @property
    def closed(self) -> bool:
        """Return whether the owned HTTP client has been closed."""
        return self._http.closed

    async def verify(self, token: str, *, now: datetime) -> AuthenticationOutcome[OpaqueTokenClaims]:
        """Verify a Google opaque access token via POST with an ``Authorization`` header.

        Args:
            token: Opaque Google access token presented by the caller.
            now: Timezone-aware verification timestamp.

        Returns:
            ``Authenticated[OpaqueTokenClaims]``, ``InvalidCredentials``, or
            ``VerificationUnavailable``.
        """
        if self._http.closed:
            return _UNAVAILABLE
        if now.tzinfo is None or now.utcoffset() is None or not is_valid_opaque_token(token):
            return _INVALID
        normalized_now = now.astimezone(timezone.utc)
        started = perf_counter()
        try:
            document = await self._fetch_tokeninfo(token)
            if isinstance(document, (InvalidCredentials, VerificationUnavailable)):
                return document
            normalized_document = self._normalize_google_document(document, now=normalized_now)
            if normalized_document is None:
                return _INVALID
            return await self._http.finalize_claims(
                normalized_document,
                self._config,
                token=token,
                now=normalized_now,
                userinfo_endpoint=self._userinfo_endpoint,
            )
        finally:
            safe_observe(self._metrics, "security.opaque.verify_duration", perf_counter() - started)

    async def aclose(self) -> None:
        """Close the owned HTTP client idempotently."""
        await self._http.aclose()

    async def __aenter__(self) -> Self:
        """Enter the verifier lifecycle context."""
        return self

    async def __aexit__(self, *_exc: object) -> None:
        """Close the verifier on context exit."""
        await self.aclose()

    async def _fetch_tokeninfo(self, token: str) -> dict[str, JSONValue] | InvalidCredentials | VerificationUnavailable:
        headers = {"Accept": "application/json", "Accept-Encoding": "identity", "Authorization": f"Bearer {token}"}
        try:
            async with self._http.stream("POST", self._tokeninfo_endpoint, headers=headers) as response:
                if response.status_code in {HTTP_400_BAD_REQUEST, HTTP_401_UNAUTHORIZED}:
                    return _INVALID
                if response.status_code != HTTP_200_OK:
                    return _unavailable_for_response(response)
                return await read_bounded_json_object(
                    response, maximum_bytes=self._http.policy.maximum_response_bytes, maximum_depth=_MAXIMUM_JSON_DEPTH
                )
        except (BoundedBodyError, EndpointPinError, httpx2.HTTPError, TypeError, ValueError):
            return _UNAVAILABLE

    @staticmethod
    def _normalize_google_document(document: Mapping[str, JSONValue], *, now: datetime) -> dict[str, JSONValue] | None:
        normalized = dict(document)
        exp_raw = normalized.get("exp")
        if exp_raw is not None:
            parsed_exp = _parse_google_integer(exp_raw)
            if parsed_exp is None or parsed_exp > _MAX_TIMESTAMP_SECONDS:
                return None
            normalized["exp"] = parsed_exp
        elif "expires_in" in normalized and normalized["expires_in"] is not None:
            parsed_expires_in = _parse_google_integer(normalized["expires_in"])
            if parsed_expires_in is None or parsed_expires_in <= 0:
                return None
            derived_exp = int(now.timestamp()) + parsed_expires_in
            if derived_exp > _MAX_TIMESTAMP_SECONDS:
                return None
            normalized["exp"] = derived_exp
        email_verified = normalized.get("email_verified")
        if email_verified is not None:
            if email_verified == "true":
                normalized["email_verified"] = True
            elif email_verified == "false":
                normalized["email_verified"] = False
            elif email_verified.__class__ is not bool:
                return None
        return normalized


class _OpaqueHTTPClient:
    """Shared bounded, DNS-pinned HTTP client for opaque bearer verification."""

    __slots__ = ("_allow_loopback_http", "_allow_private_hosts", "_client", "_closed", "_resolver", "policy")

    def __init__(
        self,
        *,
        policy: OAuthHTTPPolicy | None,
        allow_private_hosts: bool,
        allow_loopback_http: bool,
        transport: httpx2.AsyncBaseTransport | None,
        resolver: AddressResolver | None,
    ) -> None:
        if policy is not None and policy.__class__ is not OAuthHTTPPolicy:
            raise_config("Opaque verifier HTTP policy must be an OAuthHTTPPolicy")
        if allow_private_hosts.__class__ is not bool:
            raise_config("Opaque verifier allow_private_hosts must be a boolean")
        if allow_loopback_http.__class__ is not bool:
            raise_config("Opaque verifier allow_loopback_http must be a boolean")
        self.policy = policy or OAuthHTTPPolicy()
        self._allow_private_hosts = allow_private_hosts
        self._allow_loopback_http = allow_loopback_http
        self._resolver = resolver or resolve_addresses
        self._closed = False
        self._client = httpx2.AsyncClient(
            follow_redirects=False,
            limits=httpx2.Limits(
                max_connections=self.policy.maximum_connections,
                max_keepalive_connections=self.policy.maximum_connections,
            ),
            timeout=httpx2.Timeout(
                connect=self.policy.connect_timeout,
                read=self.policy.read_timeout,
                write=self.policy.write_timeout,
                pool=self.policy.pool_timeout,
            ),
            transport=transport,
            trust_env=False,
            verify=True,
        )

    @property
    def closed(self) -> bool:
        return self._closed

    @asynccontextmanager
    async def stream(
        self,
        method: str,
        endpoint: str,
        *,
        headers: Mapping[str, str],
        auth: httpx2.Auth | None = None,
        data: Mapping[str, str] | None = None,
    ) -> AsyncGenerator[httpx2.Response, None]:
        url, host, sni_hostname = await pin_endpoint(
            endpoint,
            resolver=self._resolver,
            allow_private_hosts=self._allow_private_hosts,
            allow_loopback_http=self._allow_loopback_http,
        )
        request_headers = {**{name: value for name, value in headers.items() if name.lower() != "host"}, "Host": host}
        async with self._client.stream(
            method, url, headers=request_headers, auth=auth, data=data, extensions={"sni_hostname": sni_hostname}
        ) as response:
            yield response

    async def fetch_userinfo(
        self, endpoint: str, token: str
    ) -> dict[str, JSONValue] | InvalidCredentials | VerificationUnavailable:
        headers = {"Accept": "application/json", "Accept-Encoding": "identity", "Authorization": f"Bearer {token}"}
        try:
            async with self.stream("GET", endpoint, headers=headers) as response:
                if response.status_code in {HTTP_401_UNAUTHORIZED, HTTP_403_FORBIDDEN}:
                    return _INVALID
                if response.status_code != HTTP_200_OK:
                    return _unavailable_for_response(response)
                return await read_bounded_json_object(
                    response, maximum_bytes=self.policy.maximum_response_bytes, maximum_depth=_MAXIMUM_JSON_DEPTH
                )
        except (BoundedBodyError, EndpointPinError, httpx2.HTTPError, TypeError, ValueError):
            return _UNAVAILABLE

    async def finalize_claims(
        self,
        document: Mapping[str, JSONValue],
        config: OpaqueTokenValidationConfig,
        *,
        token: str,
        now: datetime,
        userinfo_endpoint: str | None,
    ) -> AuthenticationOutcome[OpaqueTokenClaims]:
        primary_claims = normalize_opaque_claims(
            document, config, now=now, defer_subject_check=userinfo_endpoint is not None
        )
        if isinstance(primary_claims, InvalidCredentials):
            return primary_claims
        claims = primary_claims
        if userinfo_endpoint is not None:
            userinfo = await self.fetch_userinfo(userinfo_endpoint, token)
            if isinstance(userinfo, (InvalidCredentials, VerificationUnavailable)):
                return userinfo
            enriched = normalize_opaque_claims(document, config, now=now, userinfo=userinfo)
            if isinstance(enriched, InvalidCredentials):
                return enriched
            claims = enriched
        return _authenticated_outcome(claims, now=now)

    async def aclose(self) -> None:
        if not self._closed:
            self._closed = True
            await self._client.aclose()


def _unavailable_for_response(response: httpx2.Response) -> VerificationUnavailable:
    retry_after = (
        parse_retry_after(response.headers)
        if response.status_code == HTTP_429_TOO_MANY_REQUESTS or response.status_code >= HTTP_500_INTERNAL_SERVER_ERROR
        else None
    )
    return VerificationUnavailable(retry_after=retry_after)


def _authenticated_outcome(claims: OpaqueTokenClaims, *, now: datetime) -> Authenticated[OpaqueTokenClaims]:
    return Authenticated(
        claims=claims,
        evidence=AuthenticationEvidence(
            mechanism="bearer",
            slot="authorization.bearer",
            authenticated_at=claims.issued_at or now,
            expires_at=claims.expires_at,
            methods=_OPAQUE_METHODS,
            traits=_OPAQUE_TRAITS,
        ),
    )


def _valid_secret_source(value: object) -> bool:
    return value is not None and (value.__class__ is SecretStr or (callable(value) and not iscoroutinefunction(value)))


def _resolve_secret(value: SecretStr | OAuthClientSecretFactory) -> SecretStr | None:
    if isinstance(value, SecretStr):
        return value if value.__class__ is SecretStr else None
    try:
        resolved = value()
    except Exception:  # noqa: BLE001 - sanitize secret factory failures into unavailable outcome
        return None
    return resolved if resolved.__class__ is SecretStr else None


def _parse_google_integer(value: JSONValue) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value >= 0 else None
    if isinstance(value, str) and value and value.isascii() and value.isdecimal():
        return int(value)
    return None


def _normalize_identifier_set(value: object, *, label: str, required: bool) -> frozenset[str]:
    if isinstance(value, str):
        items: tuple[object, ...] = (value,)
    elif isinstance(value, (frozenset, set)):
        items = tuple(cast("frozenset[object]", value))
    else:
        raise_config(f"{label} must be a string or set of strings")
    if required and not items:
        raise_config(f"{label} must not be empty")
    normalized: list[str] = []
    for item in items:
        if not isinstance(item, str):
            raise_config(f"{label} must contain normalized strings")
        normalized.append(strict_identifier(item))
    return frozenset(normalized)

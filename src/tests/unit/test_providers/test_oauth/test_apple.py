"""Sign in with Apple provider, ES256 client-secret signer, native exchange, and S2S notification unit tests."""

import json
from base64 import urlsafe_b64encode
from collections.abc import Mapping, Sequence
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from typing import Any, cast
from urllib.parse import parse_qs, urlsplit

import httpx
import jwt
import pytest
from litestar.exceptions import ImproperlyConfiguredException

from litestar_security._typing import HTTPX2_INSTALLED, MissingDependencyError
from litestar_security.authentication import Authenticated, InvalidCredentials, VerificationUnavailable
from litestar_security.context import AuthenticationEvidence
from litestar_security.providers._http import HTTPOutcome
from litestar_security.providers.jwt import JSONValue, JWTClaims, JWTValidationConfig, VerificationKey
from litestar_security.providers.oauth import (
    APPLE_AUTHORIZATION_ENDPOINT,
    APPLE_DEFAULT_SCOPES,
    APPLE_ISSUER,
    APPLE_JWKS_URI,
    APPLE_PRIVATE_RELAY_DOMAIN,
    APPLE_REVOCATION_ENDPOINT,
    APPLE_TOKEN_ENDPOINT,
    AppleClientSecretSigner,
    AppleNativeExchange,
    AppleNativeExchangeOutcome,
    AppleNativeUser,
    AppleOAuthProvider,
    AppleServerNotification,
    AppleServerNotificationEventType,
    AppleServerNotificationPayload,
    AppleServerNotificationVerifier,
    AppleUserName,
    AppleUserProfile,
    OAuthOperation,
    OAuthProvider,
    OAuthProviderError,
    OAuthTransaction,
    OAuthTransactionStart,
    ProviderIdentity,
    SecretStr,
    apple_jwks_source,
    is_private_relay_email,
    parse_apple_user,
)
from litestar_security.workers import WorkerLimits
from tests.fixtures.collaborators import AsyncRecordingJWTVerifier as StubVerifier

_NOW = datetime(2026, 7, 28, 12, 0, tzinfo=timezone.utc)
_WEB_CLIENT_ID = "com.example.web"
_IOS_BUNDLE_ID = "com.example.ios"
_TEAM_ID = "TEAMID1234"
_KEY_ID = "APPLEKEY01"
_APPLE_JWKS_KID = "apple-rsa-kid-1"
_PUBLIC_IP = "17.32.194.37"
_REDIRECT_URI = "https://app.example/auth/oauth/apple/callback"


async def _public_resolver(_host: str, _port: int) -> Sequence[str]:
    return (_PUBLIC_IP,)


class _StaticJWKSProvider:
    def __init__(self, keys: Mapping[str, VerificationKey] | InvalidCredentials | VerificationUnavailable) -> None:
        self._keys = keys
        self.calls: list[tuple[str, str, str | None, str]] = []

    async def select_key(
        self, issuer: str, jwks_uri: str, kid: str, algorithm: str, *, now: datetime
    ) -> VerificationKey | InvalidCredentials | VerificationUnavailable:
        del now
        self.calls.append((issuer, jwks_uri, kid, algorithm))
        if isinstance(self._keys, (InvalidCredentials, VerificationUnavailable)):
            return self._keys
        if kid not in self._keys:
            return InvalidCredentials()
        return self._keys[kid]

    async def warmup(self, *, now: datetime) -> VerificationUnavailable | None:
        del now
        return None

    async def aclose(self) -> None:
        return None


def _apple_jwks(jwt_key_material: Mapping[str, tuple[bytes, bytes]]) -> _StaticJWKSProvider:
    _, public_pem = jwt_key_material["RS256"]
    return _StaticJWKSProvider({
        _APPLE_JWKS_KID: VerificationKey(key_id=_APPLE_JWKS_KID, algorithm="RS256", key=public_pem)
    })


def _apple_signer(
    jwt_key_material: Mapping[str, tuple[bytes, bytes]], *, as_str: bool = False
) -> AppleClientSecretSigner:
    private_pem, _ = jwt_key_material["ES256"]
    key_input: bytes | str = private_pem.decode("ascii") if as_str else private_pem
    return AppleClientSecretSigner(
        team_id=_TEAM_ID,
        key_id=_KEY_ID,
        client_id=_WEB_CLIENT_ID,
        private_key=key_input,
        lifetime=timedelta(minutes=5),
        clock=lambda: _NOW,
    )


def _c_hash(code: str) -> str:
    return urlsafe_b64encode(sha256(code.encode("ascii")).digest()[:16]).rstrip(b"=").decode("ascii")


def _sign_apple_token(
    jwt_key_material: Mapping[str, tuple[bytes, bytes]],
    payload: Mapping[str, object],
    *,
    key_name: str = "RS256",
    algorithm: str = "RS256",
    kid: str | None = _APPLE_JWKS_KID,
    typ: str | None = None,
    extra_headers: Mapping[str, object] | None = None,
) -> str:
    private_pem, _ = jwt_key_material[key_name]
    headers: dict[str, object] = {}
    if kid is not None:
        headers["kid"] = kid
    if typ is not None:
        headers["typ"] = typ
    if extra_headers is not None:
        headers.update(extra_headers)
    if typ is None:
        headers["typ"] = ""
    token = jwt.encode(dict(payload), private_pem, algorithm=algorithm, headers=headers)
    if typ is None:
        header_b64, payload_b64, _ = token.split(".")
        raw_header = json.loads(jwt.utils.base64url_decode(header_b64.encode("ascii")).decode("utf-8"))
        raw_header.pop("typ", None)
        reencoded_header = jwt.utils.base64url_encode(
            json.dumps(raw_header, separators=(",", ":")).encode("utf-8")
        ).decode("ascii")
        signing_input = f"{reencoded_header}.{payload_b64}".encode("ascii")
        jws_alg = jwt.get_algorithm_by_name(algorithm)
        prepared = jws_alg.prepare_key(private_pem)
        signature = jwt.utils.base64url_encode(jws_alg.sign(signing_input, prepared)).decode("ascii")
        return f"{reencoded_header}.{payload_b64}.{signature}"
    return token


def _id_token_payload(
    *,
    aud: str | list[str] = _WEB_CLIENT_ID,
    sub: str = "001234.abcdef0123456789.0123",
    nonce: str | None = "transaction-nonce",
    email: str | None = "user@example.com",
    email_verified: object = "true",
    is_private_email: object = "false",
    lifetime: timedelta = timedelta(hours=24),
    extra: Mapping[str, object] | None = None,
) -> dict[str, object]:
    claims: dict[str, object] = {
        "iss": APPLE_ISSUER,
        "sub": sub,
        "aud": aud,
        "iat": int(_NOW.timestamp()),
        "exp": int((_NOW + lifetime).timestamp()),
        "auth_time": int((_NOW - timedelta(seconds=5)).timestamp()),
        "nonce_supported": True,
        "real_user_status": 2,
    }
    if nonce is not None:
        claims["nonce"] = nonce
    if email is not None:
        claims["email"] = email
    if email_verified is not None:
        claims["email_verified"] = email_verified
    if is_private_email is not None:
        claims["is_private_email"] = is_private_email
    if extra is not None:
        claims.update(extra)
    return claims


def _transaction(*, scopes: frozenset[str] = APPLE_DEFAULT_SCOPES, nonce: SecretStr | None = None) -> OAuthTransaction:
    return OAuthTransaction(
        state_digest=b"s" * 32,
        binding_digest=b"b" * 32,
        operation=OAuthOperation.LOGIN,
        provider="apple",
        expected_issuer=APPLE_ISSUER,
        redirect_uri=_REDIRECT_URI,
        return_to="/dashboard",
        requested_scopes=scopes,
        pkce_verifier=SecretStr("v" * 43),
        nonce=SecretStr("transaction-nonce") if nonce is None else nonce,
        expires_at=_NOW + timedelta(minutes=10),
    )


def _start(*, scopes: frozenset[str] = APPLE_DEFAULT_SCOPES) -> OAuthTransactionStart:
    tx = _transaction(scopes=scopes)
    return OAuthTransactionStart(
        state=SecretStr("s" * 43),
        browser_binding=SecretStr("b" * 43),
        pkce_challenge="ignored-by-apple",
        nonce=tx.nonce,
        transaction=tx,
    )


def _json_response(request: httpx.Request, payload: dict[str, object], *, status_code: int = 200) -> httpx.Response:
    return httpx.Response(
        status_code, headers={"content-type": "application/json"}, content=json.dumps(payload).encode(), request=request
    )


def test_apple_constants_and_jwks_source() -> None:
    source = apple_jwks_source()

    assert APPLE_ISSUER == "https://appleid.apple.com"
    assert APPLE_AUTHORIZATION_ENDPOINT == "https://appleid.apple.com/auth/authorize"
    assert APPLE_TOKEN_ENDPOINT == "https://appleid.apple.com/auth/token"  # noqa: S105
    assert APPLE_REVOCATION_ENDPOINT == "https://appleid.apple.com/auth/revoke"
    assert APPLE_JWKS_URI == "https://appleid.apple.com/auth/keys"
    assert APPLE_PRIVATE_RELAY_DOMAIN == "privaterelay.appleid.com"
    assert frozenset({"name", "email"}) == APPLE_DEFAULT_SCOPES
    assert source.issuer == APPLE_ISSUER
    assert source.jwks_uri == APPLE_JWKS_URI


@pytest.mark.parametrize(
    ("email", "expected"),
    [
        ("abc123@privaterelay.appleid.com", True),
        ("ABC123@PRIVATERELAY.APPLEID.COM", True),
        ("user@example.com", False),
        ("user@sub.privaterelay.appleid.com", False),
        ("@privaterelay.appleid.com", False),
        ("bad@a@privaterelay.appleid.com", False),
        ("user @privaterelay.appleid.com", False),
        ("", False),
        (None, False),
    ],
)
def test_is_private_relay_email(email: str | None, *, expected: bool) -> None:
    assert is_private_relay_email(email) is expected


@pytest.mark.parametrize("as_str", [False, True], ids=["bytes-pem", "str-pem"])
def test_apple_client_secret_signer_mints_verified_es256_jwt(
    jwt_key_material: Mapping[str, tuple[bytes, bytes]], *, as_str: bool
) -> None:
    signer = _apple_signer(jwt_key_material, as_str=as_str)
    _, public_pem = jwt_key_material["ES256"]

    secret = signer()
    header = jwt.get_unverified_header(secret.get_secret_value())
    claims = jwt.decode(
        secret.get_secret_value(),
        public_pem,
        algorithms=["ES256"],
        audience=APPLE_ISSUER,
        issuer=_TEAM_ID,
        options={"verify_exp": False},
    )

    assert header["alg"] == "ES256"
    assert header["kid"] == _KEY_ID
    assert claims == {
        "iss": _TEAM_ID,
        "iat": int(_NOW.timestamp()),
        "exp": int((_NOW + timedelta(minutes=5)).timestamp()),
        "aud": APPLE_ISSUER,
        "sub": _WEB_CLIENT_ID,
    }
    assert "BEGIN PRIVATE KEY" not in repr(signer)
    assert secret.get_secret_value() not in repr(secret)

    native_signer = signer.for_client(_IOS_BUNDLE_ID)
    native_claims = jwt.decode(
        native_signer.mint(now=_NOW + timedelta(seconds=30)).get_secret_value(),
        public_pem,
        algorithms=["ES256"],
        audience=APPLE_ISSUER,
        issuer=_TEAM_ID,
        options={"verify_exp": False},
    )
    assert native_claims["sub"] == _IOS_BUNDLE_ID
    assert native_claims["iat"] == int((_NOW + timedelta(seconds=30)).timestamp())


@pytest.mark.parametrize(
    "overrides",
    [
        {"team_id": ""},
        {"key_id": "   "},
        {"client_id": "bad client"},
        {"lifetime": timedelta(seconds=0)},
        {"lifetime": timedelta(days=181)},
        {"clock": cast("Any", "not-callable")},
        {"private_key": b""},
        {"private_key": ""},
        {"private_key": "non-ascii-\u2603"},
        {"private_key": cast("Any", 123)},
        {"private_key": b"not-a-pem-key"},
    ],
)
def test_apple_client_secret_signer_rejects_invalid_configuration(
    jwt_key_material: Mapping[str, tuple[bytes, bytes]], overrides: dict[str, Any]
) -> None:
    private_pem, _ = jwt_key_material["ES256"]
    params: dict[str, Any] = {
        "team_id": _TEAM_ID,
        "key_id": _KEY_ID,
        "client_id": _WEB_CLIENT_ID,
        "private_key": private_pem,
        "clock": lambda: _NOW,
    }
    params.update(overrides)
    with pytest.raises(ImproperlyConfiguredException):
        AppleClientSecretSigner(**params)


@pytest.mark.parametrize("key_name", ["RS256", "ES384", "EdDSA"])
def test_apple_client_secret_signer_rejects_non_p256_keys(
    jwt_key_material: Mapping[str, tuple[bytes, bytes]], key_name: str
) -> None:
    private_pem, _ = jwt_key_material[key_name]
    with pytest.raises(ImproperlyConfiguredException, match="P-256"):
        AppleClientSecretSigner(team_id=_TEAM_ID, key_id=_KEY_ID, client_id=_WEB_CLIENT_ID, private_key=private_pem)


def test_apple_client_secret_signer_mint_rejects_blank_client_id(
    jwt_key_material: Mapping[str, tuple[bytes, bytes]],
) -> None:
    signer = _apple_signer(jwt_key_material)
    with pytest.raises(ValueError, match="client_id"):
        signer.mint(client_id=" ")


def test_parse_apple_user_handles_full_and_partial_profiles() -> None:
    full = parse_apple_user(
        '{"name":{"firstName":"Ada","middleName":"Augusta","lastName":"Lovelace"},"email":"ada@example.com"}'
    )
    partial = parse_apple_user({"name": {"firstName": "  Grace  ", "lastName": ""}, "email": "   "})
    empty = parse_apple_user("{}")

    assert full == AppleUserProfile(
        name=AppleUserName(first_name="Ada", middle_name="Augusta", last_name="Lovelace"), email="ada@example.com"
    )
    assert full.display_name == "Ada Augusta Lovelace"
    assert partial == AppleUserProfile(name=AppleUserName(first_name="Grace"), email=None)
    assert partial.display_name == "Grace"
    assert empty == AppleUserProfile(name=None, email=None)
    assert empty.display_name is None


@pytest.mark.parametrize(
    "payload",
    [
        "",
        "   ",
        "[]",
        "{not-json",
        '{"email":"a@b.com","email":"c@d.com"}',
        '{"name":"Ada"}',
        '{"name":{"firstName":123}}',
        '{"name":{"firstName":"Ada\\nInjected"}}',
        '{"email":"not-an-email"}',
        '{"email":123}',
        '{"extra":"' + ("a" * 4_200) + '"}',
        '{"a":{"b":{"c":{"d":{"e":1}}}}}',
        cast("Any", 42),
    ],
)
def test_parse_apple_user_rejects_malformed_payloads(payload: Any) -> None:
    with pytest.raises(ValueError, match=r"Apple user|JSON|email|depth|Duplicate"):
        parse_apple_user(payload)


def test_apple_value_objects_redact_secrets_and_validate() -> None:
    exchange = AppleNativeExchange(
        identity_token="id-tok-secret",  # noqa: S106
        authorization_code="code-secret",
        nonce="nonce-secret",
        raw_nonce="raw-nonce-secret",
        user=AppleNativeUser(first_name="Ada", last_name="Lovelace", email="ada@example.com"),
    )
    rendered = repr(exchange)
    assert "id-tok-secret" not in rendered
    assert "code-secret" not in rendered
    assert "nonce-secret" not in rendered
    assert "raw-nonce-secret" not in rendered
    assert "Ada" not in rendered
    assert "Lovelace" not in rendered
    assert "ada@example.com" not in rendered
    assert exchange.user is not None
    assert exchange.user.to_profile().display_name == "Ada Lovelace"

    notification_payload = AppleServerNotificationPayload(payload="signed-jws-secret")
    assert "signed-jws-secret" not in repr(notification_payload)

    with pytest.raises(ValueError, match="Apple user name"):
        AppleUserName(first_name="bad\x00name")
    with pytest.raises(ValueError, match="Apple user profile"):
        AppleUserProfile(name=cast("Any", "bad"))
    with pytest.raises(ValueError, match="Apple user profile"):
        AppleUserProfile(email="not-an-email")
    with pytest.raises(ValueError, match="Apple native exchange outcome"):
        AppleNativeExchangeOutcome(identity=cast("Any", object()), audience=_IOS_BUNDLE_ID, authenticated_at=_NOW)


def test_apple_provider_authorization_url_uses_form_post_percent20_and_no_pkce(
    jwt_key_material: Mapping[str, tuple[bytes, bytes]],
) -> None:
    provider = AppleOAuthProvider(
        client_id=_WEB_CLIENT_ID, client_secret=_apple_signer(jwt_key_material), jwks=_apple_jwks(jwt_key_material)
    )

    assert isinstance(provider, OAuthProvider)
    assert provider.name == "apple"
    assert provider.issuer == APPLE_ISSUER
    assert provider.client_id == _WEB_CLIENT_ID

    url = provider.build_authorization_url(_start())
    split = urlsplit(url)
    query = parse_qs(split.query)

    assert f"{split.scheme}://{split.netloc}{split.path}" == APPLE_AUTHORIZATION_ENDPOINT
    assert "scope=email%20name" in split.query
    assert "+" not in split.query
    assert query["response_mode"] == ["form_post"]
    assert query["response_type"] == ["code"]
    assert query["client_id"] == [_WEB_CLIENT_ID]
    assert query["nonce"] == ["transaction-nonce"]
    assert "code_challenge" not in query
    assert "code_challenge_method" not in query


@pytest.mark.parametrize(
    "case",
    [
        (None, "ada@example.com", "true", "false", True, False),
        ("JWT", "ada@example.com", True, False, True, False),
        (None, "xyz@privaterelay.appleid.com", "true", None, True, True),
        ("jwt", "ada@example.com", "false", "true", False, True),
        (None, None, None, None, False, False),
    ],
    ids=["no-typ-str-bools", "jwt-typ-bools", "private-relay-domain", "unverified-private", "no-email"],
)
async def test_apple_web_exchange_and_identity_normalization(
    jwt_key_material: Mapping[str, tuple[bytes, bytes]], case: tuple[str | None, str | None, object, object, bool, bool]
) -> None:
    typ, email, email_verified, is_private_email, expected_verified, expected_private = case
    _, es256_public = jwt_key_material["ES256"]
    seen_forms: list[dict[str, list[str]]] = []
    id_token = _sign_apple_token(
        jwt_key_material,
        _id_token_payload(email=email, email_verified=email_verified, is_private_email=is_private_email),
        typ=typ,
    )

    def handler(request: httpx.Request) -> httpx.Response:
        seen_forms.append(parse_qs(request.content.decode()))
        return _json_response(
            request,
            {
                "access_token": "apple-access-token",
                "refresh_token": "apple-refresh-token",
                "id_token": id_token,
                "token_type": "Bearer",
                "expires_in": 3600,
            },
        )

    provider = AppleOAuthProvider(
        client_id=_WEB_CLIENT_ID,
        client_secret=_apple_signer(jwt_key_material),
        jwks=_apple_jwks(jwt_key_material),
        transport=httpx.MockTransport(handler),
        resolver=_public_resolver,
    )
    tx = _transaction()
    tokens = await provider.exchange_code(code=SecretStr("apple-code"), transaction=tx, now=_NOW)
    identity = await provider.resolve_identity(
        tokens,
        transaction=tx,
        now=_NOW,
        user='{"name":{"firstName":"Ada","lastName":"Lovelace"},"email":"untrusted@attacker.example"}',
    )
    await provider.aclose()

    form = seen_forms[0]
    assert "code_verifier" not in form
    assert form["client_id"] == [_WEB_CLIENT_ID]
    assert form["redirect_uri"] == [_REDIRECT_URI]
    secret_claims = jwt.decode(
        form["client_secret"][0],
        es256_public,
        algorithms=["ES256"],
        audience=APPLE_ISSUER,
        issuer=_TEAM_ID,
        options={"verify_exp": False},
    )
    assert secret_claims["sub"] == _WEB_CLIENT_ID
    assert tokens.scopes == APPLE_DEFAULT_SCOPES
    assert identity.provider == "apple"
    assert identity.issuer == APPLE_ISSUER
    assert identity.email == email
    assert identity.email_verified is expected_verified
    assert identity.display_name == "Ada Lovelace"
    assert identity.raw_claims["email_verified"] is expected_verified
    assert identity.raw_claims["is_private_email"] is expected_private
    assert identity.raw_claims["apple_user"] == {"first_name": "Ada", "last_name": "Lovelace"}


async def test_apple_provider_supports_refresh_and_revoke(jwt_key_material: Mapping[str, tuple[bytes, bytes]]) -> None:
    seen_paths: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_paths.append(request.url.path)
        if request.url.path == "/auth/token":
            return _json_response(
                request, {"access_token": "refreshed-access", "token_type": "Bearer", "expires_in": 3600}
            )
        return httpx.Response(200, request=request)

    provider = AppleOAuthProvider(
        client_id=_WEB_CLIENT_ID,
        client_secret=_apple_signer(jwt_key_material),
        jwks=_apple_jwks(jwt_key_material),
        transport=httpx.MockTransport(handler),
        resolver=_public_resolver,
    )
    refreshed = await provider.refresh(SecretStr("apple-refresh"), current_scopes=APPLE_DEFAULT_SCOPES, now=_NOW)
    await provider.revoke(
        SecretStr("apple-refresh"),
        token_type_hint="refresh_token",  # noqa: S106
    )
    await provider.aclose()

    assert refreshed.access_token.get_secret_value() == "refreshed-access"
    assert refreshed.scopes == APPLE_DEFAULT_SCOPES
    assert seen_paths == ["/auth/token", "/auth/revoke"]


async def test_apple_native_exchange_verifies_bundle_id_nonce_c_hash_and_exchanges_code(
    jwt_key_material: Mapping[str, tuple[bytes, bytes]],
) -> None:
    _, es256_public = jwt_key_material["ES256"]
    raw_nonce = "native-raw-nonce-123"
    hashed_nonce = sha256(raw_nonce.encode("utf-8")).hexdigest()
    auth_code = "c0123456789abcdef.0.xyz"
    native_id_token = _sign_apple_token(
        jwt_key_material,
        _id_token_payload(
            aud=_IOS_BUNDLE_ID,
            nonce=hashed_nonce,
            email="ios-user@privaterelay.appleid.com",
            email_verified="true",
            is_private_email="true",
            extra={"c_hash": _c_hash(auth_code)},
        ),
    )
    exchanged_id_token = _sign_apple_token(
        jwt_key_material,
        _id_token_payload(aud=_IOS_BUNDLE_ID, nonce=hashed_nonce, email="ios-user@privaterelay.appleid.com"),
        typ="JWT",
    )
    seen_forms: list[dict[str, list[str]]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_forms.append(parse_qs(request.content.decode()))
        return _json_response(
            request,
            {
                "access_token": "native-access",
                "refresh_token": "native-refresh",
                "id_token": exchanged_id_token,
                "token_type": "Bearer",
                "expires_in": 3600,
            },
        )

    provider = AppleOAuthProvider(
        client_id=_WEB_CLIENT_ID,
        client_secret=_apple_signer(jwt_key_material),
        jwks=_apple_jwks(jwt_key_material),
        native_client_ids=frozenset({_IOS_BUNDLE_ID}),
        transport=httpx.MockTransport(handler),
        resolver=_public_resolver,
    )

    outcome = await provider.exchange_native(
        identity_token=native_id_token,
        authorization_code=auth_code,
        raw_nonce=raw_nonce,
        user=AppleNativeUser(first_name="Grace", last_name="Hopper"),
        now=_NOW,
    )
    verified_only = await provider.verify_identity_token(
        native_id_token, audiences=frozenset({_IOS_BUNDLE_ID}), nonce=hashed_nonce, now=_NOW
    )
    await provider.aclose()

    assert outcome.audience == _IOS_BUNDLE_ID
    assert outcome.authenticated_at == _NOW
    assert outcome.tokens is not None
    assert outcome.tokens.refresh_token is not None
    assert outcome.tokens.refresh_token.get_secret_value() == "native-refresh"
    assert outcome.identity.display_name == "Grace Hopper"
    assert outcome.identity.raw_claims["is_private_relay_email"] is True
    assert verified_only.subject == outcome.identity.subject
    form = seen_forms[0]
    assert "redirect_uri" not in form
    assert "code_verifier" not in form
    assert form["client_id"] == [_IOS_BUNDLE_ID]
    assert form["code"] == [auth_code]
    secret_claims = jwt.decode(
        form["client_secret"][0],
        es256_public,
        algorithms=["ES256"],
        audience=APPLE_ISSUER,
        issuer=_TEAM_ID,
        options={"verify_exp": False},
    )
    assert secret_claims["sub"] == _IOS_BUNDLE_ID


async def test_apple_native_only_mode_verifies_identity_token_without_client_secret(
    jwt_key_material: Mapping[str, tuple[bytes, bytes]],
) -> None:
    provider = AppleOAuthProvider(client_id=_IOS_BUNDLE_ID, client_secret=None, jwks=_apple_jwks(jwt_key_material))
    id_token = _sign_apple_token(jwt_key_material, _id_token_payload(aud=_IOS_BUNDLE_ID, nonce=None))

    identity = await provider.verify_identity_token(id_token, now=_NOW)

    assert provider.oauth is None
    assert identity.email == "user@example.com"
    with pytest.raises(OAuthProviderError):
        provider.build_authorization_url(_start())
    with pytest.raises(OAuthProviderError):
        await provider.exchange_native(identity_token=id_token, authorization_code="code", now=_NOW)
    await provider.aclose()


async def test_apple_native_exchange_rejects_mismatched_c_hash_and_exchanged_subject(
    jwt_key_material: Mapping[str, tuple[bytes, bytes]],
) -> None:
    bad_code_id_token = _sign_apple_token(
        jwt_key_material, _id_token_payload(aud=_IOS_BUNDLE_ID, nonce=None, extra={"c_hash": _c_hash("expected-code")})
    )
    mismatched_subject_token = _sign_apple_token(
        jwt_key_material, _id_token_payload(aud=_IOS_BUNDLE_ID, sub="different-subject", nonce=None)
    )

    def handler(request: httpx.Request) -> httpx.Response:
        return _json_response(
            request,
            {
                "access_token": "native-access",
                "id_token": mismatched_subject_token,
                "token_type": "Bearer",
                "expires_in": 3600,
            },
        )

    provider = AppleOAuthProvider(
        client_id=_WEB_CLIENT_ID,
        client_secret=_apple_signer(jwt_key_material),
        jwks=_apple_jwks(jwt_key_material),
        native_client_ids=frozenset({_IOS_BUNDLE_ID}),
        transport=httpx.MockTransport(handler),
        resolver=_public_resolver,
    )
    with pytest.raises(OAuthProviderError):
        await provider.exchange_native(identity_token=bad_code_id_token, authorization_code="wrong-code", now=_NOW)
    with pytest.raises(OAuthProviderError):
        await provider.exchange_native(identity_token=bad_code_id_token, authorization_code="expected-code", now=_NOW)
    await provider.aclose()


@pytest.mark.parametrize(
    ("payload_overrides", "header_overrides"),
    [
        ({"iss": "https://attacker.example"}, {}),
        ({"aud": "com.other.app"}, {}),
        ({"exp": int((_NOW - timedelta(minutes=5)).timestamp())}, {}),
        ({"exp": int((_NOW + timedelta(hours=25)).timestamp())}, {}),
        ({"email_verified": "yes"}, {}),
        ({"email": None, "email_verified": "true"}, {}),
        ({"real_user_status": 9}, {}),
        ({"nonce_supported": "true"}, {}),
        ({}, {"typ": "at+jwt"}),
        ({}, {"kid": "unknown-kid"}),
        ({}, {"extra_headers": {"jku": "https://attacker.example/jwks.json"}}),
    ],
    ids=[
        "wrong-iss",
        "wrong-aud",
        "expired",
        "exceeds-24h-lifetime",
        "bad-email-verified",
        "verified-without-email",
        "bad-real-user-status",
        "bad-nonce-supported",
        "wrong-typ",
        "unknown-kid",
        "forbidden-jku",
    ],
)
async def test_apple_id_token_verification_rejects_invalid_tokens(
    jwt_key_material: Mapping[str, tuple[bytes, bytes]],
    payload_overrides: dict[str, object],
    header_overrides: dict[str, Any],
) -> None:
    provider = AppleOAuthProvider(client_id=_WEB_CLIENT_ID, client_secret=None, jwks=_apple_jwks(jwt_key_material))
    payload = _id_token_payload(nonce=None)
    payload.update(payload_overrides)
    if payload_overrides.get("email") is None and "email" in payload_overrides:
        payload.pop("email", None)
    token = _sign_apple_token(jwt_key_material, payload, **header_overrides)

    with pytest.raises(OAuthProviderError):
        await provider.verify_identity_token(token, now=_NOW)


async def test_apple_provider_accepts_explicit_verifier() -> None:
    raw = _id_token_payload(aud=_WEB_CLIENT_ID, email_verified=True)
    jwt_claims = JWTClaims(
        issuer=APPLE_ISSUER,
        subject=cast("str", raw["sub"]),
        audiences=frozenset({_WEB_CLIENT_ID}),
        expires_at=_NOW + timedelta(hours=1),
        issued_at=_NOW,
        not_before=None,
        token_id=None,
        client_id=None,
        scopes=frozenset(),
        raw=cast("Mapping[str, JSONValue]", raw),
    )
    verifier = StubVerifier(
        config=JWTValidationConfig(
            issuer=APPLE_ISSUER,
            audiences=frozenset({_WEB_CLIENT_ID}),
            algorithms=frozenset({"RS256"}),
            access_token_profile=False,
            subject_required=True,
            token_types=frozenset({"jwt"}),
        ),
        outcome=Authenticated(
            claims=jwt_claims, evidence=AuthenticationEvidence(mechanism="jwt", slot="apple", authenticated_at=_NOW)
        ),
    )
    provider = AppleOAuthProvider(client_id=_WEB_CLIENT_ID, client_secret=None, verifier=verifier)

    identity = await provider.verify_identity_token("opaque.jwt.token", nonce="transaction-nonce", now=_NOW)

    assert isinstance(identity, ProviderIdentity)
    assert identity.subject == raw["sub"]
    assert identity.email_verified is True


@pytest.mark.parametrize(
    "overrides",
    [
        {"client_id": ""},
        {"jwks": None, "verifier": None},
        {"scopes": frozenset({"profile"})},
        {"scopes": frozenset()},
        {"response_mode": "query", "scopes": frozenset({"email"})},
        {"response_mode": "invalid"},
        {"native_client_ids": frozenset({""})},
        {"client_secret": "raw-string"},
        {"native_client_secrets": {"com.other.app": SecretStr("secret")}},
    ],
)
def test_apple_provider_rejects_invalid_configuration(
    jwt_key_material: Mapping[str, tuple[bytes, bytes]], overrides: dict[str, Any]
) -> None:
    params: dict[str, Any] = {
        "client_id": _WEB_CLIENT_ID,
        "client_secret": _apple_signer(jwt_key_material),
        "jwks": _apple_jwks(jwt_key_material),
    }
    params.update(overrides)
    with pytest.raises(ImproperlyConfiguredException):
        AppleOAuthProvider(**params)


def test_apple_provider_rejects_mismatched_signer_client_id_and_native_secrets_without_primary_secret(
    jwt_key_material: Mapping[str, tuple[bytes, bytes]],
) -> None:
    wrong_signer = _apple_signer(jwt_key_material).for_client(_IOS_BUNDLE_ID)
    with pytest.raises(ImproperlyConfiguredException, match=r"AppleClientSecretSigner\.client_id"):
        AppleOAuthProvider(client_id=_WEB_CLIENT_ID, client_secret=wrong_signer, jwks=_apple_jwks(jwt_key_material))
    with pytest.raises(ImproperlyConfiguredException, match="native_client_secrets"):
        AppleOAuthProvider(
            client_id=_WEB_CLIENT_ID,
            client_secret=None,
            jwks=_apple_jwks(jwt_key_material),
            native_client_ids=frozenset({_IOS_BUNDLE_ID}),
            native_client_secrets={_IOS_BUNDLE_ID: wrong_signer},
        )


@pytest.mark.parametrize(
    "case",
    [
        (AppleServerNotificationEventType.CONSENT_REVOKED, True, False, False, None, None),
        (AppleServerNotificationEventType.ACCOUNT_DELETE, True, True, True, None, None),
        (AppleServerNotificationEventType.EMAIL_DISABLED, False, False, False, "user@privaterelay.appleid.com", "true"),
        (AppleServerNotificationEventType.EMAIL_ENABLED, True, False, True, "user@example.com", "false"),
    ],
    ids=["consent-revoked", "account-delete-ms", "email-disabled-dict", "email-enabled"],
)
async def test_apple_server_notification_verifier_accepts_valid_events(
    jwt_key_material: Mapping[str, tuple[bytes, bytes]],
    case: tuple[AppleServerNotificationEventType, bool, bool, bool, str | None, object],
) -> None:
    event_type, encode_as_string, event_time_ms, include_exp, email, is_private_email = case
    event_seconds = int(_NOW.timestamp()) - 10
    event_object: dict[str, object] = {
        "type": event_type.value,
        "sub": "001234.abcdef.0123",
        "event_time": event_seconds * 1_000 if event_time_ms else event_seconds,
    }
    if email is not None:
        event_object["email"] = email
    if is_private_email is not None:
        event_object["is_private_email"] = is_private_email
    claims: dict[str, object] = {
        "iss": APPLE_ISSUER,
        "aud": _WEB_CLIENT_ID,
        "iat": int(_NOW.timestamp()) - 5,
        "jti": "apple-event-jti-1",
        "events": json.dumps(event_object) if encode_as_string else event_object,
    }
    if include_exp:
        claims["exp"] = int(_NOW.timestamp()) + 300
    token = _sign_apple_token(jwt_key_material, claims, typ=None)
    verifier = AppleServerNotificationVerifier(
        audiences=frozenset({_WEB_CLIENT_ID, _IOS_BUNDLE_ID}), jwks=_apple_jwks(jwt_key_material)
    )

    result = await verifier.verify(AppleServerNotificationPayload(payload=token), now=_NOW)

    assert isinstance(result, AppleServerNotification)
    assert result.event_type is event_type
    assert result.subject == "001234.abcdef.0123"
    assert result.event_time == datetime.fromtimestamp(event_seconds, timezone.utc)
    assert result.token_id == "apple-event-jti-1"  # noqa: S105
    assert result.audiences == frozenset({_WEB_CLIENT_ID})
    assert result.email == email
    if email is not None:
        assert result.is_private_email is (email.endswith(APPLE_PRIVATE_RELAY_DOMAIN))


@pytest.mark.parametrize(
    ("claims_override", "header_override"),
    [
        ({"iss": "https://other.example"}, {}),
        ({"aud": "com.untrusted.app"}, {}),
        ({"jti": ""}, {}),
        ({"iat": int((_NOW - timedelta(hours=25)).timestamp())}, {}),
        ({"exp": int((_NOW - timedelta(seconds=60)).timestamp())}, {}),
        ({"events": "not-json"}, {}),
        ({"events": json.dumps({"type": "unknown-event", "sub": "sub-1", "event_time": int(_NOW.timestamp())})}, {}),
        ({"events": json.dumps({"type": "account-delete", "event_time": int(_NOW.timestamp())})}, {}),
        ({}, {"typ": "secevent+jwt"}),
        ({}, {"key_name": "RS256_ALT"}),
    ],
    ids=[
        "wrong-iss",
        "wrong-aud",
        "blank-jti",
        "too-old",
        "expired",
        "malformed-events",
        "unknown-event-type",
        "missing-sub",
        "wrong-typ",
        "bad-signature",
    ],
)
async def test_apple_server_notification_verifier_rejects_invalid_notifications(
    jwt_key_material: Mapping[str, tuple[bytes, bytes]],
    claims_override: dict[str, object],
    header_override: dict[str, Any],
) -> None:
    claims: dict[str, object] = {
        "iss": APPLE_ISSUER,
        "aud": _WEB_CLIENT_ID,
        "iat": int(_NOW.timestamp()),
        "jti": "jti-1",
        "events": json.dumps({"type": "consent-revoked", "sub": "sub-1", "event_time": int(_NOW.timestamp())}),
    }
    claims.update(claims_override)
    token = _sign_apple_token(jwt_key_material, claims, **header_override)
    verifier = AppleServerNotificationVerifier(audiences=_WEB_CLIENT_ID, jwks=_apple_jwks(jwt_key_material))

    assert isinstance(await verifier.verify(token, now=_NOW), InvalidCredentials)


async def test_apple_server_notification_verifier_propagates_jwks_unavailable(
    jwt_key_material: Mapping[str, tuple[bytes, bytes]],
) -> None:
    token = _sign_apple_token(
        jwt_key_material,
        {
            "iss": APPLE_ISSUER,
            "aud": _WEB_CLIENT_ID,
            "iat": int(_NOW.timestamp()),
            "jti": "jti-1",
            "events": json.dumps({"type": "consent-revoked", "sub": "sub-1", "event_time": int(_NOW.timestamp())}),
        },
    )
    verifier = AppleServerNotificationVerifier(
        audiences=_WEB_CLIENT_ID, jwks=_StaticJWKSProvider(VerificationUnavailable()), worker_limits=WorkerLimits()
    )

    assert isinstance(await verifier.verify(token, now=_NOW), VerificationUnavailable)


@pytest.mark.parametrize(
    "overrides",
    [
        {"audiences": ""},
        {"audiences": frozenset()},
        {"audiences": cast("Any", 123)},
        {"jwks": cast("Any", object())},
        {"issuer": ""},
        {"jwks_uri": ""},
        {"clock_skew": timedelta(seconds=-1)},
        {"maximum_age": timedelta(0)},
        {"worker_limits": cast("Any", object())},
        {"maximum_token_bytes": 0},
    ],
)
def test_apple_server_notification_verifier_rejects_invalid_config(
    jwt_key_material: Mapping[str, tuple[bytes, bytes]], overrides: dict[str, Any]
) -> None:
    params: dict[str, Any] = {"audiences": _WEB_CLIENT_ID, "jwks": _apple_jwks(jwt_key_material)}
    params.update(overrides)
    with pytest.raises(ImproperlyConfiguredException):
        AppleServerNotificationVerifier(**params)


@pytest.mark.parametrize(
    "overrides",
    [
        {"subject": ""},
        {"event_time": _NOW.replace(tzinfo=None)},
        {"token_id": ""},
        {"audiences": frozenset()},
        {"email": "bad-email"},
        {"is_private_email": cast("Any", "yes")},
    ],
)
def test_apple_server_notification_rejects_invalid_fields(overrides: dict[str, Any]) -> None:
    params: dict[str, Any] = {
        "event_type": AppleServerNotificationEventType.CONSENT_REVOKED,
        "subject": "sub-1",
        "event_time": _NOW,
        "token_id": "jti-1",
        "issuer": APPLE_ISSUER,
        "audiences": frozenset({_WEB_CLIENT_ID}),
        "issued_at": _NOW,
    }
    params.update(overrides)
    with pytest.raises(ValueError, match="Apple server notification"):
        AppleServerNotification(**params)


@pytest.mark.parametrize(
    ("token_input", "now_value"),
    [("", _NOW), ("not.a.jwt", _NOW), ("a.b.c", _NOW.replace(tzinfo=None))],
    ids=["empty-token", "malformed-jwt", "naive-now"],
)
async def test_apple_server_notification_verifier_rejects_malformed_inputs(
    jwt_key_material: Mapping[str, tuple[bytes, bytes]], token_input: str, now_value: datetime
) -> None:
    verifier = AppleServerNotificationVerifier(audiences=_WEB_CLIENT_ID, jwks=_apple_jwks(jwt_key_material))

    assert isinstance(await verifier.verify(token_input, now=now_value), InvalidCredentials)


@pytest.mark.parametrize(
    "claims_override",
    [
        {"iat": int((_NOW + timedelta(minutes=5)).timestamp())},
        {"exp": int((_NOW - timedelta(seconds=1)).timestamp()), "iat": int(_NOW.timestamp())},
        {"events": ""},
        {"events": "[]"},
        {"events": 123},
        {"events": {"a": {"b": {"c": {"d": {"e": 1}}}}}},
        {"events": {"type": 123, "sub": "sub-1", "event_time": int(_NOW.timestamp())}},
        {"events": {"type": "email-disabled", "sub": "sub-1", "event_time": int(_NOW.timestamp()), "email": "bad"}},
        {"events": {"type": "email-disabled", "sub": "sub-1", "event_time": -1}},
    ],
    ids=[
        "future-iat",
        "exp-before-iat",
        "blank-events",
        "list-events",
        "int-events",
        "deep-events",
        "non-str-event-type",
        "bad-event-email",
        "negative-event-time",
    ],
)
async def test_apple_server_notification_verifier_rejects_edge_event_claims(
    jwt_key_material: Mapping[str, tuple[bytes, bytes]], claims_override: dict[str, object]
) -> None:
    claims: dict[str, object] = {
        "iss": APPLE_ISSUER,
        "aud": _WEB_CLIENT_ID,
        "iat": int(_NOW.timestamp()),
        "jti": "jti-1",
        "events": json.dumps({"type": "consent-revoked", "sub": "sub-1", "event_time": int(_NOW.timestamp())}),
    }
    claims.update(claims_override)
    token = _sign_apple_token(jwt_key_material, claims)
    verifier = AppleServerNotificationVerifier(audiences=_WEB_CLIENT_ID, jwks=_apple_jwks(jwt_key_material))

    assert isinstance(await verifier.verify(token, now=_NOW), InvalidCredentials)


async def test_apple_native_secrets_variants_and_identity_edge_cases(
    jwt_key_material: Mapping[str, tuple[bytes, bytes]],
) -> None:
    seen_secrets: list[str] = []
    token = _sign_apple_token(
        jwt_key_material,
        _id_token_payload(
            aud=[_IOS_BUNDLE_ID, "other.aud"],
            nonce=None,
            extra={"azp": _IOS_BUNDLE_ID, "acr": "urn:apple:loa", "amr": ["pwd", "hwk"]},
        ),
    )

    def handler(request: httpx.Request) -> httpx.Response:
        seen_secrets.append(parse_qs(request.content.decode())["client_secret"][0])
        return _json_response(request, {"access_token": "native-access", "token_type": "Bearer", "expires_in": 3600})

    provider = AppleOAuthProvider(
        client_id=_WEB_CLIENT_ID,
        client_secret=SecretStr("web-secret"),
        jwks=_apple_jwks(jwt_key_material),
        native_client_ids=frozenset({_IOS_BUNDLE_ID}),
        native_client_secrets={_IOS_BUNDLE_ID: lambda: SecretStr("ios-callable-secret")},
        transport=httpx.MockTransport(handler),
        resolver=_public_resolver,
    )
    outcome = await provider.exchange_native(
        identity_token=token,
        authorization_code="ios-code",
        user={"name": {"firstName": "Ada", "middleName": "Augusta", "lastName": "Lovelace"}},
        now=_NOW,
    )

    assert seen_secrets == ["ios-callable-secret"]
    assert outcome.identity.acr == "urn:apple:loa"
    assert outcome.identity.amr == ("pwd", "hwk")
    assert outcome.identity.raw_claims["apple_user"] == {
        "first_name": "Ada",
        "middle_name": "Augusta",
        "last_name": "Lovelace",
    }

    with pytest.raises(OAuthProviderError):
        await provider.verify_identity_token(token, nonce="a", raw_nonce="b", now=_NOW)
    with pytest.raises(OAuthProviderError):
        await provider.verify_identity_token(token, audiences=frozenset({"com.unknown.app"}), now=_NOW)
    with pytest.raises(OAuthProviderError):
        await provider.verify_identity_token(token, user=cast("Any", 123), now=_NOW)
    with pytest.raises(OAuthProviderError):
        await provider.verify_identity_token(token, user="{bad-json", now=_NOW)
    with pytest.raises(OAuthProviderError):
        await provider.verify_identity_token("", now=_NOW)
    await provider.aclose()


async def test_apple_native_secret_factory_errors_and_custom_verifier_rejection(
    jwt_key_material: Mapping[str, tuple[bytes, bytes]],
) -> None:
    token = _sign_apple_token(jwt_key_material, _id_token_payload(aud=_IOS_BUNDLE_ID, nonce=None))

    def bad_return_secret() -> SecretStr:
        return cast("Any", "not-a-secret-str")

    provider = AppleOAuthProvider(
        client_id=_WEB_CLIENT_ID,
        client_secret=SecretStr("web-secret"),
        jwks=_apple_jwks(jwt_key_material),
        native_client_ids=frozenset({_IOS_BUNDLE_ID}),
        native_client_secrets={_IOS_BUNDLE_ID: bad_return_secret},
        transport=httpx.MockTransport(lambda req: httpx.Response(200, request=req)),
        resolver=_public_resolver,
    )
    with pytest.raises(OAuthProviderError):
        await provider.exchange_native(identity_token=token, authorization_code="code", now=_NOW)
    await provider.aclose()

    with pytest.raises(ImproperlyConfiguredException, match="worker_limits"):
        AppleOAuthProvider(
            client_id=_WEB_CLIENT_ID, client_secret=None, verifier=cast("Any", object()), worker_limits=WorkerLimits()
        )
    with pytest.raises(ImproperlyConfiguredException, match="JWTVerifier"):
        AppleOAuthProvider(client_id=_WEB_CLIENT_ID, client_secret=None, verifier=cast("Any", object()))

    wrong_issuer_verifier = StubVerifier(
        config=JWTValidationConfig(
            issuer="https://other.example",
            audiences=frozenset({_WEB_CLIENT_ID}),
            algorithms=frozenset({"RS256"}),
            access_token_profile=False,
            subject_required=True,
            token_types=frozenset({"jwt"}),
        ),
        outcome=InvalidCredentials(),
    )
    with pytest.raises(ImproperlyConfiguredException, match="inconsistent"):
        AppleOAuthProvider(client_id=_WEB_CLIENT_ID, client_secret=None, verifier=wrong_issuer_verifier)


@pytest.mark.parametrize(
    "extra",
    [
        {"azp": "com.other.app"},
        {"acr": "bad acr"},
        {"amr": "pwd"},
        {"amr": ["pwd", "pwd"]},
        {"auth_time": "not-an-int"},
    ],
    ids=["bad-azp", "bad-acr", "non-list-amr", "duplicate-amr", "bad-auth-time"],
)
async def test_apple_id_token_rejects_malformed_optional_claims(
    jwt_key_material: Mapping[str, tuple[bytes, bytes]], extra: dict[str, object]
) -> None:
    provider = AppleOAuthProvider(client_id=_WEB_CLIENT_ID, client_secret=None, jwks=_apple_jwks(jwt_key_material))
    token = _sign_apple_token(jwt_key_material, _id_token_payload(nonce=None, extra=extra))

    with pytest.raises(OAuthProviderError):
        await provider.verify_identity_token(token, now=_NOW)


class _RecordingAppleTransport:
    def __init__(self) -> None:
        self.closed = False

    async def send(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str],
        data: Mapping[str, str] | None = None,
        json_body: object | None = None,
        sni_hostname: str | None = None,
        maximum_bytes: int,
    ) -> HTTPOutcome:
        del method, url, headers, data, json_body, sni_hostname, maximum_bytes
        return HTTPOutcome(
            status_code=200,
            headers={"content-type": "application/json"},
            body=b'{"access_token":"apple-access","token_type":"Bearer","expires_in":3600}',
        )

    async def aclose(self) -> None:
        self.closed = True


async def test_apple_accepts_custom_transport_and_httpx2_backend(
    jwt_key_material: Mapping[str, tuple[bytes, bytes]],
) -> None:
    custom_transport = _RecordingAppleTransport()
    provider = AppleOAuthProvider(
        client_id=_WEB_CLIENT_ID,
        client_secret=_apple_signer(jwt_key_material),
        jwks=_apple_jwks(jwt_key_material),
        transport=custom_transport,
        resolver=_public_resolver,
    )
    refreshed = await provider.refresh(SecretStr("apple-refresh"), current_scopes=APPLE_DEFAULT_SCOPES, now=_NOW)
    await provider.aclose()
    assert refreshed.access_token.get_secret_value() == "apple-access"
    assert custom_transport.closed is True

    if HTTPX2_INSTALLED:
        httpx2_provider = AppleOAuthProvider(
            client_id=_WEB_CLIENT_ID,
            client_secret=_apple_signer(jwt_key_material),
            jwks=_apple_jwks(jwt_key_material),
            resolver=_public_resolver,
            http_backend="httpx2",
        )
        assert httpx2_provider.oauth is not None
        assert httpx2_provider.oauth.closed is False
        await httpx2_provider.aclose()
        assert httpx2_provider.oauth.closed is True
    else:
        with pytest.raises(MissingDependencyError, match=r"litestar-security\[httpx2\]"):
            AppleOAuthProvider(
                client_id=_WEB_CLIENT_ID,
                client_secret=_apple_signer(jwt_key_material),
                jwks=_apple_jwks(jwt_key_material),
                resolver=_public_resolver,
                http_backend="httpx2",
            )

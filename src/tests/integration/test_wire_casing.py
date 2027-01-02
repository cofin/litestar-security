"""Integration tests for the wire convention the generated routes are spelled in.

Three schemas (`OIDCBackchannelLogout`, `RouteError`, and `TokenPair`) keep their
own member names across wire policies because two are specification-defined and
one is rendered by Litestar exception handling.
"""

import re
from collections.abc import Iterator
from datetime import datetime, timezone
from typing import Any, cast, get_args, get_type_hints

import msgspec
import pytest
from litestar import Litestar, Response, get, post
from litestar.config.csrf import CSRFConfig
from litestar.enums import ScopeType
from litestar.exceptions import ImproperlyConfiguredException
from litestar.middleware.session.client_side import CookieBackendConfig
from litestar.openapi.config import OpenAPIConfig
from litestar.params import FromQuery, JSONBody
from litestar.status_codes import HTTP_200_OK, HTTP_202_ACCEPTED, HTTP_400_BAD_REQUEST
from litestar.testing import TestClient, create_test_client

from litestar_security import SecurityConfig, SecurityPlugin
from litestar_security._dto import MAX_NESTED_DEPTH, WireBackend, union_wire_dto, wire_dto, wire_struct
from litestar_security.accounts import (
    LocalAccount,
    LocalAuth,
    LocalAuthSecrets,
    LocalCredentials,
    LocalMFAChallenge,
    LocalSession,
    LocalSessionList,
    NotificationCommand,
    OperationMessage,
    PurposeTokenCodec,
    RefreshReceiptKey,
    RefreshReceiptSealer,
    RefreshTokenCodec,
    RegistrationPolicy,
    SessionBindingConfig,
    TokenPair,
)
from litestar_security.authentication import public
from litestar_security.providers import LocalKeyRing, SigningKey
from litestar_security.providers.oauth import OAuthOperationSummary, ProtectedResourceConfig
from litestar_security.schema import WirePolicy, WireStruct
from litestar_security.testing import InMemorySecurityBackend
from tests.fixtures.auth_stubs import resolved_return_dto
from tests.fixtures.collaborators import build_token_pair
from tests.integration.test_openapi_document import build_documented_app

SNAKE = WirePolicy()
CAMEL = WirePolicy(rename="camel")
SHOUTED = WirePolicy(rename=str.upper)
LENIENT = WirePolicy(rename="camel", forbid_unknown_fields=False)

_EXEMPT_SCHEMAS = frozenset({"OIDCBackchannelLogout", "RouteError", "TokenPair"})
_SNAKE_MEMBER = re.compile(r"^[a-z0-9]+(?:_[a-z0-9]+)+$")
_NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
_PASSWORD = "correct horse battery staple"  # noqa: S105


def _schemas(document: dict[str, Any]) -> dict[str, Any]:
    return cast("dict[str, Any]", document["components"]["schemas"])


def _members(document: dict[str, Any], name: str) -> set[str]:
    return set(_schemas(document)[name].get("properties", {}))


def _wire_document(app: Litestar) -> dict[str, Any]:
    return cast("dict[str, Any]", msgspec.json.decode(msgspec.json.encode(app.openapi_schema.to_schema())))


def _wire_app_schemas(app: Litestar) -> dict[str, Any]:
    return cast("dict[str, Any]", _wire_document(app)["components"]["schemas"])


def _wire_app(*handlers: Any) -> Litestar:
    return Litestar(list(handlers), openapi_config=OpenAPIConfig(title="wire", version="1", create_examples=False))


def _wire_session(identifier: str = "session-1") -> LocalSession:
    return LocalSession(
        session_id=identifier,
        current=True,
        created_at=_NOW,
        last_seen_at=_NOW,
        expires_at=_NOW,
        display_metadata={"device": "laptop"},
    )


def _wire_structs(annotation: Any) -> Iterator[type[Any]]:
    if isinstance(annotation, type) and issubclass(annotation, WireStruct):
        yield annotation
        return
    for argument in get_args(annotation):
        yield from _wire_structs(argument)


def _nesting_depth(schema: type[Any], seen: frozenset[type[Any]] = frozenset()) -> int:
    """Return how many struct layers sit below one generated schema."""
    if schema in seen:
        return 0
    nested = [
        _nesting_depth(found, seen | {schema}) + 1
        for hint in get_type_hints(schema).values()
        for found in _wire_structs(hint)
    ]
    return max(nested, default=0)


def _token_for(delivered: list[NotificationCommand], template: str) -> str:
    """Return the most recent one-time token issued under one template."""
    tokens = [command.token for command in delivered if command.template == template]
    assert tokens, f"no {template} token was delivered"
    return tokens[-1]


@get("/csrf", auth=public(), csrf_required=True)
async def _csrf_seed() -> None:
    """Establish the CSRF cookie a session-establishing route requires."""
    return


def _runtime_app(
    policy: WirePolicy, backend: InMemorySecurityBackend, delivered: list[NotificationCommand], private_key: bytes
) -> Litestar:
    async def on_notify(notification: NotificationCommand) -> None:
        delivered.append(notification)

    local_auth = LocalAuth.hybrid(
        secrets=LocalAuthSecrets(
            purpose_tokens=PurposeTokenCodec(pepper=b"p" * 32),
            refresh_codec=RefreshTokenCodec(pepper=b"q" * 32),
            refresh_receipts=RefreshReceiptSealer(active_key=RefreshReceiptKey("wire", b"r" * 32)),
        ),
        binding=SessionBindingConfig(
            pepper=b"b" * 32, cookie_name="binding", max_age=600, secure=False, allow_insecure=True
        ),
        key_ring=LocalKeyRing(
            issuer="https://local.example",
            active_signing_key=SigningKey(key_id="active", algorithm="EdDSA", private_key=private_key),
        ),
        token_audience="local-client",  # noqa: S106
        registration=RegistrationPolicy.public(),
        on_notify=on_notify,
    )
    return Litestar(
        route_handlers=[_csrf_seed],
        csrf_config=CSRFConfig(secret="wire-casing-csrf-secret"),  # noqa: S106
        middleware=[
            CookieBackendConfig(
                secret=bytes(range(16)),
                key="native-session",
                max_age=600,
                scopes={ScopeType.HTTP, ScopeType.WEBSOCKET},
                secure=False,
            ).middleware
        ],
        openapi_config=None,
        plugins=[
            SecurityPlugin(
                SecurityConfig(
                    local_auth=local_auth, wire=policy, **cast("dict[str, Any]", backend.security_config_kwargs())
                )
            )
        ],
    )


@pytest.fixture(scope="module")
def documents(jwt_key_material: dict[str, tuple[bytes, bytes]]) -> dict[str, dict[str, Any]]:
    """Return the document the whole generated tree emits under each policy."""
    private_key, _public_key = jwt_key_material["EdDSA"]
    return {
        name: cast("dict[str, Any]", build_documented_app(private_key, wire=policy).openapi_schema.to_schema())
        for name, policy in (("snake", SNAKE), ("camel", CAMEL), ("shouted", SHOUTED))
    }


@pytest.fixture
def private_key(jwt_key_material: dict[str, tuple[bytes, bytes]]) -> bytes:
    """Return the signing key the runtime application issues access tokens with."""
    return jwt_key_material["EdDSA"][0]


def test_component_keys_are_the_same_under_every_casing(documents: dict[str, dict[str, Any]]) -> None:
    """A casing change moves members, never the type names a client is generated from."""
    keys = {name: set(_schemas(document)) for name, document in documents.items()}

    assert keys["camel"] == keys["snake"]
    assert keys["shouted"] == keys["snake"]
    assert len(keys["snake"]) > 1


def test_paths_and_operations_are_the_same_under_every_casing(documents: dict[str, dict[str, Any]]) -> None:
    assert set(documents["camel"]["paths"]) == set(documents["snake"]["paths"])
    assert set(documents["shouted"]["paths"]) == set(documents["snake"]["paths"])


def test_no_renameable_component_keeps_a_snake_case_member(documents: dict[str, dict[str, Any]]) -> None:
    """The one assertion that generalizes over schemas nobody thought to enumerate."""
    offenders = {
        name: sorted(member for member in schema.get("properties", {}) if _SNAKE_MEMBER.match(member))
        for name, schema in _schemas(documents["camel"]).items()
        if name not in _EXEMPT_SCHEMAS
    }

    assert not {name: members for name, members in offenders.items() if members}


def test_every_exempt_schema_is_present_and_still_spelled_its_own_way(documents: dict[str, dict[str, Any]]) -> None:
    """Verify specification-defined and Litestar-rendered exempt schemas remain unrenamed."""
    assert {name: _members(documents["camel"], name) for name in _EXEMPT_SCHEMAS} == {
        name: _members(documents["snake"], name) for name in _EXEMPT_SCHEMAS
    }
    assert _members(documents["camel"], "TokenPair") == {"access_token", "refresh_token", "expires_in", "token_type"}


def test_the_nested_session_schema_is_renamed_at_every_level(documents: dict[str, dict[str, Any]]) -> None:
    """Nesting is where a rename bug hides and where the depth limit truncates."""
    listed = _schemas(documents["camel"])["LocalSessionList"]["properties"]

    assert set(listed) == {"sessions"}
    assert listed["sessions"]["items"]["$ref"].endswith("/LocalSession")
    assert _members(documents["camel"], "LocalSession") == {
        "sessionId",
        "current",
        "createdAt",
        "lastSeenAt",
        "expiresAt",
        "displayMetadata",
    }
    assert _members(documents["shouted"], "LocalSession") == {
        "SESSION_ID",
        "CURRENT",
        "CREATED_AT",
        "LAST_SEEN_AT",
        "EXPIRES_AT",
        "DISPLAY_METADATA",
    }


def test_the_union_login_routes_document_both_arms(documents: dict[str, dict[str, Any]]) -> None:
    """Both login routes return one of two bodies, and both bodies are renamed."""
    session_login = documents["camel"]["paths"]["/auth/login"]["post"]["responses"]
    token_login = documents["camel"]["paths"]["/auth/token"]["post"]["responses"]

    assert _members(documents["camel"], "LocalAccount") == {"accountId", "displayName"}
    assert "accountId" in _members(documents["camel"], "LocalMFAChallenge")
    assert session_login["200"]["content"]["application/json"]["schema"]["$ref"].endswith("/LocalAccount")
    assert session_login["403"]["content"]["application/json"]["schema"]["$ref"].endswith("/LocalMFAChallenge")
    assert token_login["200"]["content"]["application/json"]["schema"]["$ref"].endswith("/TokenPair")


def test_a_documented_returned_body_is_the_one_the_route_sends(documents: dict[str, dict[str, Any]]) -> None:
    """A response specification and the handler's own body are one component."""
    paths = documents["camel"]["paths"]
    logout = paths["/auth/oauth/{provider}/logout"]["post"]["responses"]["200"]
    link = paths["/auth/oauth/{provider}/links/{provider_account_id}/unlink"]["post"]["responses"]["200"]

    assert logout["content"]["application/json"]["schema"]["$ref"].endswith("/OAuthOperationSummary")
    assert link["content"]["application/json"]["schema"]["$ref"].endswith("/OAuthOperationSummary")
    assert "providerAccountId" in _members(documents["camel"], "OAuthOperationSummary")


def test_a_documented_raised_body_still_describes_what_litestar_sends(documents: dict[str, dict[str, Any]]) -> None:
    """A denial is rendered by exception handling, so no casing policy reaches it."""
    denial = documents["camel"]["paths"]["/auth/login"]["post"]["responses"]["400"]

    assert denial["content"]["application/json"]["schema"]["$ref"].endswith("/RouteError")
    assert _members(documents["camel"], "RouteError") == {"status_code", "detail", "extra"}


def test_no_documented_response_publishes_an_empty_media_type(documents: dict[str, dict[str, Any]]) -> None:
    """Litestar leaves the media type unset on a DTO'd `Response[X]` unless it is pinned."""
    empty = [
        (path, method, status)
        for document in documents.values()
        for path, path_item in document["paths"].items()
        for method, operation in path_item.items()
        if isinstance(operation, dict)
        for status, response in (operation.get("responses") or {}).items()
        if "" in (response.get("content") or {})
    ]

    assert not empty


@pytest.mark.parametrize(
    ("policy", "identifier", "accepted", "rejected"),
    [
        (SNAKE, "identifier", "display_name", "displayName"),
        (CAMEL, "identifier", "displayName", "display_name"),
        (SHOUTED, "IDENTIFIER", "DISPLAY_NAME", "display_name"),
    ],
)
def test_a_generated_route_decodes_the_configured_casing_and_rejects_the_other(
    policy: WirePolicy, identifier: str, accepted: str, rejected: str, private_key: bytes
) -> None:
    backend = InMemorySecurityBackend(clock=lambda: _NOW)
    delivered: list[NotificationCommand] = []

    with TestClient(_runtime_app(policy, backend, delivered, private_key)) as client:
        body = {identifier: "person@example.com", "PASSWORD" if policy is SHOUTED else "password": _PASSWORD}
        assert client.post("/auth/register", json={**body, accepted: "Person"}).status_code == HTTP_202_ACCEPTED
        assert client.post("/auth/register", json={**body, rejected: "Person"}).status_code == HTTP_400_BAD_REQUEST


@pytest.mark.parametrize(("policy", "expected"), [(CAMEL, HTTP_400_BAD_REQUEST), (LENIENT, HTTP_202_ACCEPTED)])
def test_an_unknown_member_is_rejected_only_when_the_policy_forbids_it(
    policy: WirePolicy, expected: int, private_key: bytes
) -> None:
    backend = InMemorySecurityBackend(clock=lambda: _NOW)
    delivered: list[NotificationCommand] = []

    with TestClient(_runtime_app(policy, backend, delivered, private_key)) as client:
        response = client.post(
            "/auth/register", json={"identifier": "person@example.com", "password": _PASSWORD, "nickname": "Person"}
        )

    assert response.status_code == expected


def test_a_generated_response_and_its_nested_members_encode_in_the_configured_casing(private_key: bytes) -> None:
    backend = InMemorySecurityBackend(clock=lambda: _NOW)
    delivered: list[NotificationCommand] = []

    with TestClient(_runtime_app(CAMEL, backend, delivered, private_key)) as client:
        registration = client.post(
            "/auth/register", json={"identifier": "person@example.com", "password": _PASSWORD, "displayName": "Person"}
        )
        assert registration.status_code == HTTP_202_ACCEPTED
        confirmation = client.post("/auth/verification/confirm", json={"token": _token_for(delivered, "local.verify")})
        assert confirmation.status_code == HTTP_200_OK
        assert client.get("/csrf").status_code == HTTP_200_OK
        csrf_headers = {"x-csrftoken": cast("str", client.cookies.get("csrftoken"))}
        login = client.post(
            "/auth/login", json={"identifier": "person@example.com", "password": _PASSWORD}, headers=csrf_headers
        )
        assert login.status_code == HTTP_200_OK, login.text
        sessions = client.get("/auth/sessions")
        assert sessions.status_code == HTTP_200_OK, sessions.text

    assert set(login.json()) == {"accountId", "displayName"}
    assert login.json()["displayName"] == "Person"
    listed = sessions.json()["sessions"]
    assert set(listed[0]) == {"sessionId", "current", "createdAt", "lastSeenAt", "expiresAt", "displayMetadata"}


def test_the_token_response_keeps_its_specification_member_names(private_key: bytes) -> None:
    """RFC 6749 names every member of the token response, so no policy renames them."""
    backend = InMemorySecurityBackend(clock=lambda: _NOW)
    delivered: list[NotificationCommand] = []

    with TestClient(_runtime_app(CAMEL, backend, delivered, private_key)) as client:
        assert (
            client.post(
                "/auth/register",
                json={"identifier": "person@example.com", "password": _PASSWORD, "displayName": "Person"},
            ).status_code
            == HTTP_202_ACCEPTED
        )
        assert (
            client.post("/auth/verification/confirm", json={"token": _token_for(delivered, "local.verify")}).status_code
            == HTTP_200_OK
        )
        issued = client.post("/auth/token", json={"identifier": "person@example.com", "password": _PASSWORD})

    assert issued.status_code == HTTP_200_OK, issued.text
    assert set(issued.json()) == {"access_token", "refresh_token", "expires_in", "token_type"}


def test_the_protected_resource_metadata_is_unaffected_by_the_casing_policy() -> None:
    """RFC 9728 names every member of this document, and no policy reaches it."""
    config = SecurityConfig(
        protected_resource=ProtectedResourceConfig(
            resource="https://api.example.com",
            authorization_servers=("https://issuer.example.com",),
            scopes_supported=("read",),
        ),
        wire=WirePolicy(rename="camel"),
    )

    with create_test_client([], plugins=[SecurityPlugin(config)]) as client:
        response = client.get("/.well-known/oauth-protected-resource")
        handler = client.app.route_handler_method_map["/.well-known/oauth-protected-resource"]["GET"]

    assert sorted(response.json()) == [
        "authorization_servers",
        "bearer_methods_supported",
        "resource",
        "scopes_supported",
    ]
    assert resolved_return_dto(handler) is None


def test_component_keys_name_the_model_including_the_nested_one() -> None:
    @post("/login", dto=wire_dto(LocalCredentials, SNAKE), return_dto=wire_dto(LocalAccount, SNAKE))
    async def login(data: JSONBody[LocalCredentials]) -> LocalAccount:
        return LocalAccount(account_id=data.identifier)

    @get("/me", return_dto=wire_dto(LocalAccount, SNAKE))
    async def me() -> LocalAccount:
        return LocalAccount(account_id="a")

    @get("/sessions", return_dto=wire_dto(LocalSessionList, SNAKE))
    async def sessions() -> LocalSessionList:
        return LocalSessionList(sessions=(_wire_session(),))

    schemas = _wire_app_schemas(_wire_app(login, me, sessions))

    assert set(schemas) == {"LocalAccount", "LocalCredentials", "LocalSession", "LocalSessionList"}
    assert schemas["LocalSessionList"]["properties"]["sessions"]["items"]["$ref"].endswith("/LocalSession")


@pytest.mark.parametrize(
    ("policy", "expected"),
    [
        (SNAKE, {"session_id", "current", "created_at", "last_seen_at", "expires_at", "display_metadata"}),
        (CAMEL, {"sessionId", "current", "createdAt", "lastSeenAt", "expiresAt", "displayMetadata"}),
        (SHOUTED, {"SESSION_ID", "CURRENT", "CREATED_AT", "LAST_SEEN_AT", "EXPIRES_AT", "DISPLAY_METADATA"}),
    ],
)
def test_a_nested_schema_is_renamed_at_every_level(policy: WirePolicy, expected: set[str]) -> None:
    @get("/sessions", return_dto=wire_dto(LocalSessionList, policy))
    async def sessions() -> LocalSessionList:
        return LocalSessionList(sessions=(_wire_session(),))

    app = _wire_app(sessions)
    schemas = _wire_app_schemas(app)
    listed = next(iter(schemas["LocalSessionList"]["properties"]))

    assert set(schemas["LocalSession"]["properties"]) == expected
    with TestClient(app=app) as client:
        assert set(client.get("/sessions").json()[listed][0]) == expected


def test_a_schema_deeper_than_the_limit_loses_its_leaf_with_no_error_raised() -> None:
    class Leaf(WireStruct, frozen=True):
        leaf_name: str

    class Mid(WireStruct, frozen=True):
        leaf: Leaf

    class Top(WireStruct, frozen=True):
        mid: Mid

    @get("/deep", return_dto=wire_dto(Top, CAMEL))
    async def deep() -> Top:
        return Top(mid=Mid(leaf=Leaf(leaf_name="l")))

    app = _wire_app(deep)
    with TestClient(app=app) as client:
        body = client.get("/deep").json()

    kept = _nesting_depth(Top) <= MAX_NESTED_DEPTH
    assert kept, "raise MAX_NESTED_DEPTH or this schema silently loses its leaf"
    assert body == {"mid": {"leaf": {"leafName": "l"}}}


@pytest.mark.parametrize(
    ("policy", "identifier", "accepted", "rejected"),
    [(SNAKE, "account_id", "display_name", "displayName"), (CAMEL, "accountId", "displayName", "display_name")],
)
def test_a_request_body_decodes_in_the_configured_casing_and_rejects_the_other(
    policy: WirePolicy, identifier: str, accepted: str, rejected: str
) -> None:
    @post("/accounts", dto=wire_dto(LocalAccount, policy), return_dto=wire_dto(LocalAccount, policy))
    async def create(data: JSONBody[LocalAccount]) -> LocalAccount:
        return data

    with TestClient(app=_wire_app(create)) as client:
        assert client.post("/accounts", json={identifier: "a", accepted: "Ada"}).status_code == 201
        assert client.post("/accounts", json={identifier: "a", rejected: "Ada"}).status_code == 400


def test_an_unknown_member_is_accepted_only_when_the_policy_allows_it() -> None:
    @post("/strict", dto=wire_dto(LocalAccount, CAMEL), return_dto=wire_dto(LocalAccount, CAMEL))
    async def strict(data: JSONBody[LocalAccount]) -> LocalAccount:
        return data

    @post("/lenient", dto=wire_dto(LocalAccount, LENIENT), return_dto=wire_dto(LocalAccount, LENIENT))
    async def lenient(data: JSONBody[LocalAccount]) -> LocalAccount:
        return data

    with TestClient(app=_wire_app(strict, lenient)) as client:
        body = {"accountId": "a", "unknown": "member"}
        assert client.post("/strict", json=body).status_code == 400
        assert client.post("/lenient", json=body).status_code == 201


def test_wire_struct_is_the_struct_the_handler_transfers_through() -> None:
    documented = wire_struct(LocalAccount, CAMEL)

    @get("/me", return_dto=wire_dto(LocalAccount, CAMEL))
    async def me() -> LocalAccount:
        return LocalAccount(account_id="a")

    app = _wire_app(me)

    assert wire_struct(LocalAccount, CAMEL) is documented
    assert WireBackend.transfer_model_for(LocalAccount, wire_dto(LocalAccount, CAMEL).config) is documented
    assert set(_wire_app_schemas(app)["LocalAccount"]["properties"]) == {"accountId", "displayName"}


def test_a_union_return_renames_each_arm_and_publishes_both() -> None:
    arms = LocalAccount | LocalMFAChallenge

    @get("/login", return_dto=union_wire_dto(arms, CAMEL))
    async def login(*, mfa: FromQuery[bool] = False) -> Response[LocalAccount | LocalMFAChallenge]:
        challenge = LocalMFAChallenge(challenge="c", account_id="a", expires_at=_NOW, methods=("totp",))
        return Response(challenge if mfa else LocalAccount(account_id="a"))

    app = _wire_app(login)
    schemas = _wire_app_schemas(app)

    assert set(schemas["LocalAccount"]["properties"]) == {"accountId", "displayName"}
    assert "accountId" in schemas["LocalMFAChallenge"]["properties"]
    with TestClient(app=app) as client:
        assert set(client.get("/login").json()) == {"accountId", "displayName"}
        assert "accountId" in client.get("/login", params={"mfa": True}).json()


def test_a_union_arm_whose_members_belong_to_a_specification_is_left_alone() -> None:
    @get("/token", return_dto=union_wire_dto(TokenPair | LocalMFAChallenge, CAMEL))
    async def token() -> Response[TokenPair | LocalMFAChallenge]:
        return Response(build_token_pair())

    app = _wire_app(token)

    with TestClient(app=app) as client:
        assert set(client.get("/token").json()) == {"access_token", "refresh_token", "expires_in", "token_type"}


def test_a_union_arm_carried_inside_a_response_is_still_renamed() -> None:
    arms = Response[OAuthOperationSummary] | OAuthOperationSummary

    @get("/logout", return_dto=union_wire_dto(arms, CAMEL))
    async def logout(*, redirected: FromQuery[bool] = False) -> Response[OAuthOperationSummary] | OAuthOperationSummary:
        status = OAuthOperationSummary(detail="Logged out.", revoked_sessions=2)
        return Response(status, status_code=200) if redirected else status

    with TestClient(app=_wire_app(logout)) as client:
        assert client.get("/logout").json() == {"detail": "Logged out.", "revokedSessions": 2}
        assert client.get("/logout", params={"redirected": True}).json() == {
            "detail": "Logged out.",
            "revokedSessions": 2,
        }


def test_a_union_cannot_narrow_a_request_body() -> None:
    @post("/login", dto=union_wire_dto(LocalAccount | LocalCredentials, SNAKE))
    async def login(data: JSONBody[LocalAccount | LocalCredentials]) -> OperationMessage:
        del data
        return OperationMessage(detail="ok")

    with pytest.raises(ImproperlyConfiguredException, match="cannot be narrowed to a union"):
        _ = _wire_app(login).openapi_schema


def test_a_schema_that_omits_defaults_still_omits_them_after_renaming() -> None:
    @get("/status", return_dto=wire_dto(OAuthOperationSummary, CAMEL))
    async def status() -> OAuthOperationSummary:
        return OAuthOperationSummary(detail="Linked.", provider_account_id="p1")

    with TestClient(app=_wire_app(status)) as client:
        assert client.get("/status").json() == {"detail": "Linked.", "providerAccountId": "p1"}

"""Unit tests for strict authentication evaluation and authorization merging."""

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any, cast

import pytest
from litestar.exceptions import (
    ImproperlyConfiguredException,
    NotAuthorizedException,
    ServiceUnavailableException,
    TooManyRequestsException,
)
from litestar.openapi.spec import SecurityScheme
from litestar.stores.memory import MemoryStore
from litestar.types import Message, Receive, Scope, Send

from litestar_security import authentication
from litestar_security._openapi import PolicyCompiler
from litestar_security._store import resolve_security_store
from litestar_security.authentication import (
    Authenticated,
    AuthenticationMechanism,
    AuthenticationPolicy,
    AuthenticationRegistry,
    InvalidCredentials,
    NoCredentials,
    PresentedCredential,
    RateLimitRule,
    SecurityMiddleware,
    SecurityMiddlewareWrapper,
    SecurityRuntimeConfig,
    SecurityRuntimePlan,
    VerificationUnavailable,
    all_of,
    any_of,
    at_least,
    exclude,
    mechanism,
    optional,
    public,
    queue_security_response_header,
    required,
)
from litestar_security.context import (
    AuthenticationEvidence,
    AuthorizationSnapshot,
    CredentialRestrictions,
    NullSessionHandle,
    Principal,
    ResourcePermission,
    resolve_authorization,
)
from litestar_security.guards import requires_tenant_role
from litestar_security.testing import StaticAuthorizationResolver, StaticIdentityResolver

if TYPE_CHECKING:
    from litestar.connection import ASGIConnection

    from litestar_security.authentication import _AuthenticationEvaluator

_CONNECTION = cast("ASGIConnection", object())
_NOW = datetime(2026, 7, 26, tzinfo=timezone.utc)


@pytest.mark.parametrize(
    ("challenge", "expected"),
    [
        (
            'Bearer error="invalid_token"',
            'Bearer error="invalid_token", resource_metadata="https://api.example.com/metadata"',
        ),
        ('Basic realm="example"', 'Basic realm="example"'),
        (
            'Bearer resource_metadata="https://elsewhere.example.com/metadata"',
            'Bearer resource_metadata="https://elsewhere.example.com/metadata"',
        ),
    ],
)
def test_resource_metadata_preserves_existing_authentication_challenges(challenge: str, expected: str) -> None:
    scheme = SecurityScheme(type="http", scheme="bearer")
    registry = SimpleNamespace(
        default_mechanism_names=("bearer",),
        get_mechanism=lambda _name: SimpleNamespace(security_scheme=scheme, additional_security_schemes={}),
    )
    config = SimpleNamespace(resource_metadata_url="https://api.example.com/metadata", registry=registry)
    plan = SimpleNamespace(participant_names=frozenset({"bearer"}))
    exception = NotAuthorizedException(headers={"WWW-Authenticate": challenge})
    advertise = cast(
        "Any",
        SecurityMiddleware._advertise_resource_metadata,  # noqa: SLF001
    )

    advertise(exception, config=config, plan=plan)

    assert exception.headers == {"WWW-Authenticate": expected}


def _scope(scope_type: str = "http") -> Scope:
    return cast(
        "Scope",
        {
            "type": scope_type,
            "asgi": {"spec_version": "2.0", "version": "3.0"},
            "http_version": "1.1",
            "method": "GET",
            "scheme": "http",
            "path": "/",
            "raw_path": b"/",
            "query_string": b"",
            "root_path": "",
            "headers": [],
            "client": ("test", 50000),
            "server": ("testserver", 80),
        },
    )


async def _receive() -> Message:
    return {"type": "http.request", "body": b"", "more_body": False}


class _Slot:
    def __init__(self, name: str, extraction: object, events: list[str]) -> None:
        self.name = name
        self.extraction = extraction
        self.events = events
        self.calls = 0

    def extract(self, _connection: object) -> object:
        self.calls += 1
        self.events.append(f"extract:{self.name}")
        return self.extraction


class _Authenticator:
    def __init__(
        self, name: str, slot: str, outcome: object, events: list[str], *, participates_by_default: bool = True
    ) -> None:
        self.name = name
        self.slot = slot
        self.outcome = outcome
        self.events = events
        self.calls = 0
        self.participates_by_default = participates_by_default

    async def authenticate(self, _credential: str, _connection: object) -> object:
        self.calls += 1
        self.events.append(f"authenticate:{self.name}")
        return self.outcome


class _Resolver:
    def __init__(self, principal: Principal[object], name: str, events: list[str]) -> None:
        self.principal = principal
        self.name = name
        self.events = events
        self.calls = 0

    async def resolve(self, _claims: str) -> Principal[object]:
        self.calls += 1
        self.events.append(f"resolve:{self.name}")
        return self.principal


class _AuthorizationResolver:
    def __init__(self, outcome: object, events: list[str]) -> None:
        self.outcome = outcome
        self.events = events
        self.calls = 0

    async def resolve(self, principal: Principal[object]) -> object:
        self.calls += 1
        self.events.append(f"authorize:{principal.id}")
        return self.outcome


@pytest.mark.parametrize("status", [200, 401], ids=["normal", "exception"])
async def test_security_wrapper_appends_queued_headers_to_every_http_response(status: int) -> None:
    sent: list[Message] = []
    existing = (b"x-existing", b"value")
    first_cookie = (b"set-cookie", b"binding=first; Path=/; HttpOnly")
    second_cookie = (b"set-cookie", b"binding=second; Path=/; HttpOnly")

    original_headers = [existing]
    original_start: Message = {"type": "http.response.start", "status": status, "headers": original_headers}

    async def app(scope: Scope, _receive: Receive, send: Send) -> None:
        queue_security_response_header(scope, first_cookie)
        queue_security_response_header(scope, second_cookie)
        await send(original_start)
        await send({"type": "http.response.body", "body": b""})

    async def capture(message: Message) -> None:
        sent.append(message)

    wrapper = SecurityMiddlewareWrapper(config=SecurityRuntimeConfig(registry=AuthenticationRegistry()))(app)
    scope = _scope()
    await wrapper(scope, _receive, capture)

    assert sent[0] is not original_start
    assert original_headers == [existing]
    assert sent[0]["headers"] == [existing, first_cookie, second_cookie]
    assert sent[1] == {"type": "http.response.body", "body": b""}
    assert "_litestar_security_response_headers" not in scope


async def test_security_response_headers_are_not_queued_or_injected_for_websocket() -> None:
    sent: list[Message] = []
    existing = (b"x-existing", b"value")

    async def app(scope: Scope, _receive: Receive, send: Send) -> None:
        queue_security_response_header(scope, (b"set-cookie", b"binding=secret"))
        await send({"type": "websocket.accept", "subprotocol": None, "headers": [existing]})

    async def capture(message: Message) -> None:
        sent.append(message)

    wrapper = SecurityMiddlewareWrapper(config=SecurityRuntimeConfig(registry=AuthenticationRegistry()))(app)
    scope = _scope("websocket")
    await wrapper(scope, _receive, capture)

    assert sent == [{"type": "websocket.accept", "subprotocol": None, "headers": [existing]}]


async def test_security_middleware_wrapper_builds_uncached_closures_and_delegates_handle() -> None:
    factory = SecurityMiddlewareWrapper(config=SecurityRuntimeConfig(registry=AuthenticationRegistry()))
    assert not hasattr(factory, "_wrapped_apps")
    assert not hasattr(authentication, "apply_route_headers_override")

    calls: list[str] = []

    async def app_a(_scope: Scope, _receive: Receive, send: Send) -> None:
        calls.append("a")
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b""})

    async def app_b(_scope: Scope, _receive: Receive, send: Send) -> None:
        calls.append("b")
        await send({"type": "http.response.start", "status": 204, "headers": []})
        await send({"type": "http.response.body", "body": b""})

    wrapped_a = factory(app_a)
    wrapped_b = factory(app_b)
    assert wrapped_a is not wrapped_b
    assert not hasattr(factory, "_wrapped_apps")

    sent: list[Message] = []
    original_start: Message = {"type": "http.response.start", "status": 200, "headers": []}

    async def app_passthrough(_scope: Scope, _receive: Receive, send: Send) -> None:
        await send(original_start)

    async def capture(message: Message) -> None:
        sent.append(message)

    await wrapped_a(_scope(), _receive, capture)
    await wrapped_b(_scope(), _receive, capture)
    await factory.handle(_scope(), _receive, capture, app_a)
    sent.clear()
    await factory(app_passthrough)(_scope(), _receive, capture)

    assert calls == ["a", "b", "a"]
    assert sent[0] is original_start


@pytest.mark.parametrize(
    ("limit", "window", "operation", "cost"),
    [
        (1, timedelta(seconds=1), None, 1),
        (1_000_000, timedelta(days=1), "x" * 512, 1_000),
        (10, timedelta(minutes=5), "auth.login", 2),
    ],
)
def test_rate_limit_rule_accepts_valid_boundaries(
    limit: int, window: timedelta, operation: str | None, cost: int
) -> None:
    rule = RateLimitRule(limit=limit, window=window, operation=operation, cost=cost)
    assert rule.limit == limit
    assert rule.window == window
    assert rule.operation == operation
    assert rule.cost == cost
    assert "RateLimitRule" in authentication.__all__


@pytest.mark.parametrize(
    ("kwargs", "match"),
    [
        ({"limit": 0, "window": timedelta(seconds=10)}, "Rate limit must be a positive bounded integer"),
        ({"limit": -1, "window": timedelta(seconds=10)}, "Rate limit must be a positive bounded integer"),
        ({"limit": 1_000_001, "window": timedelta(seconds=10)}, "Rate limit must be a positive bounded integer"),
        ({"limit": True, "window": timedelta(seconds=10)}, "Rate limit must be a positive bounded integer"),
        ({"limit": 10, "window": 10}, "Rate limit window must be positive whole seconds"),
        ({"limit": 10, "window": timedelta(0)}, "Rate limit window must be positive whole seconds"),
        ({"limit": 10, "window": timedelta(seconds=-1)}, "Rate limit window must be positive whole seconds"),
        ({"limit": 10, "window": timedelta(days=1, seconds=1)}, "Rate limit window must be positive whole seconds"),
        (
            {"limit": 10, "window": timedelta(seconds=1, microseconds=1)},
            "Rate limit window must be positive whole seconds",
        ),
        ({"limit": 10, "window": timedelta(seconds=10), "operation": ""}, "Rate limit operation"),
        ({"limit": 10, "window": timedelta(seconds=10), "operation": "   "}, "Rate limit operation"),
        ({"limit": 10, "window": timedelta(seconds=10), "operation": "a" * 513}, "Rate limit operation"),
        ({"limit": 10, "window": timedelta(seconds=10), "operation": 42}, "Rate limit operation"),
        ({"limit": 10, "window": timedelta(seconds=10), "cost": 0}, "Rate limit cost"),
        ({"limit": 10, "window": timedelta(seconds=10), "cost": -1}, "Rate limit cost"),
        ({"limit": 10, "window": timedelta(seconds=10), "cost": 1_001}, "Rate limit cost"),
        ({"limit": 10, "window": timedelta(seconds=10), "cost": False}, "Rate limit cost"),
    ],
)
def test_rate_limit_rule_rejects_invalid_values(kwargs: dict[str, Any], match: str) -> None:
    with pytest.raises(ImproperlyConfiguredException, match=match):
        RateLimitRule(**kwargs)


async def test_evaluator_rejects_legacy_required_kwarg() -> None:
    evaluator, _, _, _ = _evaluator([], [])
    with pytest.raises(TypeError):
        await evaluator.evaluate(_CONNECTION, NullSessionHandle(), required=True)  # type: ignore[call-arg]


def _success(
    mechanism: str,
    slot: str,
    *,
    grants: AuthorizationSnapshot | None = None,
    restrictions: CredentialRestrictions | None = None,
) -> Authenticated[str]:
    return Authenticated(
        claims=mechanism,
        evidence=AuthenticationEvidence(mechanism=mechanism, slot=slot, authenticated_at=_NOW),
        grants=grants or AuthorizationSnapshot(),
        restrictions=restrictions or CredentialRestrictions(),
    )


def _evaluator(
    definitions: list[tuple[str, object, object, Principal[object]]],
    events: list[str],
    *,
    authorization_resolver: object | None = None,
) -> "tuple[_AuthenticationEvaluator[object], list[_Slot], list[_Authenticator], list[_Resolver]]":
    slots: list[_Slot] = []
    authenticators: list[_Authenticator] = []
    resolvers: list[_Resolver] = []
    mechanisms: list[AuthenticationMechanism[str, str, object]] = []
    for name, extraction, outcome, principal in definitions:
        slot = _Slot(f"slot-{name}", extraction, events)
        authenticator = _Authenticator(name, slot.name, outcome, events)
        resolver = _Resolver(principal, name, events)
        slots.append(slot)
        authenticators.append(authenticator)
        resolvers.append(resolver)
        mechanisms.append(
            AuthenticationMechanism(
                authenticator=authenticator,  # type: ignore[arg-type]
                resolver=resolver,
            )
        )
    registry = AuthenticationRegistry(  # type: ignore[arg-type]
        slots=slots, mechanisms=mechanisms, authorization_resolver=authorization_resolver
    )
    return registry.evaluator(), slots, authenticators, resolvers


def _policy_evaluator(
    presented: set[str], *, different_subject: str | None = None
) -> "tuple[_AuthenticationEvaluator[object], PolicyCompiler[object], list[_Slot]]":
    events: list[str] = []
    slots: list[_Slot] = []
    mechanisms: list[AuthenticationMechanism[str, str, object]] = []
    for name in ("a", "b", "c"):
        slot = _Slot(f"slot-{name}", PresentedCredential(name) if name in presented else NoCredentials(), events)
        authenticator = _Authenticator(
            name, slot.name, _success(name, slot.name), events, participates_by_default=name != "c"
        )
        principal_id = "user-2" if name == different_subject else "user-1"
        slots.append(slot)
        mechanisms.append(
            AuthenticationMechanism(
                authenticator=authenticator,  # type: ignore[arg-type]
                resolver=_Resolver(Principal(id=principal_id), name, events),
            )
        )
    registry = AuthenticationRegistry(slots=slots, mechanisms=mechanisms)  # type: ignore[arg-type]
    return registry.evaluator(), PolicyCompiler(registry), slots


@pytest.mark.parametrize(
    "case",
    [
        (required(), {"a"}, True, True),
        (required(), {"c"}, False, False),
        (any_of("a", "c"), {"c"}, True, True),
        (any_of("a", "b"), {"c"}, False, False),
        (all_of("a", "b"), {"a"}, False, False),
        (all_of("a", "b"), {"a", "b"}, True, True),
        (at_least(2, "a", "b", "c"), {"a", "c"}, True, True),
        (at_least(2, "a", "b", "c"), {"a"}, False, False),
        (optional(required("a")), set(), True, False),
        (optional(required("a")), {"c"}, False, False),
    ],
)
async def test_compiled_policy_runtime_truth_table(case: tuple[AuthenticationPolicy, set[str], bool, bool]) -> None:
    policy, presented, accepted, authenticated = case
    evaluator, compiler, slots = _policy_evaluator(presented)
    plan = compiler.compile(policy)

    if accepted:
        principal, _ = await evaluator.evaluate(_CONNECTION, NullSessionHandle(), plan=plan)
        assert principal.is_authenticated is authenticated
    else:
        with pytest.raises(NotAuthorizedException, match="Authentication required"):
            await evaluator.evaluate(_CONNECTION, NullSessionHandle(), plan=plan)
    assert [slot.calls for slot in slots] == [1, 1, 1]


def test_policy_compiler_is_deterministic_cached_and_preserves_forced_csrf() -> None:
    _, compiler, slots = _policy_evaluator(set())
    policy = at_least(2, "c", "a", "b")

    first = compiler.compile(policy)
    second = compiler.compile(at_least(2, "b", "c", "a"))
    third = compiler.compile(policy)
    public_plan = compiler.compile(public(), csrf_required=True)

    assert first is second is third
    assert first.alternatives == (
        (mechanism("a"), mechanism("b")),
        (mechanism("a"), mechanism("c")),
        (mechanism("b"), mechanism("c")),
    )
    assert not public_plan.authenticate
    assert public_plan.csrf_required is True
    assert [slot.calls for slot in slots] == [0, 0, 0]


async def test_exclude_compiled_plan_skips_all_credential_work() -> None:
    evaluator, compiler, slots = _policy_evaluator({"a", "b", "c"})

    plan = compiler.compile(exclude())
    principal, context = await evaluator.evaluate(_CONNECTION, NullSessionHandle(), plan=plan)

    assert plan.authenticate is False
    assert plan.bypass_authentication is True
    assert not principal.is_authenticated
    assert context.evidence == ()
    assert [slot.calls for slot in slots] == [0, 0, 0]


async def test_public_compiled_plan_skips_all_credential_work() -> None:
    evaluator, compiler, slots = _policy_evaluator({"a", "b", "c"})

    principal, context = await evaluator.evaluate(_CONNECTION, NullSessionHandle(), plan=compiler.compile(public()))

    assert not principal.is_authenticated
    assert context.evidence == ()
    assert [slot.calls for slot in slots] == [0, 0, 0]


async def test_nonqualifying_credentials_still_merge_or_reject_different_subjects() -> None:
    evaluator, compiler, _ = _policy_evaluator({"a", "c"})

    principal, context = await evaluator.evaluate(
        _CONNECTION, NullSessionHandle(), plan=compiler.compile(required("a"))
    )

    assert principal.id == "user-1"
    assert tuple(evidence.mechanism for evidence in context.evidence) == ("a", "c")

    evaluator, compiler, _ = _policy_evaluator({"a", "c"}, different_subject="c")
    with pytest.raises(NotAuthorizedException, match="Authentication required"):
        await evaluator.evaluate(_CONNECTION, NullSessionHandle(), plan=compiler.compile(required("a")))


@pytest.mark.parametrize(
    ("policy", "match"),
    [(required("missing"), "undefined authentication mechanism"), (required(), "default-participating")],
)
def test_policy_compiler_rejects_unresolvable_required_policy(policy: AuthenticationPolicy, match: str) -> None:
    registry: AuthenticationRegistry[object] = AuthenticationRegistry()

    with pytest.raises(ImproperlyConfiguredException, match=match):
        PolicyCompiler(registry).compile(policy)


def test_policy_compiler_rejects_foreign_policy_subclasses() -> None:
    class _ForeignPolicy(AuthenticationPolicy):
        pass

    with pytest.raises(ImproperlyConfiguredException, match="policy helper"):
        PolicyCompiler(AuthenticationRegistry()).compile(_ForeignPolicy())


async def test_no_credentials_required_rejects_and_optional_remains_anonymous() -> None:
    events: list[str] = []
    evaluator, slots, authenticators, resolvers = _evaluator(
        [("local", NoCredentials(), NoCredentials(), Principal(id="unused"))], events
    )

    with pytest.raises(NotAuthorizedException, match="Authentication required"):
        await evaluator.evaluate(
            _CONNECTION, NullSessionHandle(), plan=SecurityRuntimePlan(authenticate=True, required=True)
        )
    principal, context = await evaluator.evaluate(
        _CONNECTION, NullSessionHandle(), plan=SecurityRuntimePlan(authenticate=True, required=False)
    )

    assert not principal.is_authenticated
    assert context.evidence == ()
    assert [slot.calls for slot in slots] == [2]
    assert [authenticator.calls for authenticator in authenticators] == [0]
    assert [resolver.calls for resolver in resolvers] == [0]


async def test_one_valid_credential_resolves_once() -> None:
    events: list[str] = []
    principal = Principal(id="user-1")
    evaluator, slots, authenticators, resolvers = _evaluator(
        [("local", PresentedCredential("token"), _success("local", "slot-local"), principal)], events
    )

    resolved, context = await evaluator.evaluate(
        _CONNECTION, NullSessionHandle(), plan=SecurityRuntimePlan(authenticate=True, required=True)
    )

    assert resolved is principal
    assert context.evidence[0].mechanism == "local"
    assert [slot.calls for slot in slots] == [1]
    assert [authenticator.calls for authenticator in authenticators] == [1]
    assert [resolver.calls for resolver in resolvers] == [1]
    assert events == ["extract:slot-local", "authenticate:local", "resolve:local"]


async def test_malformed_extraction_is_terminal() -> None:
    events: list[str] = []
    evaluator, slots, authenticators, resolvers = _evaluator(
        [("local", InvalidCredentials(), NoCredentials(), Principal(id="unused"))], events
    )

    with pytest.raises(NotAuthorizedException, match="Authentication required"):
        await evaluator.evaluate(
            _CONNECTION, NullSessionHandle(), plan=SecurityRuntimePlan(authenticate=True, required=False)
        )

    assert [slot.calls for slot in slots] == [1]
    assert [authenticator.calls for authenticator in authenticators] == [0]
    assert [resolver.calls for resolver in resolvers] == [0]


async def test_presented_slot_without_authenticator_is_terminal() -> None:
    events: list[str] = []
    slot = _Slot("unowned", PresentedCredential("token"), events)
    registry: AuthenticationRegistry[object] = AuthenticationRegistry(
        slots=[slot],
        mechanisms=(),  # type: ignore[list-item]
    )
    evaluator = registry.evaluator()

    with pytest.raises(NotAuthorizedException, match="Authentication required"):
        await evaluator.evaluate(
            _CONNECTION, NullSessionHandle(), plan=SecurityRuntimePlan(authenticate=True, required=False)
        )

    assert slot.calls == 1


@pytest.mark.parametrize("order", ["forward", "reverse"])
async def test_valid_plus_invalid_is_terminal_in_either_order(order: str) -> None:
    events: list[str] = []
    definitions = [
        ("valid", PresentedCredential("valid"), _success("valid", "slot-valid"), Principal(id="user-1")),
        ("invalid", PresentedCredential("invalid"), InvalidCredentials(), Principal(id="unused")),
    ]
    if order == "reverse":
        definitions.reverse()
    evaluator, slots, authenticators, resolvers = _evaluator(definitions, events)

    with pytest.raises(NotAuthorizedException, match="Authentication required"):
        await evaluator.evaluate(
            _CONNECTION, NullSessionHandle(), plan=SecurityRuntimePlan(authenticate=True, required=False)
        )

    assert [slot.calls for slot in slots] == [1, 1]
    assert [authenticator.calls for authenticator in authenticators] == [1, 1]
    assert [resolver.calls for resolver in resolvers] == [0, 0]


@pytest.mark.parametrize("order", ["forward", "reverse"])
async def test_valid_plus_unavailable_returns_503_in_either_order(order: str) -> None:
    events: list[str] = []
    definitions = [
        ("valid", PresentedCredential("valid"), _success("valid", "slot-valid"), Principal(id="user-1")),
        (
            "unavailable",
            PresentedCredential("unavailable"),
            VerificationUnavailable(retry_after=30),
            Principal(id="unused"),
        ),
    ]
    if order == "reverse":
        definitions.reverse()
    evaluator, slots, authenticators, resolvers = _evaluator(definitions, events)

    with pytest.raises(ServiceUnavailableException, match="Authentication service unavailable"):
        await evaluator.evaluate(
            _CONNECTION, NullSessionHandle(), plan=SecurityRuntimePlan(authenticate=True, required=False)
        )

    assert [slot.calls for slot in slots] == [1, 1]
    assert [authenticator.calls for authenticator in authenticators] == [1, 1]
    assert [resolver.calls for resolver in resolvers] == [0, 0]


async def test_different_subjects_reject_after_single_resolution_each() -> None:
    events: list[str] = []
    evaluator, _, _, resolvers = _evaluator(
        [
            ("a", PresentedCredential("a"), _success("a", "slot-a"), Principal(id="user-1")),
            ("b", PresentedCredential("b"), _success("b", "slot-b"), Principal(id="user-2")),
        ],
        events,
    )

    with pytest.raises(NotAuthorizedException, match="Authentication required"):
        await evaluator.evaluate(
            _CONNECTION, NullSessionHandle(), plan=SecurityRuntimePlan(authenticate=True, required=True)
        )

    assert [resolver.calls for resolver in resolvers] == [1, 1]


async def test_authenticated_outcome_cannot_resolve_to_anonymous() -> None:
    events: list[str] = []
    evaluator, _, _, resolvers = _evaluator(
        [("local", PresentedCredential("token"), _success("local", "slot-local"), Principal[object].anonymous())],
        events,
    )

    with pytest.raises(NotAuthorizedException, match="Authentication required"):
        await evaluator.evaluate(
            _CONNECTION, NullSessionHandle(), plan=SecurityRuntimePlan(authenticate=True, required=True)
        )

    assert [resolver.calls for resolver in resolvers] == [1]


async def test_explicit_participant_set_controls_required_satisfaction() -> None:
    events: list[str] = []
    evaluator, _, _, _ = _evaluator(
        [("local", PresentedCredential("token"), _success("local", "slot-local"), Principal(id="user-1"))], events
    )

    with pytest.raises(NotAuthorizedException, match="Authentication required"):
        await evaluator.evaluate(
            _CONNECTION,
            NullSessionHandle(),
            plan=SecurityRuntimePlan(authenticate=True, required=True, participant_names=frozenset({"other"})),
        )
    principal, _ = await evaluator.evaluate(
        _CONNECTION,
        NullSessionHandle(),
        plan=SecurityRuntimePlan(authenticate=True, required=True, participant_names=frozenset({"local"})),
    )

    assert principal.id == "user-1"


async def test_same_subject_merges_evidence_and_grants_in_order() -> None:
    events: list[str] = []
    evaluator, _, _, _ = _evaluator(
        [
            (
                "a",
                PresentedCredential("a"),
                _success(
                    "a",
                    "slot-a",
                    grants=AuthorizationSnapshot(
                        scopes={"read"},
                        roles={"member"},
                        capabilities={"reports.view"},
                        tenant_roles={"tenant-1": {"member"}},
                        tenant_ids={"tenant-1"},
                        resources={ResourcePermission(resource="report-1", scopes={"read"})},
                        attributes={"source-a": True},
                    ),
                ),
                Principal(id="user-1", display_name="First"),
            ),
            (
                "b",
                PresentedCredential("b"),
                _success(
                    "b",
                    "slot-b",
                    grants=AuthorizationSnapshot(
                        scopes={"write"},
                        roles={"admin"},
                        capabilities={"reports.export"},
                        tenant_roles={"tenant-1": {"owner"}, "tenant-2": {"member"}},
                        tenant_ids={"tenant-2"},
                        resources={ResourcePermission(resource="report-2", scopes={"write"})},
                        attributes={"source-b": True},
                    ),
                ),
                Principal(id="user-1", display_name="Second"),
            ),
        ],
        events,
    )

    principal, context = await evaluator.evaluate(
        _CONNECTION, NullSessionHandle(), plan=SecurityRuntimePlan(authenticate=True, required=True)
    )

    assert principal.display_name == "First"
    assert tuple(evidence.mechanism for evidence in context.evidence) == ("a", "b")
    assert context.authorization.scopes == frozenset({"read", "write"})
    assert context.authorization.roles == frozenset({"member", "admin"})
    assert context.authorization.capabilities == frozenset({"reports.view", "reports.export"})
    assert context.authorization.tenant_roles == {
        "tenant-1": frozenset({"member", "owner"}),
        "tenant-2": frozenset({"member"}),
    }
    assert context.authorization.tenant_ids == frozenset({"tenant-1", "tenant-2"})
    assert context.authorization.resources == frozenset({
        ResourcePermission(resource="report-1", scopes={"read"}),
        ResourcePermission(resource="report-2", scopes={"write"}),
    })
    assert context.authorization.attributes == {"source-a": True, "source-b": True}


def _authorization_for_dimension(dimension: str) -> AuthorizationSnapshot:
    if dimension == "tenant_ids":
        return AuthorizationSnapshot(tenant_roles={"a": {"member"}, "b": {"member"}, "c": {"member"}})
    return AuthorizationSnapshot(**{dimension: {"a", "b", "c"}})


@pytest.mark.parametrize("dimension", ["scopes", "roles", "capabilities", "tenant_ids"])
@pytest.mark.parametrize(
    ("bounds", "expected"),
    [
        ((None, None), {"a", "b", "c"}),
        ((None, frozenset()), set()),
        ((frozenset({"a", "b", "c"}), frozenset({"a", "b", "c"})), {"a", "b", "c"}),
        ((frozenset({"a", "b"}), None), {"a", "b"}),
        ((frozenset({"a", "b", "c", "d"}), None), {"a", "b", "c"}),
        ((frozenset({"a", "b"}), frozenset({"b", "c"})), {"b"}),
        ((frozenset({"a"}), frozenset({"c"})), set()),
    ],
)
async def test_restriction_intersection_truth_table(
    dimension: str, bounds: tuple[frozenset[str] | None, frozenset[str] | None], expected: set[str]
) -> None:
    events: list[str] = []
    restrictions_a = CredentialRestrictions(**{dimension: bounds[0]})
    restrictions_b = CredentialRestrictions(**{dimension: bounds[1]})
    evaluator, _, _, _ = _evaluator(
        [
            (
                "a",
                PresentedCredential("a"),
                _success("a", "slot-a", grants=_authorization_for_dimension(dimension), restrictions=restrictions_a),
                Principal(id="user-1"),
            ),
            (
                "b",
                PresentedCredential("b"),
                _success("b", "slot-b", restrictions=restrictions_b),
                Principal(id="user-1"),
            ),
        ],
        events,
    )

    _, context = await evaluator.evaluate(
        _CONNECTION, NullSessionHandle(), plan=SecurityRuntimePlan(authenticate=True, required=True)
    )

    if dimension == "tenant_ids":
        actual = set(context.authorization.tenant_roles)
    else:
        actual = set(getattr(context.authorization, dimension))
    assert actual == expected


@pytest.mark.parametrize(
    ("bounds", "expected"),
    [
        (None, {"report-1": {"read", "write"}, "report-2": {"view"}}),
        (frozenset(), {}),
        (
            frozenset({
                ResourcePermission(resource="report-1", scopes={"read"}),
                ResourcePermission(resource="report-3", scopes={"admin"}),
            }),
            {"report-1": {"read"}},
        ),
        (frozenset({ResourcePermission(resource="missing", scopes={"read"})}), {}),
    ],
)
def test_resource_restriction_truth_table(
    bounds: frozenset[ResourcePermission] | None, expected: dict[str, set[str]]
) -> None:
    snapshot = AuthorizationSnapshot(
        resources={
            ResourcePermission(resource="report-1", scopes={"read", "write"}),
            ResourcePermission(resource="report-2", scopes={"view"}),
        }
    )

    effective = resolve_authorization(snapshot, (CredentialRestrictions(resources=bounds),))

    assert {permission.resource: set(permission.scopes) for permission in effective.resources} == expected


@pytest.mark.parametrize(
    ("role_bound", "expected"),
    [
        (frozenset({"member"}), {"tenant-1": frozenset({"member"}), "tenant-2": frozenset({"member"})}),
        (frozenset({"auditor"}), {}),
        (None, {"tenant-1": frozenset({"admin", "member"}), "tenant-2": frozenset({"member"})}),
    ],
    ids=["narrows-every-tenant", "drops-empty-grants", "unbounded-preserves-tenant-roles"],
)
def test_resolve_authorization_narrows_tenant_roles_with_credential_role_bound(
    role_bound: frozenset[str] | None, expected: dict[str, frozenset[str]]
) -> None:
    snapshot = AuthorizationSnapshot(
        roles=frozenset({"admin", "member"}),
        tenant_roles={"tenant-2": frozenset({"member"}), "tenant-1": frozenset({"admin", "member"})},
    )

    effective = resolve_authorization(snapshot, (CredentialRestrictions(roles=role_bound),))

    assert effective.tenant_roles == expected


async def test_tenant_role_guard_denies_role_removed_by_credential_ceiling() -> None:
    events: list[str] = []
    evaluator, _, _, _ = _evaluator(
        [
            (
                "local",
                PresentedCredential("token"),
                _success("local", "slot-local", restrictions=CredentialRestrictions(roles=frozenset({"member"}))),
                Principal(id="user-1"),
            )
        ],
        events,
        authorization_resolver=_AuthorizationResolver(
            AuthorizationSnapshot(
                roles=frozenset({"admin", "member"}), tenant_roles={"tenant-1": frozenset({"admin", "member"})}
            ),
            events,
        ),
    )
    principal, context = await evaluator.evaluate(
        _CONNECTION, NullSessionHandle(), plan=SecurityRuntimePlan(authenticate=True, required=True)
    )
    connection = cast(
        "ASGIConnection[Any, Any, Any, Any]",
        SimpleNamespace(user=principal, auth=context, path_params={"tenant_id": "tenant-1"}),
    )

    decision = requires_tenant_role(roles={"admin"}).decide(connection)

    assert not decision.granted
    assert decision.code == "missing_tenant_role"


async def test_application_authorization_is_resolved_once_then_narrowed_by_all_credentials() -> None:
    events: list[str] = []
    application = AuthorizationSnapshot(
        scopes={"read", "write"},
        tenant_roles={"tenant-1": {"member"}, "tenant-2": {"owner"}},
        tenant_ids={"tenant-1"},
        resources={ResourcePermission(resource="report-1", scopes={"read", "write"})},
    )
    authorization_resolver = _AuthorizationResolver(application, events)
    evaluator, _, _, _ = _evaluator(
        [
            (
                "api-key",
                PresentedCredential("key"),
                _success(
                    "api-key",
                    "slot-api-key",
                    grants=AuthorizationSnapshot(scopes={"manufactured"}, tenant_roles={"missing": {"owner"}}),
                    restrictions=CredentialRestrictions(
                        scopes={"read"},
                        tenant_ids={"tenant-1", "missing"},
                        resources=frozenset({ResourcePermission(resource="report-1", scopes={"read"})}),
                    ),
                ),
                Principal(id="user-1"),
            ),
            (
                "rpt",
                PresentedCredential("token"),
                _success(
                    "rpt",
                    "slot-rpt",
                    restrictions=CredentialRestrictions(
                        tenant_ids={"tenant-1", "missing"},
                        resources=frozenset({
                            ResourcePermission(resource="report-1", scopes={"write"}),
                            ResourcePermission(resource="missing", scopes={"admin"}),
                        }),
                    ),
                ),
                Principal(id="user-1"),
            ),
        ],
        events,
        authorization_resolver=authorization_resolver,
    )

    _, context = await evaluator.evaluate(
        _CONNECTION, NullSessionHandle(), plan=SecurityRuntimePlan(authenticate=True, required=True)
    )

    assert authorization_resolver.calls == 1
    assert context.authorization.scopes == frozenset({"read"})
    assert context.authorization.tenant_roles == {"tenant-1": frozenset({"member"})}
    assert context.authorization.tenant_ids == frozenset({"tenant-1"})
    assert context.authorization.resources == frozenset({ResourcePermission(resource="report-1", scopes=frozenset())})
    assert "manufactured" not in context.authorization.scopes
    assert events[-1] == "authorize:user-1"


@pytest.mark.parametrize(
    ("resolution", "error"),
    [(InvalidCredentials(), NotAuthorizedException), (VerificationUnavailable(), ServiceUnavailableException)],
)
async def test_authorization_resolution_preserves_structured_failure(
    resolution: object, error: type[Exception]
) -> None:
    events: list[str] = []
    evaluator, _, _, _ = _evaluator(
        [("a", PresentedCredential("a"), _success("a", "slot-a"), Principal(id="user-1"))],
        events,
        authorization_resolver=StaticAuthorizationResolver(resolution),  # type: ignore[arg-type]
    )

    with pytest.raises(error):
        await evaluator.evaluate(
            _CONNECTION, NullSessionHandle(), plan=SecurityRuntimePlan(authenticate=True, required=True)
        )


async def test_static_resolvers_supply_the_configured_happy_path() -> None:
    events: list[str] = []
    principal = Principal(id="user-1")
    snapshot = AuthorizationSnapshot(scopes={"reports:read"})
    identity_resolver: StaticIdentityResolver[str, object] = StaticIdentityResolver(principal)
    authorization_resolver: StaticAuthorizationResolver[object] = StaticAuthorizationResolver(snapshot)
    registry = AuthenticationRegistry(  # type: ignore[arg-type]
        slots=[_Slot("slot-a", PresentedCredential("a"), events)],
        mechanisms=[
            AuthenticationMechanism(
                authenticator=_Authenticator("a", "slot-a", _success("a", "slot-a"), events), resolver=identity_resolver
            )
        ],
        authorization_resolver=authorization_resolver,
    )

    assert await identity_resolver.resolve("claims-not-retained") is principal
    assert await authorization_resolver.resolve(principal) is snapshot
    resolved_principal, context = await registry.evaluator().evaluate(
        _CONNECTION, NullSessionHandle(), plan=SecurityRuntimePlan(authenticate=True, required=True)
    )

    assert resolved_principal is principal
    assert context.authorization == snapshot


def test_registry_rejects_malformed_authorization_resolver() -> None:
    with pytest.raises(ImproperlyConfiguredException, match="Authorization resolver"):
        AuthenticationRegistry(authorization_resolver=object())  # type: ignore[arg-type]


async def test_presented_credential_cannot_normalize_back_to_missing() -> None:
    events: list[str] = []
    evaluator, _, authenticators, resolvers = _evaluator(
        [("local", PresentedCredential("token"), NoCredentials(), Principal(id="unused"))], events
    )

    with pytest.raises(NotAuthorizedException, match="Authentication required"):
        await evaluator.evaluate(
            _CONNECTION, NullSessionHandle(), plan=SecurityRuntimePlan(authenticate=True, required=False)
        )

    assert [authenticator.calls for authenticator in authenticators] == [1]
    assert [resolver.calls for resolver in resolvers] == [0]


async def test_identity_resolution_unavailable_wins_over_invalid_after_all_resolvers_run() -> None:
    events: list[str] = []
    evaluator, _, _, resolvers = _evaluator(
        [
            ("a", PresentedCredential("a"), _success("a", "slot-a"), Principal(id="unused-a")),
            ("b", PresentedCredential("b"), _success("b", "slot-b"), Principal(id="unused-b")),
        ],
        events,
    )
    resolvers[0].principal = cast("Principal[object]", InvalidCredentials())
    resolvers[1].principal = cast("Principal[object]", VerificationUnavailable())

    with pytest.raises(ServiceUnavailableException, match="service unavailable"):
        await evaluator.evaluate(
            _CONNECTION, NullSessionHandle(), plan=SecurityRuntimePlan(authenticate=True, required=True)
        )

    assert [resolver.calls for resolver in resolvers] == [1, 1]


@pytest.mark.parametrize("order", ["forward", "reverse"])
async def test_resolver_without_identity_contributes_no_principal_or_evidence(order: str) -> None:
    events: list[str] = []
    definitions: list[tuple[str, object, object, Principal[object]]] = [
        ("a", PresentedCredential("a"), _success("a", "slot-a"), Principal(id="unused")),
        ("b", PresentedCredential("b"), _success("b", "slot-b"), Principal(id="user-1")),
    ]
    if order == "reverse":
        definitions.reverse()
    evaluator, _, _, resolvers = _evaluator(definitions, events)
    silent = next(resolver for resolver in resolvers if resolver.name == "a")
    silent.principal = cast("Principal[object]", NoCredentials())

    principal, context = await evaluator.evaluate(
        _CONNECTION, NullSessionHandle(), plan=SecurityRuntimePlan(authenticate=True, required=True)
    )

    assert principal.id == "user-1"
    assert tuple(evidence.mechanism for evidence in context.evidence) == ("b",)
    assert [resolver.calls for resolver in resolvers] == [1, 1]


@pytest.mark.parametrize(("required_plan", "authenticated"), [(True, None), (False, False)])
async def test_resolver_without_identity_alone_is_treated_as_unauthenticated(
    required_plan: bool,  # noqa: FBT001
    authenticated: bool | None,  # noqa: FBT001
) -> None:
    events: list[str] = []
    evaluator, _, _, resolvers = _evaluator(
        [("a", PresentedCredential("a"), _success("a", "slot-a"), Principal(id="unused"))], events
    )
    resolvers[0].principal = cast("Principal[object]", NoCredentials())

    if required_plan:
        with pytest.raises(NotAuthorizedException, match="Authentication required"):
            await evaluator.evaluate(
                _CONNECTION, NullSessionHandle(), plan=SecurityRuntimePlan(authenticate=True, required=True)
            )
    else:
        principal, context = await evaluator.evaluate(
            _CONNECTION, NullSessionHandle(), plan=SecurityRuntimePlan(authenticate=True, required=False)
        )
        assert principal.is_authenticated is authenticated
        assert context.evidence == ()


@pytest.mark.parametrize(
    ("other", "error"),
    [(InvalidCredentials(), NotAuthorizedException), (VerificationUnavailable(), ServiceUnavailableException)],
)
async def test_resolver_without_identity_does_not_mask_another_failed_credential(
    other: object, error: type[Exception]
) -> None:
    events: list[str] = []
    evaluator, _, _, resolvers = _evaluator(
        [
            ("a", PresentedCredential("a"), _success("a", "slot-a"), Principal(id="unused")),
            ("b", PresentedCredential("b"), other, Principal(id="user-1")),
        ],
        events,
    )
    resolvers[0].principal = cast("Principal[object]", NoCredentials())

    with pytest.raises(error):
        await evaluator.evaluate(
            _CONNECTION, NullSessionHandle(), plan=SecurityRuntimePlan(authenticate=True, required=True)
        )


class _RaisingSlot:
    name = "slot-local"

    def extract(self, _connection: object) -> object:
        raise RuntimeError


class _RaisingAuthenticator:
    name = "local"
    slot = "slot-local"
    participates_by_default = True

    async def authenticate(self, _credential: str, _connection: object) -> object:
        raise RuntimeError


class _RaisingResolver:
    async def resolve(self, _claims: str) -> object:
        raise RuntimeError


class _RaisingAuthorizationResolver:
    async def resolve(self, _principal: Principal[object]) -> object:
        raise RuntimeError


@pytest.mark.parametrize("port", ["slot", "authenticator", "identity_resolver", "authorization_resolver"])
async def test_raising_application_port_fails_closed_as_unavailable(port: str) -> None:
    events: list[str] = []
    slot: object = _Slot("slot-local", PresentedCredential("token"), events)
    authenticator: object = _Authenticator("local", "slot-local", _success("local", "slot-local"), events)
    resolver: object = _Resolver(Principal(id="user-1"), "local", events)
    authorization_resolver: object | None = None
    if port == "slot":
        slot = _RaisingSlot()
    elif port == "authenticator":
        authenticator = _RaisingAuthenticator()
    elif port == "identity_resolver":
        resolver = _RaisingResolver()
    else:
        authorization_resolver = _RaisingAuthorizationResolver()
    registry = AuthenticationRegistry(  # type: ignore[arg-type]
        slots=[slot],
        mechanisms=[AuthenticationMechanism(authenticator=authenticator, resolver=resolver)],  # type: ignore[arg-type]
        authorization_resolver=authorization_resolver,
    )

    with pytest.raises(ServiceUnavailableException, match="Authentication service unavailable"):
        await registry.evaluator().evaluate(
            _CONNECTION, NullSessionHandle(), plan=SecurityRuntimePlan(authenticate=True, required=True)
        )


class _RecordingStore:
    def __init__(self, *, results: list[tuple[int, int]] | None = None, fail: bool = False) -> None:
        self.calls: list[tuple[str, str, int, int]] = []
        self.results = list(results or ())
        self.fail = fail

    async def increment(self, namespace: str, key: str, *, window_seconds: int, cost: int = 1) -> tuple[int, int]:
        self.calls.append((namespace, key, window_seconds, cost))
        if self.fail:
            msg = "boom"
            raise RuntimeError(msg)
        if self.results:
            return self.results.pop(0)
        return (1, 60)


async def _noop_app(_scope: Scope, _receive: Receive, _send: Send) -> None:
    return None


async def _noop_receive() -> Message:
    return cast("Message", {"type": "http.request", "body": b"", "more_body": False})


async def _noop_send(_message: Message) -> None:
    return None


def _http_scope(
    *,
    path: str = "/items",
    method: str = "GET",
    client: tuple[str, int] | None = ("203.0.113.10", 1234),
    handler_path: str | None = "/items/{item_id}",
) -> Scope:
    handler: object = SimpleNamespace(path=handler_path) if handler_path is not None else SimpleNamespace()
    scope: dict[str, object] = {
        "type": "http",
        "asgi": {"spec_version": "2.0", "version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": "https",
        "path": path,
        "raw_path": path.encode(),
        "query_string": b"",
        "headers": [],
        "route_handler": handler,
    }
    if client is not None:
        scope["client"] = client
    return cast("Scope", scope)


@pytest.mark.parametrize("key_by", ["ip", "subject", "ip_and_subject"])
def test_rate_limit_rule_accepts_valid_key_by_modes(key_by: str) -> None:
    rule = RateLimitRule(limit=5, window=timedelta(seconds=60), key_by=cast("Any", key_by))
    assert rule.key_by == key_by


@pytest.mark.parametrize("invalid_key_by", ["bad", "", "header", 123, ["ip"]])
def test_rate_limit_rule_rejects_invalid_key_by(invalid_key_by: object) -> None:
    with pytest.raises(
        ImproperlyConfiguredException, match="Rate limit key_by must be 'ip', 'subject', or 'ip_and_subject'"
    ):
        RateLimitRule(limit=5, window=timedelta(seconds=60), key_by=cast("Any", invalid_key_by))


def _auth_middleware(
    *, plan: SecurityRuntimePlan, store: Any = None, subject_id: str | None = None
) -> SecurityMiddleware[object]:
    events: list[str] = []
    if subject_id is None:
        registry: AuthenticationRegistry[object] = AuthenticationRegistry()
    else:
        registry = AuthenticationRegistry(  # type: ignore[arg-type]
            slots=[_Slot("slot-local", PresentedCredential("test-token-placeholder"), events)],
            mechanisms=[
                AuthenticationMechanism(
                    authenticator=_Authenticator("local", "slot-local", _success("local", "slot-local"), events),
                    resolver=_Resolver(Principal(id=subject_id), "local", events),
                )
            ],
        )
    config = SecurityRuntimeConfig(registry=registry, plan_lookup=lambda _scope: plan, store=store)
    return SecurityMiddleware(app=_noop_app, config=config)


@pytest.mark.parametrize("rate_limits", [None, False, ()])
async def test_middleware_skips_rate_limits_when_absent_or_disabled(rate_limits: Any) -> None:
    middleware = _auth_middleware(plan=SecurityRuntimePlan(authenticate=False, rate_limits=rate_limits))
    await middleware(_http_scope(), _noop_receive, _noop_send)


async def test_middleware_rate_limits_fail_closed_without_store() -> None:
    rule = RateLimitRule(limit=2, window=timedelta(seconds=60))
    middleware = _auth_middleware(plan=SecurityRuntimePlan(authenticate=False, rate_limits=(rule,)))
    with pytest.raises(ServiceUnavailableException, match="Rate limit service is unavailable"):
        await middleware(_http_scope(), _noop_receive, _noop_send)


async def test_middleware_rate_limits_fail_closed_when_store_raises() -> None:
    rule = RateLimitRule(limit=2, window=timedelta(seconds=60))
    store = _RecordingStore(fail=True)
    middleware = _auth_middleware(plan=SecurityRuntimePlan(authenticate=False, rate_limits=(rule,)), store=store)
    with pytest.raises(ServiceUnavailableException, match="Rate limit service is unavailable"):
        await middleware(_http_scope(), _noop_receive, _noop_send)


@pytest.mark.parametrize(
    ("key_by", "subject_id", "client", "handler_path", "operation", "expected_buckets"),
    [
        ("ip", None, ("203.0.113.10", 1234), "/items/{id}", None, 1),
        ("ip", None, None, None, "custom.op", 1),
        ("subject", "user-1", ("203.0.113.10", 1234), "/items/{id}", None, 1),
        ("subject", None, ("203.0.113.10", 1234), "/items/{id}", None, 1),
        ("ip_and_subject", "user-1", ("203.0.113.10", 1234), "/items/{id}", None, 2),
        ("ip_and_subject", None, ("203.0.113.10", 1234), "/items/{id}", None, 1),
    ],
)
async def test_middleware_rate_limits_bucket_modes_and_operations(  # noqa: PLR0917
    key_by: str,
    subject_id: str | None,
    client: tuple[str, int] | None,
    handler_path: str | None,
    operation: str | None,
    expected_buckets: int,
) -> None:
    rule = RateLimitRule(limit=2, window=timedelta(seconds=30), operation=operation, cost=2, key_by=cast("Any", key_by))
    store = _RecordingStore()
    called_require: list[bool] = []
    plan = SecurityRuntimePlan(
        authenticate=subject_id is not None,
        required=subject_id is not None,
        rate_limits=(rule,),
        require=(lambda _conn, _handler: called_require.append(True),),
    )
    middleware = _auth_middleware(plan=plan, store=store, subject_id=subject_id)

    await middleware(_http_scope(client=client, handler_path=handler_path), _noop_receive, _noop_send)

    assert len(store.calls) == expected_buckets
    assert all(ns == "rate_limit" and window == 30 and cost == 2 for ns, _key, window, cost in store.calls)
    assert called_require == [True]


async def test_middleware_rate_limits_raises_429_with_max_retry_after() -> None:
    rules = (
        RateLimitRule(limit=1, window=timedelta(seconds=60), operation="op-a"),
        RateLimitRule(limit=1, window=timedelta(seconds=120), operation="op-b"),
    )
    store = _RecordingStore(results=[(2, 7), (3, 42)])
    middleware = _auth_middleware(plan=SecurityRuntimePlan(authenticate=False, rate_limits=rules), store=store)

    with pytest.raises(TooManyRequestsException, match="Too many requests") as exc_info:
        await middleware(_http_scope(), _noop_receive, _noop_send)

    assert exc_info.value.headers == {"Retry-After": "42"}


async def test_middleware_rate_limits_with_memory_store_enforces_subject_isolation() -> None:
    rule = RateLimitRule(limit=1, window=timedelta(seconds=60), key_by="subject")
    store = resolve_security_store(MemoryStore())
    plan = SecurityRuntimePlan(authenticate=True, required=True, rate_limits=(rule,))
    user_a = _auth_middleware(plan=plan, store=store, subject_id="user-a")
    user_b = _auth_middleware(plan=plan, store=store, subject_id="user-b")

    await user_a(_http_scope(), _noop_receive, _noop_send)
    with pytest.raises(TooManyRequestsException) as exc_info:
        await user_a(_http_scope(), _noop_receive, _noop_send)
    assert int((exc_info.value.headers or {})["Retry-After"]) >= 1
    await user_b(_http_scope(), _noop_receive, _noop_send)

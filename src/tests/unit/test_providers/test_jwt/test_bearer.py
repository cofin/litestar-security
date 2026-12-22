"""Unit contracts for composite bearer extraction and configuration."""

import base64
import json
from collections.abc import Callable, Mapping
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from typing import Any, cast

import jwt
import pytest
from litestar.exceptions import ImproperlyConfiguredException
from litestar.openapi.spec import SecurityScheme

from litestar_security.authentication import (
    Authenticated,
    AuthenticationRegistry,
    InvalidCredentials,
    NoCredentials,
    PresentedCredential,
    VerificationUnavailable,
)
from litestar_security.context import AuthenticationEvidence, Principal
from litestar_security.providers.jwt import (
    BearerSlotSelector,
    BearerTokenSlot,
    CompositeBearerConfig,
    JWTValidationConfig,
    OpaqueTokenClaims,
    OpaqueTokenSlot,
    PyJWTVerifier,
    extend_composite_bearer,
)
from tests.fixtures.collaborators import AsyncRecordingJWTVerifier
from tests.fixtures.collaborators import ProviderPrincipalResolver as _Resolver
from tests.fixtures.collaborators import build_recording_jwt_verifier as _recording_jwt_verifier

_JWT_NOW = datetime(2026, 7, 26, 12, tzinfo=timezone.utc)

_JWT_ISSUER = "https://issuer.example"

_JWT_AUDIENCE = "litestar-security"

_MISSING = object()


def _jwt_segment(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode()


def _compact_jwt(header: bytes, payload: bytes, signature: bytes = b"signature") -> str:
    return ".".join((_jwt_segment(header), _jwt_segment(payload), _jwt_segment(signature)))


def _routing_token(*, issuer: str, audiences: str | list[str]) -> str:
    return _compact_jwt(
        json.dumps({"alg": "RS256", "kid": "shared", "typ": "at+jwt"}, separators=(",", ":")).encode(),
        json.dumps({"iss": issuer, "aud": audiences}, separators=(",", ":")).encode(),
    )


def _untyped_routing_token(token_type: object = _MISSING) -> str:
    header: dict[str, object] = {"alg": "HS256", "kid": "shared"}
    if token_type is not _MISSING:
        header["typ"] = token_type
    return _compact_jwt(
        json.dumps(header, separators=(",", ":")).encode(),
        json.dumps({"iss": _JWT_ISSUER, "aud": _JWT_AUDIENCE}, separators=(",", ":")).encode(),
    )


def _untyped_verifier(
    token_types: frozenset[str] = frozenset({"at+jwt", "application/at+jwt"}),
) -> AsyncRecordingJWTVerifier:
    return AsyncRecordingJWTVerifier(
        InvalidCredentials(),
        JWTValidationConfig(
            issuer=_JWT_ISSUER,
            audiences=frozenset({_JWT_AUDIENCE}),
            algorithms=frozenset({"HS256"}),
            token_types=token_types,
            allow_missing_token_type=True,
        ),
    )


def _untyped_slot(
    name: str, *, audiences: frozenset[str], issuer: str = _JWT_ISSUER, jose_type: str = "at+jwt"
) -> BearerTokenSlot:
    verifier = AsyncRecordingJWTVerifier(
        InvalidCredentials(),
        JWTValidationConfig(
            issuer=issuer,
            audiences=frozenset({"api", "other"}),
            algorithms=frozenset({"HS256"}),
            token_types=frozenset({jose_type}),
            allow_missing_token_type=True,
        ),
    )
    selector = BearerSlotSelector(
        issuers=frozenset({issuer}),
        audiences=audiences,
        token_types=frozenset({jose_type}),
        allow_missing_token_type=True,
    )
    return BearerTokenSlot(name=name, selector=selector, verifier=verifier)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("headers", "expected_type", "expected_value"),
    [
        ([], NoCredentials, None),
        ([(b"authorization", b"Bearer compact.jwt.value")], PresentedCredential, "compact.jwt.value"),
        ([(b"authorization", b"bEaReR compact.jwt.value")], PresentedCredential, "compact.jwt.value"),
        (
            [(b"authorization", b"Bearer one.two.three"), (b"Authorization", b"Bearer four.five.six")],
            InvalidCredentials,
            None,
        ),
        ([(b"authorization", b"")], InvalidCredentials, None),
        ([(b"authorization", b"Basic credential")], InvalidCredentials, None),
        ([(b"authorization", b" Bearer one.two.three")], InvalidCredentials, None),
        ([(b"authorization", b"Bearer  one.two.three")], InvalidCredentials, None),
        ([(b"authorization", b"Bearer\tone.two.three")], InvalidCredentials, None),
        ([(b"authorization", b"Bearer one.two.three\x7f")], InvalidCredentials, None),
        ([(b"authorization", b"Bearer \xff")], InvalidCredentials, None),
    ],
)
def test_composite_bearer_extracts_the_authorization_namespace_once(
    headers: list[tuple[bytes, bytes]],
    expected_type: type[NoCredentials] | type[PresentedCredential[object]] | type[InvalidCredentials],
    expected_value: str | None,
) -> None:
    physical_slot, _ = CompositeBearerConfig(
        mechanism_name="bearer",
        slots=(
            BearerTokenSlot(
                name="local",
                selector=BearerSlotSelector(issuers=frozenset({_JWT_ISSUER})),
                verifier=_recording_jwt_verifier(InvalidCredentials()),  # type: ignore[arg-type]
            ),
        ),
    ).build(_Resolver())

    extraction = physical_slot.extract(SimpleNamespace(scope={"headers": headers}))  # type: ignore[arg-type]

    assert isinstance(extraction, expected_type)
    assert getattr(extraction, "value", None) == expected_value


def test_composite_bearer_rejects_oversized_credentials_during_extraction() -> None:
    physical_slot, _ = CompositeBearerConfig(
        mechanism_name="bearer",
        slots=(
            BearerTokenSlot(
                name="local",
                selector=BearerSlotSelector(issuers=frozenset({_JWT_ISSUER})),
                verifier=_recording_jwt_verifier(InvalidCredentials()),  # type: ignore[arg-type]
            ),
        ),
        maximum_token_bytes=5,
    ).build(_Resolver())

    extraction = physical_slot.extract(
        SimpleNamespace(scope={"headers": [(b"authorization", b"Bearer longer")]})  # type: ignore[arg-type]
    )

    assert extraction == InvalidCredentials()


async def test_composite_bearer_rejects_malformed_routes_before_verification() -> None:
    verifier = _recording_jwt_verifier(InvalidCredentials())
    composite = CompositeBearerConfig(
        mechanism_name="bearer",
        slots=(
            BearerTokenSlot(
                name="local",
                selector=BearerSlotSelector(issuers=frozenset({_JWT_ISSUER})),
                verifier=verifier,  # type: ignore[arg-type]
            ),
        ),
    )
    _, mechanism_value = composite.build(_Resolver(), clock=lambda: _JWT_NOW)

    outcome = await mechanism_value.authenticator.authenticate("malformed", SimpleNamespace())  # type: ignore[arg-type]

    assert outcome == InvalidCredentials()
    assert not verifier.calls


async def test_composite_bearer_uses_an_aware_utc_clock_by_default() -> None:
    verifier = _recording_jwt_verifier(InvalidCredentials())
    composite = CompositeBearerConfig(
        mechanism_name="bearer",
        slots=(
            BearerTokenSlot(
                name="local",
                selector=BearerSlotSelector(issuers=frozenset({_JWT_ISSUER})),
                verifier=verifier,  # type: ignore[arg-type]
            ),
        ),
    )
    _, mechanism_value = composite.build(_Resolver())

    await mechanism_value.authenticator.authenticate(
        _routing_token(issuer=_JWT_ISSUER, audiences=_JWT_AUDIENCE),
        SimpleNamespace(),  # type: ignore[arg-type]
    )

    assert verifier.calls[0][1].tzinfo is timezone.utc


def test_composite_bearer_builds_one_native_registry_mechanism() -> None:
    composite = CompositeBearerConfig(
        mechanism_name="bearer",
        slots=(
            BearerTokenSlot(
                name="local",
                selector=BearerSlotSelector(issuers=frozenset({_JWT_ISSUER})),
                verifier=_recording_jwt_verifier(InvalidCredentials()),  # type: ignore[arg-type]
            ),
        ),
    )

    physical_slot, mechanism_value = composite.build(_Resolver())
    registry = AuthenticationRegistry(slots=(physical_slot,), mechanisms=(mechanism_value,))  # type: ignore[arg-type]

    assert registry.slot_names == ("authorization.bearer",)
    assert registry.mechanism_names == ("bearer",)
    assert mechanism_value.scheme_name == "bearer"
    assert mechanism_value.security_scheme == SecurityScheme(type="http", scheme="bearer", bearer_format="JWT")


async def test_composite_bearer_never_retains_or_represents_the_raw_token() -> None:
    verifier = _recording_jwt_verifier(InvalidCredentials())
    composite = CompositeBearerConfig(
        mechanism_name="bearer",
        slots=(
            BearerTokenSlot(
                name="local",
                selector=BearerSlotSelector(issuers=frozenset({_JWT_ISSUER})),
                verifier=verifier,  # type: ignore[arg-type]
            ),
        ),
    )
    physical_slot, mechanism_value = composite.build(_Resolver(), clock=lambda: _JWT_NOW)
    token = _routing_token(issuer=_JWT_ISSUER, audiences=_JWT_AUDIENCE)
    extraction = physical_slot.extract(
        SimpleNamespace(scope={"headers": [(b"authorization", f"Bearer {token}".encode())]})  # type: ignore[arg-type]
    )
    outcome = await mechanism_value.authenticator.authenticate(token, SimpleNamespace())  # type: ignore[arg-type]

    assert isinstance(extraction, PresentedCredential)
    assert outcome == InvalidCredentials()
    assert all(
        token not in repr(value)
        for value in (composite, physical_slot, mechanism_value, mechanism_value.authenticator, extraction, outcome)
    )


@pytest.mark.parametrize(
    ("factory", "match"),
    [
        (lambda: BearerSlotSelector(issuers=frozenset()), "issuer"),
        (lambda: BearerSlotSelector(issuers=frozenset({_JWT_ISSUER}), token_types=frozenset()), "token types"),
        (lambda: CompositeBearerConfig(mechanism_name="bearer", slots=()), "at least one"),
        (
            lambda: CompositeBearerConfig(
                mechanism_name="bearer",
                slots=(
                    BearerTokenSlot(
                        name="duplicate",
                        selector=BearerSlotSelector(issuers=frozenset({_JWT_ISSUER})),
                        verifier=_recording_jwt_verifier(InvalidCredentials()),  # type: ignore[arg-type]
                    ),
                    BearerTokenSlot(
                        name="duplicate",
                        selector=BearerSlotSelector(issuers=frozenset({"https://other.example"})),
                        verifier=_recording_jwt_verifier(InvalidCredentials(), issuer="https://other.example"),  # type: ignore[arg-type]
                    ),
                ),
            ),
            "Duplicate bearer slot",
        ),
        (
            lambda: CompositeBearerConfig(
                mechanism_name="bearer",
                slots=tuple(
                    BearerTokenSlot(
                        name=f"slot-{index}",
                        selector=BearerSlotSelector(issuers=frozenset({_JWT_ISSUER})),
                        verifier=_recording_jwt_verifier(InvalidCredentials()),  # type: ignore[arg-type]
                    )
                    for index in range(2)
                ),
            ),
            "identical selector",
        ),
        (
            lambda: CompositeBearerConfig(
                mechanism_name="bearer",
                slots=(
                    BearerTokenSlot(
                        name="local",
                        selector=BearerSlotSelector(issuers=frozenset({_JWT_ISSUER})),
                        verifier=_recording_jwt_verifier(InvalidCredentials()),  # type: ignore[arg-type]
                    ),
                ),
                maximum_token_bytes=0,
            ),
            "maximum token bytes",
        ),
        (
            lambda: BearerTokenSlot(
                name="missing-config",
                selector=BearerSlotSelector(issuers=frozenset({_JWT_ISSUER})),
                verifier=cast("Any", SimpleNamespace()),
            ),
            "must expose JWTValidationConfig",
        ),
        (
            lambda: BearerTokenSlot(
                name="issuer-mismatch",
                selector=BearerSlotSelector(issuers=frozenset({_JWT_ISSUER})),
                verifier=_recording_jwt_verifier(InvalidCredentials(), issuer="https://other.example"),  # type: ignore[arg-type]
            ),
            "does not match verifier",
        ),
        (
            lambda: BearerTokenSlot(
                name="audience-mismatch",
                selector=BearerSlotSelector(
                    issuers=frozenset({_JWT_ISSUER}), audiences=frozenset({"another-audience"})
                ),
                verifier=_recording_jwt_verifier(InvalidCredentials()),  # type: ignore[arg-type]
            ),
            "does not match verifier",
        ),
        (
            lambda: BearerSlotSelector(issuers=frozenset({_JWT_ISSUER}), allow_missing_token_type=1),  # type: ignore[arg-type]
            "missing token type",
        ),
        (
            lambda: BearerTokenSlot(
                name="untyped-mismatch",
                selector=BearerSlotSelector(issuers=frozenset({_JWT_ISSUER}), allow_missing_token_type=True),
                verifier=_recording_jwt_verifier(InvalidCredentials()),  # type: ignore[arg-type]
            ),
            "does not match verifier",
        ),
        (
            lambda: BearerTokenSlot(
                name="type-mismatch",
                selector=BearerSlotSelector(issuers=frozenset({_JWT_ISSUER}), token_types=frozenset({"id+jwt"})),
                verifier=_recording_jwt_verifier(InvalidCredentials()),  # type: ignore[arg-type]
            ),
            "does not match verifier",
        ),
    ],
)
def test_composite_bearer_configuration_rejects_ambiguous_or_unsafe_values(
    factory: Callable[[], object], match: str
) -> None:
    with pytest.raises(ImproperlyConfiguredException, match=match):
        factory()


def test_composite_bearer_requires_a_callable_clock() -> None:
    composite = CompositeBearerConfig(
        mechanism_name="bearer",
        slots=(
            BearerTokenSlot(
                name="local",
                selector=BearerSlotSelector(issuers=frozenset({_JWT_ISSUER})),
                verifier=_recording_jwt_verifier(InvalidCredentials()),  # type: ignore[arg-type]
            ),
        ),
    )

    with pytest.raises(ImproperlyConfiguredException, match="clock must be callable"):
        composite.build(_Resolver(), clock=None)  # type: ignore[arg-type]


def test_composite_bearer_slot_skips_excluded_prefixes() -> None:
    physical_slot, _ = CompositeBearerConfig(
        mechanism_name="bearer",
        slots=(
            BearerTokenSlot(
                name="local",
                selector=BearerSlotSelector(issuers=frozenset({_JWT_ISSUER})),
                verifier=_recording_jwt_verifier(InvalidCredentials()),  # type: ignore[arg-type]
            ),
        ),
    ).build(_Resolver())
    configured_slot = replace(physical_slot, excluded_prefixes=("lsk_",))  # type: ignore[call-overload]

    assert (
        configured_slot.extract(
            SimpleNamespace(scope={"headers": [(b"authorization", b"Bearer lsk_key_secret")]})  # type: ignore[arg-type]
        )
        == NoCredentials()
    )
    assert configured_slot.extract(
        SimpleNamespace(scope={"headers": [(b"authorization", b"Bearer compact.jwt.value")]})  # type: ignore[arg-type]
    ) == PresentedCredential("compact.jwt.value")


@pytest.mark.parametrize("allow_missing_token_type", [False, True])
async def test_composite_bearer_routes_a_missing_type_header_only_when_opted_in(
    *, allow_missing_token_type: bool
) -> None:
    verifier = AsyncRecordingJWTVerifier(
        InvalidCredentials(),
        JWTValidationConfig(
            issuer=_JWT_ISSUER,
            audiences=frozenset({_JWT_AUDIENCE}),
            algorithms=frozenset({"HS256"}),
            allow_missing_token_type=True,
        ),
    )
    _, mechanism_value = CompositeBearerConfig(
        mechanism_name="bearer",
        slots=(
            BearerTokenSlot(
                name="untyped",
                selector=BearerSlotSelector(
                    issuers=frozenset({_JWT_ISSUER}), allow_missing_token_type=allow_missing_token_type
                ),
                verifier=verifier,  # type: ignore[arg-type]
            ),
        ),
    ).build(_Resolver())

    outcome = await mechanism_value.authenticator.authenticate(
        _untyped_routing_token(),
        SimpleNamespace(),  # type: ignore[arg-type]
    )

    assert isinstance(outcome, InvalidCredentials)
    assert len(verifier.calls) == (1 if allow_missing_token_type else 0)


@pytest.mark.parametrize(
    ("token_type", "expected_calls"),
    [("at+jwt", 1), ("JWT", 0), ("", 0), (None, 0)],
    ids=["accepted", "unlisted", "empty", "null"],
)
async def test_opted_in_selector_still_matches_a_present_type_against_token_types(
    token_type: object, expected_calls: int
) -> None:
    verifier = _untyped_verifier()
    _, mechanism_value = CompositeBearerConfig(
        mechanism_name="bearer",
        slots=(
            BearerTokenSlot(
                name="untyped",
                selector=BearerSlotSelector(issuers=frozenset({_JWT_ISSUER}), allow_missing_token_type=True),
                verifier=verifier,  # type: ignore[arg-type]
            ),
        ),
    ).build(_Resolver())

    await mechanism_value.authenticator.authenticate(
        _untyped_routing_token(token_type),
        SimpleNamespace(),  # type: ignore[arg-type]
    )

    assert len(verifier.calls) == expected_calls


async def test_composite_bearer_authenticates_an_untyped_token_end_to_end(
    jwt_key_material: Mapping[str, tuple[bytes, bytes]],
) -> None:
    signing_key, verification_key = jwt_key_material["HS256"]
    validation = JWTValidationConfig(
        issuer=_JWT_ISSUER,
        audiences=frozenset({_JWT_AUDIENCE}),
        algorithms=frozenset({"HS256"}),
        allow_missing_token_type=True,
    )
    _, mechanism_value = CompositeBearerConfig(
        mechanism_name="bearer",
        slots=(
            BearerTokenSlot(
                name="untyped",
                selector=BearerSlotSelector(
                    issuers=frozenset({_JWT_ISSUER}),
                    audiences=frozenset({_JWT_AUDIENCE}),
                    allow_missing_token_type=True,
                ),
                verifier=PyJWTVerifier(config=validation, key=verification_key, require_key_id=False),
            ),
        ),
    ).build(_Resolver(), clock=lambda: _JWT_NOW)
    claims = {
        "iss": _JWT_ISSUER,
        "sub": "user-1",
        "aud": _JWT_AUDIENCE,
        "exp": int((_JWT_NOW + timedelta(minutes=10)).timestamp()),
        "iat": int(_JWT_NOW.timestamp()),
        "client_id": "client-1",
        "jti": "token-1",
    }
    token = jwt.encode(claims, signing_key, algorithm="HS256", headers={"typ": None})

    outcome = await mechanism_value.authenticator.authenticate(token, SimpleNamespace())  # type: ignore[arg-type]

    assert isinstance(outcome, Authenticated)
    assert outcome.claims.subject == "user-1"
    assert outcome.claims.bearer_slot == "untyped"


@pytest.mark.parametrize(
    ("first", "second"),
    [
        (
            BearerSlotSelector(issuers=frozenset({_JWT_ISSUER}), allow_missing_token_type=True),
            BearerSlotSelector(
                issuers=frozenset({_JWT_ISSUER}), token_types=frozenset({"jwt"}), allow_missing_token_type=True
            ),
        ),
        (
            BearerSlotSelector(issuers=frozenset({_JWT_ISSUER})),
            BearerSlotSelector(issuers=frozenset({_JWT_ISSUER}), allow_missing_token_type=True),
        ),
    ],
    ids=["both-opted-in", "differ-only-by-opt-in"],
)
def test_composite_bearer_rejects_slots_an_untyped_token_could_match_ambiguously(
    first: BearerSlotSelector, second: BearerSlotSelector
) -> None:
    verifier = _untyped_verifier(frozenset({"at+jwt", "application/at+jwt", "jwt"}))

    with pytest.raises(ImproperlyConfiguredException, match="missing token type"):
        CompositeBearerConfig(
            mechanism_name="bearer",
            slots=(
                BearerTokenSlot(name="first", selector=first, verifier=verifier),  # type: ignore[arg-type]
                BearerTokenSlot(name="second", selector=second, verifier=verifier),  # type: ignore[arg-type]
            ),
        )


@pytest.mark.parametrize(
    ("first", "second"),
    [
        (frozenset({"api"}), frozenset({"api", "other"})),
        (frozenset(), frozenset({"api"})),
        (frozenset({"api"}), frozenset({"other"})),
    ],
    ids=["overlapping-audiences", "unrestricted-audiences", "disjoint-audiences"],
)
def test_composite_bearer_rejects_untyped_slots_for_the_same_issuer(
    first: frozenset[str], second: frozenset[str]
) -> None:
    with pytest.raises(ImproperlyConfiguredException, match="same issuer"):
        CompositeBearerConfig(
            mechanism_name="bearer",
            slots=(_untyped_slot("first", audiences=first), _untyped_slot("second", audiences=second, jose_type="jwt")),
        )


@pytest.mark.parametrize(
    ("second_audiences", "second_issuer"),
    [(frozenset(), "https://other-issuer.example"), (frozenset({"api"}), "https://other-issuer.example")],
    ids=["unrestricted-audiences", "same-audiences"],
)
def test_composite_bearer_accepts_untyped_slots_for_different_issuers(
    second_audiences: frozenset[str], second_issuer: str
) -> None:
    CompositeBearerConfig(
        mechanism_name="bearer",
        slots=(
            _untyped_slot("first", audiences=frozenset({"api"})),
            _untyped_slot("second", audiences=second_audiences, issuer=second_issuer, jose_type="jwt"),
        ),
    )


class _RecordingOpaqueVerifier:
    def __init__(
        self,
        outcome: Authenticated[OpaqueTokenClaims] | InvalidCredentials | NoCredentials | VerificationUnavailable,
        *,
        fail_close: bool = False,
    ) -> None:
        self.outcome = outcome
        self.calls: list[tuple[str, datetime]] = []
        self.closed = 0
        self.fail_close = fail_close

    async def verify(
        self, token: str, *, now: datetime
    ) -> Authenticated[OpaqueTokenClaims] | InvalidCredentials | NoCredentials | VerificationUnavailable:
        self.calls.append((token, now))
        return self.outcome

    async def aclose(self) -> None:
        self.closed += 1
        if self.fail_close:
            msg = "close failed"
            raise RuntimeError(msg)


class _OpaquePrincipalResolver:
    def __init__(self, prefix: str = "opaque") -> None:
        self.prefix = prefix
        self.seen: list[OpaqueTokenClaims] = []

    async def resolve(self, claims: OpaqueTokenClaims) -> Principal[object]:
        self.seen.append(claims)
        return Principal(id=f"{self.prefix}:{claims.subject}")


def _opaque_authenticated(subject: str = "google-user") -> Authenticated[OpaqueTokenClaims]:
    return Authenticated(
        claims=OpaqueTokenClaims(
            issuer="https://accounts.google.com",
            subject=subject,
            audiences=frozenset({"client-1"}),
            client_id="client-1",
            scopes=frozenset({"openid"}),
            expires_at=_JWT_NOW + timedelta(minutes=15),
        ),
        evidence=AuthenticationEvidence(mechanism="opaque", slot="raw", authenticated_at=_JWT_NOW),
    )


@pytest.mark.parametrize(
    ("kwargs", "match"),
    [
        ({"name": "bad", "verifier": object()}, "define async verify"),
        (
            {
                "name": "sync",
                "verifier": type("Sync", (), {"verify": lambda *_args, **_kwargs: InvalidCredentials()})(),
            },
            "normalize_opaque_verifier",
        ),
        (
            {"name": "str-prefix", "verifier": _RecordingOpaqueVerifier(InvalidCredentials()), "prefixes": "opaque."},
            "sequence of token prefixes",
        ),
        (
            {"name": "bad-prefix", "verifier": _RecordingOpaqueVerifier(InvalidCredentials()), "prefixes": ("",)},
            "printable ASCII",
        ),
        (
            {"name": "non-str-prefix", "verifier": _RecordingOpaqueVerifier(InvalidCredentials()), "prefixes": (123,)},
            "printable ASCII",
        ),
        (
            {
                "name": "overlap-internal",
                "verifier": _RecordingOpaqueVerifier(InvalidCredentials()),
                "prefixes": ("opaque.", "opaque.a"),
            },
            "overlapping prefixes",
        ),
        (
            {
                "name": "overlap-reverse",
                "verifier": _RecordingOpaqueVerifier(InvalidCredentials()),
                "prefixes": ("opaque.a", "opaque."),
            },
            "overlapping prefixes",
        ),
    ],
)
def test_opaque_token_slot_validates_verifier_and_prefixes(kwargs: dict[str, object], match: str) -> None:
    with pytest.raises(ImproperlyConfiguredException, match=match):
        OpaqueTokenSlot(**cast("dict[str, Any]", kwargs))


def test_composite_bearer_rejects_invalid_slot_types_and_opaque_ambiguity() -> None:
    opaque = _RecordingOpaqueVerifier(InvalidCredentials())

    with pytest.raises(ImproperlyConfiguredException, match="BearerTokenSlot or OpaqueTokenSlot"):
        CompositeBearerConfig(mechanism_name="bearer", slots=(cast("Any", object()),))

    with pytest.raises(ImproperlyConfiguredException, match="catch-all"):
        CompositeBearerConfig(
            mechanism_name="bearer",
            slots=(OpaqueTokenSlot(name="first", verifier=opaque), OpaqueTokenSlot(name="second", verifier=opaque)),
        )

    with pytest.raises(ImproperlyConfiguredException, match="overlaps"):
        CompositeBearerConfig(
            mechanism_name="bearer",
            slots=(
                OpaqueTokenSlot(name="first", verifier=opaque, prefixes=("opaque.",)),
                OpaqueTokenSlot(name="second", verifier=opaque, prefixes=("opaque.a",)),
            ),
        )

    with pytest.raises(ImproperlyConfiguredException, match="overlaps"):
        CompositeBearerConfig(
            mechanism_name="bearer",
            slots=(
                OpaqueTokenSlot(name="first", verifier=opaque, prefixes=("opaque.a",)),
                OpaqueTokenSlot(name="second", verifier=opaque, prefixes=("opaque.",)),
            ),
        )


def test_composite_bearer_build_validates_jwt_and_opaque_resolvers() -> None:
    jwt_slot = BearerTokenSlot(
        name="jwt",
        selector=BearerSlotSelector(issuers=frozenset({_JWT_ISSUER})),
        verifier=_recording_jwt_verifier(InvalidCredentials()),  # type: ignore[arg-type]
    )
    opaque_slot = OpaqueTokenSlot(name="google", verifier=_RecordingOpaqueVerifier(InvalidCredentials()))
    jwt_only = CompositeBearerConfig(mechanism_name="bearer", slots=(jwt_slot,))
    opaque_only = CompositeBearerConfig(mechanism_name="bearer", slots=(opaque_slot,))
    mixed = CompositeBearerConfig(mechanism_name="bearer", slots=(jwt_slot, opaque_slot))

    with pytest.raises(ImproperlyConfiguredException, match="requires a JWT identity resolver"):
        jwt_only.build(cast("Any", None))
    with pytest.raises(ImproperlyConfiguredException, match="does not accept an opaque_resolver"):
        jwt_only.build(_Resolver(), opaque_resolver=_OpaquePrincipalResolver())
    with pytest.raises(ImproperlyConfiguredException, match="requires an opaque_resolver"):
        opaque_only.build(cast("Any", None))
    with pytest.raises(ImproperlyConfiguredException, match="does not accept a JWT resolver"):
        opaque_only.build(_Resolver(), opaque_resolver=_OpaquePrincipalResolver())
    with pytest.raises(ImproperlyConfiguredException, match="requires an opaque_resolver"):
        mixed.build(_Resolver())
    with pytest.raises(ImproperlyConfiguredException, match="JWT identity resolver must define resolve"):
        jwt_only.build(cast("Any", object()))
    with pytest.raises(ImproperlyConfiguredException, match="opaque identity resolver must define resolve"):
        opaque_only.build(opaque_resolver=cast("Any", object()))


async def test_mixed_composite_bearer_routes_jwt_and_opaque_without_cross_forwarding() -> None:
    jwt_verifier = _recording_jwt_verifier(InvalidCredentials())
    google_verifier = _RecordingOpaqueVerifier(_opaque_authenticated("google-1"))
    catch_all_verifier = _RecordingOpaqueVerifier(_opaque_authenticated("fallback-1"))
    jwt_resolver = _Resolver()
    opaque_resolver = _OpaquePrincipalResolver()

    _, mechanism = CompositeBearerConfig(
        mechanism_name="bearer",
        slots=(
            BearerTokenSlot(
                name="okta",
                selector=BearerSlotSelector(issuers=frozenset({_JWT_ISSUER}), audiences=frozenset({_JWT_AUDIENCE})),
                verifier=jwt_verifier,  # type: ignore[arg-type]
            ),
            OpaqueTokenSlot(name="google", verifier=google_verifier, prefixes=("opaque.",)),
            OpaqueTokenSlot(name="other-opaque", verifier=catch_all_verifier),
        ),
    ).build(jwt_resolver, opaque_resolver=opaque_resolver, clock=lambda: _JWT_NOW)

    assert mechanism.security_scheme == SecurityScheme(type="http", scheme="bearer")

    unknown_jwt = _routing_token(issuer="https://other.example", audiences=_JWT_AUDIENCE)
    unknown_jwt_outcome = await mechanism.authenticator.authenticate(unknown_jwt, SimpleNamespace())  # type: ignore[arg-type]
    assert unknown_jwt_outcome == InvalidCredentials(code="unknown_or_ambiguous_bearer_slot")

    malformed_head = _jwt_segment(b'{"alg":"RS256"}')
    jwe_head = _jwt_segment(b'{"alg":"dir","enc":"A256GCM"}')
    malformed_jws = f"{malformed_head}.not-valid"
    jwe_token = f"{jwe_head}..iv.ct.tag"
    empty_head_dot = ".segment"
    bad_opaque_bytes = "opaque.bad token"
    for rejected in (malformed_jws, jwe_token, bad_opaque_bytes):
        assert isinstance(
            await mechanism.authenticator.authenticate(rejected, SimpleNamespace()),  # type: ignore[arg-type]
            InvalidCredentials,
        )
    assert google_verifier.calls == []
    assert catch_all_verifier.calls == []

    google_outcome = await mechanism.authenticator.authenticate("opaque.c.b0Example", SimpleNamespace())  # type: ignore[arg-type]
    assert isinstance(google_outcome, Authenticated)
    assert google_outcome.claims.bearer_slot == "google"
    assert google_outcome.evidence.mechanism == "bearer"
    assert google_outcome.evidence.slot == "google"
    assert await mechanism.resolver.resolve(google_outcome.claims) == Principal(id="opaque:google-1")

    fallback_outcome = await mechanism.authenticator.authenticate(empty_head_dot, SimpleNamespace())  # type: ignore[arg-type]
    assert isinstance(fallback_outcome, Authenticated)
    assert fallback_outcome.claims.bearer_slot == "other-opaque"
    assert len(google_verifier.calls) == 1
    assert len(catch_all_verifier.calls) == 1

    jwt_claims_outcome = await mechanism.resolver.resolve(cast("Any", "jwt-user"))
    assert jwt_claims_outcome == Principal(id="jwt-user")


async def test_opaque_only_composite_handles_prefix_miss_no_credentials_and_unavailable() -> None:
    no_creds_verifier = _RecordingOpaqueVerifier(NoCredentials())
    unavailable_verifier = _RecordingOpaqueVerifier(VerificationUnavailable(retry_after=15))

    _, mechanism = CompositeBearerConfig(
        mechanism_name="bearer",
        slots=(
            OpaqueTokenSlot(name="google", verifier=no_creds_verifier, prefixes=("opaque.",)),
            OpaqueTokenSlot(name="custom", verifier=unavailable_verifier, prefixes=("cust_",)),
        ),
    ).build(opaque_resolver=_OpaquePrincipalResolver(), clock=lambda: _JWT_NOW)

    assert await mechanism.authenticator.authenticate("unmatched-token", SimpleNamespace()) == InvalidCredentials(  # type: ignore[arg-type]
        code="unknown_or_ambiguous_bearer_slot"
    )
    assert await mechanism.authenticator.authenticate("opaque.abc", SimpleNamespace()) == InvalidCredentials()  # type: ignore[arg-type]
    assert await mechanism.authenticator.authenticate("cust_abc", SimpleNamespace()) == VerificationUnavailable(  # type: ignore[arg-type]
        retry_after=15
    )


async def test_extend_composite_bearer_supports_opaque_slot_and_closes_distinct_verifiers() -> None:
    jwt_verifier = _recording_jwt_verifier(InvalidCredentials())
    shared_opaque = _RecordingOpaqueVerifier(_opaque_authenticated("shared-user"))
    failing_opaque = _RecordingOpaqueVerifier(InvalidCredentials(), fail_close=True)

    _, base_mechanism = CompositeBearerConfig(
        mechanism_name="bearer",
        slots=(
            BearerTokenSlot(
                name="jwt",
                selector=BearerSlotSelector(issuers=frozenset({_JWT_ISSUER})),
                verifier=jwt_verifier,  # type: ignore[arg-type]
            ),
        ),
    ).build(_Resolver(), clock=lambda: _JWT_NOW)
    assert base_mechanism.security_scheme == SecurityScheme(type="http", scheme="bearer", bearer_format="JWT")
    assert getattr(base_mechanism.authenticator, "has_closable_verifiers", False) is False
    await cast("Any", base_mechanism.authenticator).aclose()

    extended = extend_composite_bearer(
        base_mechanism,
        OpaqueTokenSlot(name="google", verifier=shared_opaque, prefixes=("opaque.", "alt.")),
        _OpaquePrincipalResolver("ext"),
    )
    assert extended.security_scheme == SecurityScheme(type="http", scheme="bearer")
    assert getattr(extended.authenticator, "has_closable_verifiers", False) is True
    assert getattr(extended.authenticator, "opaque_prefixes", ()) == ("opaque.", "alt.")

    extended_again = extend_composite_bearer(
        extended,
        OpaqueTokenSlot(name="google-alt", verifier=shared_opaque, prefixes=("g2_",)),
        _OpaquePrincipalResolver("ext2"),
    )
    assert extended_again.security_scheme == SecurityScheme(type="http", scheme="bearer")
    outcome = await extended_again.authenticator.authenticate("opaque.abc", SimpleNamespace())  # type: ignore[arg-type]
    assert isinstance(outcome, Authenticated)
    assert await extended_again.resolver.resolve(outcome.claims) == Principal(id="ext:shared-user")

    await cast("Any", extended_again.authenticator).aclose()
    assert shared_opaque.closed == 1

    with pytest.raises(ImproperlyConfiguredException, match="not built by CompositeBearerConfig"):
        extend_composite_bearer(
            cast("Any", SimpleNamespace(authenticator=object())),
            OpaqueTokenSlot(name="x", verifier=shared_opaque),
            _OpaquePrincipalResolver(),
        )

    with pytest.raises(ImproperlyConfiguredException, match="BearerTokenSlot or OpaqueTokenSlot"):
        extend_composite_bearer(base_mechanism, cast("Any", object()), _Resolver())
    with pytest.raises(ImproperlyConfiguredException, match="define resolve"):
        extend_composite_bearer(
            base_mechanism, OpaqueTokenSlot(name="x", verifier=shared_opaque), cast("Any", object())
        )

    _, failing_mechanism = CompositeBearerConfig(
        mechanism_name="bearer", slots=(OpaqueTokenSlot(name="fail", verifier=failing_opaque),)
    ).build(opaque_resolver=_OpaquePrincipalResolver(), clock=lambda: _JWT_NOW)
    with pytest.raises(RuntimeError, match="close failed"):
        await cast("Any", failing_mechanism.authenticator).aclose()

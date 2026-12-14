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
)
from litestar_security.providers.jwt import (
    BearerSlotSelector,
    BearerTokenSlot,
    CompositeBearerConfig,
    JWTValidationConfig,
    PyJWTVerifier,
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

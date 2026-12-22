"""Bearer token slots, selectors, and composite bearer authentication.

Slot selection resolves which configured issuer or opaque verifier should check
a presented bearer token. It depends on verification but never on the key ring,
so applications can compose local JWTs, remote JWKS JWTs, and opaque OAuth 2.0
access tokens behind the single ``authorization.bearer`` slot.
"""

import asyncio
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from inspect import iscoroutinefunction
from typing import Any, Generic, TypeVar, cast, overload

from litestar.connection import ASGIConnection
from litestar.openapi.spec import SecurityScheme

from litestar_security.authentication import (
    Authenticated,
    AuthenticationMechanism,
    AuthenticationOutcome,
    CredentialExtraction,
    CredentialSlot,
    IdentityResolution,
    IdentityResolver,
    InvalidCredentials,
    NoCredentials,
    PresentedCredential,
)
from litestar_security.providers._internal import raise_config
from litestar_security.providers.jwt._claims import (
    JWTClaims,
    JWTValidationConfig,
    normalize_audiences,
    token_type_accepted,
)
from litestar_security.providers.jwt._internal import decode_json_segment, is_strict_identifier, strict_identifier
from litestar_security.providers.jwt._opaque import OpaqueTokenClaims, OpaqueTokenVerifier, is_valid_opaque_token
from litestar_security.providers.jwt._verification import JWTVerifier, UnverifiedJWTRoute, parse_unverified_jwt_route

__all__ = (
    "BearerSlotSelector",
    "BearerTokenSlot",
    "CompositeBearerConfig",
    "OpaqueTokenSlot",
    "extend_composite_bearer",
)


UserT = TypeVar("UserT")


_ACCESS_TOKEN_TYPES = frozenset({"at+jwt", "application/at+jwt"})
_JOSE_HEADER_KEYS = frozenset({"alg", "crit", "enc", "kid", "typ"})
_ASCII_CONTROL_LIMIT = 32
_ASCII_DELETE = 127
_BEARER_PREFIX_LENGTH = len(b"Bearer ")


@dataclass(frozen=True, slots=True)
class BearerSlotSelector:
    """Route unverified bearer metadata only to a configured trust domain."""

    issuers: frozenset[str]
    audiences: frozenset[str] = frozenset()
    token_types: frozenset[str] = _ACCESS_TOKEN_TYPES
    allow_missing_token_type: bool = False

    def __post_init__(self) -> None:
        """Normalize immutable selector values without broadening trust."""
        issuers = frozenset(strict_identifier(issuer) for issuer in self.issuers)
        audiences = frozenset(strict_identifier(audience) for audience in self.audiences)
        token_types = frozenset(strict_identifier(token_type).lower() for token_type in self.token_types)
        if not issuers:
            raise_config("Bearer selector issuers must not be empty")
        if not token_types:
            raise_config("Bearer selector token types must not be empty")
        if self.allow_missing_token_type.__class__ is not bool:
            raise_config("Bearer selector missing token type opt-in must be boolean")
        object.__setattr__(self, "issuers", issuers)
        object.__setattr__(self, "audiences", audiences)
        object.__setattr__(self, "token_types", token_types)


@dataclass(frozen=True, slots=True)
class BearerTokenSlot:
    """Bind one logical JWT bearer routing selector to one verifier."""

    name: str
    selector: BearerSlotSelector
    verifier: JWTVerifier[JWTClaims] = field(repr=False)

    def __post_init__(self) -> None:
        """Validate logical naming and verifier trust compatibility."""
        name = strict_identifier(self.name)
        verifier_config = getattr(self.verifier, "config", None)
        if not isinstance(verifier_config, JWTValidationConfig):
            raise_config(f"Bearer slot {name} verifier must expose JWTValidationConfig")
        selector = self.selector
        if (
            selector.issuers != frozenset({verifier_config.issuer})
            or (selector.audiences and not selector.audiences.issubset(verifier_config.audiences))
            or not selector.token_types.issubset(verifier_config.token_types)
            or (selector.allow_missing_token_type and not verifier_config.allow_missing_token_type)
        ):
            raise_config(f"Bearer slot {name} selector does not match verifier validation config")
        object.__setattr__(self, "name", name)


@dataclass(frozen=True, slots=True)
class OpaqueTokenSlot:
    """Bind one opaque OAuth 2.0 bearer routing rule to one async verifier."""

    name: str
    verifier: OpaqueTokenVerifier = field(repr=False)
    prefixes: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        """Validate logical naming, async verifier boundary, and non-overlapping prefixes."""
        name = strict_identifier(self.name)
        verify_method = getattr(self.verifier, "verify", None)
        if not callable(verify_method):
            raise_config(f"Opaque bearer slot {name} verifier must define async verify")
        if not iscoroutinefunction(verify_method):
            raise_config(
                f"Opaque bearer slot {name} verifier must be async; wrap sync verifiers with normalize_opaque_verifier"
            )
        raw_prefixes = cast("object", self.prefixes)
        if isinstance(raw_prefixes, (str, bytes)) or not isinstance(raw_prefixes, Sequence):
            raise_config(f"Opaque bearer slot {name} prefixes must be a sequence of token prefixes")
        normalized_prefixes: list[str] = []
        for candidate in cast("Sequence[object]", raw_prefixes):
            if not isinstance(candidate, str) or not is_valid_opaque_token(candidate):
                raise_config(f"Opaque bearer slot {name} prefixes must be non-empty printable ASCII")
            for existing in normalized_prefixes:
                if candidate.startswith(existing) or existing.startswith(candidate):
                    raise_config(f"Opaque bearer slot {name} contains overlapping prefixes")
            normalized_prefixes.append(candidate)
        object.__setattr__(self, "name", name)
        object.__setattr__(self, "prefixes", tuple(normalized_prefixes))


@overload
def extend_composite_bearer(
    mechanism: AuthenticationMechanism[str, Any, UserT],
    slot: BearerTokenSlot,
    resolver: IdentityResolver[JWTClaims, UserT],
) -> AuthenticationMechanism[str, Any, UserT]: ...


@overload
def extend_composite_bearer(
    mechanism: AuthenticationMechanism[str, Any, UserT],
    slot: OpaqueTokenSlot,
    resolver: IdentityResolver[OpaqueTokenClaims, UserT],
) -> AuthenticationMechanism[str, Any, UserT]: ...


def extend_composite_bearer(
    mechanism: AuthenticationMechanism[str, Any, UserT],
    slot: BearerTokenSlot | OpaqueTokenSlot,
    resolver: IdentityResolver[Any, UserT],
) -> AuthenticationMechanism[str, Any, UserT]:
    """Extend one library-built composite while preserving one physical bearer owner.

    Only one mechanism may own the physical bearer slot, so an additional JWT
    issuer or opaque verifier extends the existing composite rather than
    registering a second reader.

    Args:
        mechanism: The mechanism built by :class:`CompositeBearerConfig`.
        slot: The additional JWT or opaque slot to accept.
        resolver: The identity resolver for that slot's claims.

    Returns:
        The extended mechanism, still owning exactly one bearer slot.
    """
    authenticator = mechanism.authenticator
    if not isinstance(authenticator, _CompositeBearerAuthenticator):
        raise_config("Existing bearer mechanism was not built by CompositeBearerConfig")
    if not isinstance(cast("object", slot), (BearerTokenSlot, OpaqueTokenSlot)):
        raise_config("Composite bearer extension slot must be BearerTokenSlot or OpaqueTokenSlot")
    if not callable(getattr(resolver, "resolve", None)):
        raise_config("Composite bearer extension resolver must define resolve")
    config = CompositeBearerConfig(
        mechanism_name=authenticator.config.mechanism_name,
        slots=(*authenticator.config.slots, slot),
        maximum_token_bytes=authenticator.config.maximum_token_bytes,
    )
    security_scheme = mechanism.security_scheme
    if (
        isinstance(slot, OpaqueTokenSlot)
        and security_scheme is not None
        and security_scheme.type == "http"
        and security_scheme.scheme == "bearer"
        and security_scheme.bearer_format == "JWT"
    ):
        security_scheme = SecurityScheme(type="http", scheme="bearer")
    return AuthenticationMechanism(
        authenticator=_CompositeBearerAuthenticator(
            config=config, clock=authenticator.clock, participates_by_default=authenticator.participates_by_default
        ),
        resolver=_SelectedBearerResolver(selected_slot=slot.name, selected=resolver, fallback=mechanism.resolver),
        scheme_name=mechanism.scheme_name,
        security_scheme=security_scheme,
        session_capable=mechanism.session_capable,
        header_credential=mechanism.header_credential,
    )


@dataclass(frozen=True, slots=True)
class CompositeBearerConfig:
    """Own one bearer namespace and dispatch deterministically to JWT or opaque verifiers."""

    mechanism_name: str
    slots: tuple[BearerTokenSlot | OpaqueTokenSlot, ...]
    maximum_token_bytes: int = 16_384

    def __post_init__(self) -> None:
        """Freeze slots and reject deterministic startup ambiguity."""
        mechanism_name = strict_identifier(self.mechanism_name)
        slots = tuple(self.slots)
        if not slots:
            raise_config("Composite bearer authentication requires at least one slot")
        if self.maximum_token_bytes < 1:
            raise_config("Composite bearer maximum token bytes must be positive")
        names: set[str] = set()
        jwt_slots: list[BearerTokenSlot] = []
        opaque_slots: list[OpaqueTokenSlot] = []
        for slot in slots:
            slot_obj = cast("object", slot)
            if isinstance(slot_obj, BearerTokenSlot):
                jwt_slots.append(slot_obj)
            elif isinstance(slot_obj, OpaqueTokenSlot):
                opaque_slots.append(slot_obj)
            else:
                raise_config("Composite bearer slots must be BearerTokenSlot or OpaqueTokenSlot")
            if slot.name in names:
                raise_config(f"Duplicate bearer slot: {slot.name}")
            names.add(slot.name)
        self._reject_ambiguous_selectors(tuple(jwt_slots))
        self._reject_ambiguous_opaque_slots(tuple(opaque_slots))
        object.__setattr__(self, "mechanism_name", mechanism_name)
        object.__setattr__(self, "slots", slots)

    @staticmethod
    def _utc_now() -> datetime:
        return datetime.now(timezone.utc)

    @overload
    def build(
        self,
        resolver: IdentityResolver[JWTClaims, UserT],
        *,
        opaque_resolver: None = None,
        clock: Callable[[], datetime] = ...,
        participates_by_default: bool = True,
        scheme_name: str | None = None,
    ) -> tuple[CredentialSlot[str], AuthenticationMechanism[str, JWTClaims, UserT]]: ...

    @overload
    def build(
        self,
        resolver: None = None,
        *,
        opaque_resolver: IdentityResolver[OpaqueTokenClaims, UserT],
        clock: Callable[[], datetime] = ...,
        participates_by_default: bool = True,
        scheme_name: str | None = None,
    ) -> tuple[CredentialSlot[str], AuthenticationMechanism[str, OpaqueTokenClaims, UserT]]: ...

    @overload
    def build(
        self,
        resolver: IdentityResolver[JWTClaims, UserT],
        *,
        opaque_resolver: IdentityResolver[OpaqueTokenClaims, UserT],
        clock: Callable[[], datetime] = ...,
        participates_by_default: bool = True,
        scheme_name: str | None = None,
    ) -> tuple[CredentialSlot[str], AuthenticationMechanism[str, JWTClaims | OpaqueTokenClaims, UserT]]: ...

    def build(
        self,
        resolver: IdentityResolver[JWTClaims, UserT] | None = None,
        *,
        opaque_resolver: IdentityResolver[OpaqueTokenClaims, UserT] | None = None,
        clock: Callable[[], datetime] = _utc_now,
        participates_by_default: bool = True,
        scheme_name: str | None = None,
    ) -> tuple[CredentialSlot[str], AuthenticationMechanism[str, Any, UserT]]:
        """Build one physical slot and one native bearer mechanism.

        Args:
            resolver: Identity resolver for verified :class:`JWTClaims`. Required
                when any :class:`BearerTokenSlot` is configured.
            opaque_resolver: Identity resolver for verified
                :class:`OpaqueTokenClaims`. Required when any
                :class:`OpaqueTokenSlot` is configured.
            clock: The clock used for expiry decisions.
            participates_by_default: Include this mechanism in implicit ``required()``.
            scheme_name: The OpenAPI security scheme name to publish under.

        Returns:
            The credential slot paired with its mechanism.
        """
        if not callable(clock):
            raise_config("Composite bearer clock must be callable")
        has_jwt = any(isinstance(slot, BearerTokenSlot) for slot in self.slots)
        has_opaque = any(isinstance(slot, OpaqueTokenSlot) for slot in self.slots)
        mechanism_resolver = self._select_resolver(
            has_jwt=has_jwt, has_opaque=has_opaque, resolver=resolver, opaque_resolver=opaque_resolver
        )
        credential_slot = _BearerCredentialSlot(maximum_token_bytes=self.maximum_token_bytes)
        authenticator = _CompositeBearerAuthenticator(
            config=self, clock=clock, participates_by_default=participates_by_default
        )
        security_scheme = (
            SecurityScheme(type="http", scheme="bearer")
            if has_opaque
            else SecurityScheme(type="http", scheme="bearer", bearer_format="JWT")
        )
        mechanism: AuthenticationMechanism[str, Any, UserT] = AuthenticationMechanism(
            authenticator=authenticator,
            resolver=mechanism_resolver,
            scheme_name=self.mechanism_name if scheme_name is None else scheme_name,
            security_scheme=security_scheme,
            header_credential=True,
        )
        return credential_slot, mechanism

    @staticmethod
    def _select_resolver(
        *,
        has_jwt: bool,
        has_opaque: bool,
        resolver: IdentityResolver[JWTClaims, UserT] | None,
        opaque_resolver: IdentityResolver[OpaqueTokenClaims, UserT] | None,
    ) -> IdentityResolver[Any, UserT]:
        if has_jwt and resolver is None:
            raise_config("Composite bearer configuration with JWT slots requires a JWT identity resolver")
        if not has_jwt and resolver is not None:
            raise_config("Composite bearer configuration without JWT slots does not accept a JWT resolver")
        if has_opaque and opaque_resolver is None:
            raise_config("Composite bearer configuration with opaque slots requires an opaque_resolver")
        if not has_opaque and opaque_resolver is not None:
            raise_config("Composite bearer configuration without opaque slots does not accept an opaque_resolver")
        if resolver is not None and not callable(getattr(resolver, "resolve", None)):
            raise_config("Composite bearer JWT identity resolver must define resolve")
        if opaque_resolver is not None and not callable(getattr(opaque_resolver, "resolve", None)):
            raise_config("Composite bearer opaque identity resolver must define resolve")
        if resolver is not None and opaque_resolver is not None:
            return _DispatchingBearerResolver(jwt_resolver=resolver, opaque_resolver=opaque_resolver)
        return resolver if resolver is not None else cast("IdentityResolver[OpaqueTokenClaims, UserT]", opaque_resolver)

    @staticmethod
    def _reject_ambiguous_selectors(slots: tuple[BearerTokenSlot, ...]) -> None:
        selectors: dict[tuple[frozenset[str], frozenset[str], frozenset[str]], bool] = {}
        untyped_issuers: set[str] = set()
        for slot in slots:
            selector = (slot.selector.issuers, slot.selector.audiences, slot.selector.token_types)
            allow_missing = slot.selector.allow_missing_token_type
            if selector in selectors:
                if selectors[selector] != allow_missing:
                    raise_config(
                        f"Bearer slot {slot.name} differs from another slot only by the missing token type opt-in"
                    )
                raise_config(f"Bearer slot {slot.name} has an identical selector")
            selectors[selector] = allow_missing
            if allow_missing:
                if not untyped_issuers.isdisjoint(slot.selector.issuers):
                    message = (
                        f"Bearer slot {slot.name} shares a missing token type opt-in "
                        "with another slot for the same issuer"
                    )
                    raise_config(message)
                untyped_issuers.update(slot.selector.issuers)

    @staticmethod
    def _reject_ambiguous_opaque_slots(slots: tuple[OpaqueTokenSlot, ...]) -> None:
        catch_all_seen = False
        registered_prefixes: list[tuple[str, str]] = []
        for slot in slots:
            if not slot.prefixes:
                if catch_all_seen:
                    raise_config(f"Opaque bearer slot {slot.name} duplicates an unprefixed catch-all opaque slot")
                catch_all_seen = True
                continue
            for prefix in slot.prefixes:
                for existing_slot, existing_prefix in registered_prefixes:
                    if prefix.startswith(existing_prefix) or existing_prefix.startswith(prefix):
                        raise_config(f"Opaque bearer slot {slot.name} prefix overlaps with slot {existing_slot}")
                registered_prefixes.append((slot.name, prefix))


@dataclass(frozen=True, slots=True)
class _SelectedBearerResolver(Generic[UserT]):
    selected_slot: str
    selected: IdentityResolver[Any, UserT] = field(repr=False)
    fallback: IdentityResolver[Any, UserT] = field(repr=False)

    async def resolve(self, claims: JWTClaims | OpaqueTokenClaims) -> IdentityResolution[UserT]:
        resolver = self.selected if claims.bearer_slot == self.selected_slot else self.fallback
        return await resolver.resolve(claims)


@dataclass(frozen=True, slots=True)
class _DispatchingBearerResolver(Generic[UserT]):
    jwt_resolver: IdentityResolver[JWTClaims, UserT] = field(repr=False)
    opaque_resolver: IdentityResolver[OpaqueTokenClaims, UserT] = field(repr=False)

    async def resolve(self, claims: JWTClaims | OpaqueTokenClaims) -> IdentityResolution[UserT]:
        if isinstance(claims, OpaqueTokenClaims):
            return await self.opaque_resolver.resolve(claims)
        return await self.jwt_resolver.resolve(claims)


@dataclass(slots=True)
class _BearerCredentialSlot:
    maximum_token_bytes: int
    excluded_prefixes: tuple[str, ...] = ()
    name: str = field(default="authorization.bearer", init=False)

    def extract(  # noqa: PLR0911 - preserve explicit sanitized outcomes at each security boundary
        self, connection: ASGIConnection[Any, Any, Any, Any]
    ) -> CredentialExtraction[str]:
        """Extract one exact bearer credential from raw ASGI headers."""
        authorization_values = tuple(
            value for name, value in connection.scope["headers"] if name.lower() == b"authorization"
        )
        if not authorization_values:
            return NoCredentials()
        if len(authorization_values) != 1:
            return InvalidCredentials()
        raw_value = authorization_values[0]
        if len(raw_value) > _BEARER_PREFIX_LENGTH + self.maximum_token_bytes:
            return InvalidCredentials()
        try:
            value = raw_value.decode("ascii")
        except (AttributeError, UnicodeDecodeError):
            return InvalidCredentials()
        if any(ord(character) < _ASCII_CONTROL_LIMIT or ord(character) == _ASCII_DELETE for character in value):
            return InvalidCredentials()
        scheme, separator, token = value.partition(" ")
        if (
            separator != " "
            or scheme.lower() != "bearer"
            or not token
            or " " in token
            or len(token.encode("ascii")) > self.maximum_token_bytes
        ):
            return InvalidCredentials()
        if token.startswith(self.excluded_prefixes):
            return NoCredentials()
        return PresentedCredential(token)


@dataclass(slots=True)
class _CompositeBearerAuthenticator:
    config: CompositeBearerConfig
    clock: Callable[[], datetime] = field(repr=False, compare=False)
    participates_by_default: bool = True
    slot: str = field(default="authorization.bearer", init=False)
    name: str = field(init=False)
    _jwt_slots: tuple[BearerTokenSlot, ...] = field(init=False, repr=False)
    _prefixed_opaque_slots: tuple[OpaqueTokenSlot, ...] = field(init=False, repr=False)
    _catch_all_opaque_slot: OpaqueTokenSlot | None = field(init=False, repr=False)

    def __post_init__(self) -> None:
        """Partition configured slots once for deterministic request dispatch."""
        self.name = self.config.mechanism_name
        self._jwt_slots = tuple(slot for slot in self.config.slots if isinstance(slot, BearerTokenSlot))
        opaque_slots = tuple(slot for slot in self.config.slots if isinstance(slot, OpaqueTokenSlot))
        self._prefixed_opaque_slots = tuple(slot for slot in opaque_slots if slot.prefixes)
        catch_all = tuple(slot for slot in opaque_slots if not slot.prefixes)
        self._catch_all_opaque_slot = catch_all[0] if catch_all else None

    @property
    def opaque_prefixes(self) -> tuple[str, ...]:
        """Return all configured opaque bearer token prefixes for startup coordination."""
        return tuple(prefix for slot in self._prefixed_opaque_slots for prefix in slot.prefixes)

    @property
    def has_closable_verifiers(self) -> bool:
        """Return whether any configured slot verifier defines an async ``aclose`` method."""
        return any(iscoroutinefunction(getattr(slot.verifier, "aclose", None)) for slot in self.config.slots)

    async def aclose(self) -> None:
        """Close every distinct slot verifier that defines an async ``aclose`` method."""
        seen: set[int] = set()
        closers: list[Callable[[], Any]] = []
        for slot in self.config.slots:
            verifier = slot.verifier
            verifier_id = id(verifier)
            if verifier_id in seen:
                continue
            seen.add(verifier_id)
            close_method = getattr(verifier, "aclose", None)
            if iscoroutinefunction(close_method):
                closers.append(close_method)
        if not closers:
            return
        results = await asyncio.gather(*(closer() for closer in closers), return_exceptions=True)
        for result in results:
            if isinstance(result, BaseException):
                raise result

    async def authenticate(  # noqa: PLR0911 - preserve explicit fail-closed returns per routing branch
        self, credential: str, connection: ASGIConnection[Any, Any, Any, Any]
    ) -> AuthenticationOutcome[Any]:
        """Select one JWT or opaque slot, verify once, and preserve structured failure."""
        del connection
        route = parse_unverified_jwt_route(credential, maximum_token_bytes=self.config.maximum_token_bytes)
        if isinstance(route, UnverifiedJWTRoute):
            matches = tuple(slot for slot in self._jwt_slots if self._selector_matches(slot.selector, route))
            if len(matches) != 1:
                return InvalidCredentials(code="unknown_or_ambiguous_bearer_slot")
            return await self._verify_slot(matches[0], credential)
        if not self._prefixed_opaque_slots and self._catch_all_opaque_slot is None:
            return InvalidCredentials()
        if not is_valid_opaque_token(credential, maximum_token_bytes=self.config.maximum_token_bytes):
            return InvalidCredentials()
        if _looks_like_jose(credential):
            return InvalidCredentials()
        selected_opaque = self._select_opaque_slot(credential)
        if selected_opaque is None:
            return InvalidCredentials(code="unknown_or_ambiguous_bearer_slot")
        return await self._verify_slot(selected_opaque, credential)

    async def _verify_slot(
        self, selected: BearerTokenSlot | OpaqueTokenSlot, credential: str
    ) -> AuthenticationOutcome[Any]:
        outcome = await selected.verifier.verify(credential, now=self.clock())
        if isinstance(outcome, NoCredentials):
            return InvalidCredentials()
        if not isinstance(outcome, Authenticated):
            return outcome
        claims = replace(outcome.claims, bearer_slot=selected.name)
        return Authenticated(
            claims=claims,
            evidence=replace(outcome.evidence, mechanism=self.name, slot=selected.name),
            grants=outcome.grants,
            restrictions=outcome.restrictions,
        )

    def _select_opaque_slot(self, credential: str) -> OpaqueTokenSlot | None:
        for slot in self._prefixed_opaque_slots:
            if credential.startswith(slot.prefixes):
                return slot
        return self._catch_all_opaque_slot

    @staticmethod
    def _selector_matches(selector: BearerSlotSelector, route: UnverifiedJWTRoute) -> bool:
        issuer = route.payload.get("iss")
        audiences = normalize_audiences(route.payload.get("aud"))
        type_accepted = token_type_accepted(
            route.header, selector.token_types, allow_missing=selector.allow_missing_token_type
        )
        return (
            isinstance(issuer, str)
            and is_strict_identifier(issuer)
            and issuer in selector.issuers
            and type_accepted
            and audiences is not None
            and (not selector.audiences or bool(audiences.intersection(selector.audiences)))
        )


def _looks_like_jose(token: str, *, maximum_json_depth: int = 32) -> bool:
    head, separator, _ = token.partition(".")
    if separator != "." or not head:
        return False
    try:
        header = decode_json_segment(head, maximum_json_depth=maximum_json_depth)
    except (TypeError, ValueError):
        return False
    return bool(_JOSE_HEADER_KEYS.intersection(header))

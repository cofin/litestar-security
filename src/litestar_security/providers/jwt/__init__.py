"""JSON Web Token signing, verification, and bearer slot composition.

``PyJWTVerifier``, ``UnverifiedJWTRoute``, and ``parse_unverified_jwt_route``
remain directly importable from ``litestar_security.providers.jwt`` for sibling
providers and tests while staying deliberately omitted from ``__all__``.
"""

from litestar_security.providers._internal import JSONValue
from litestar_security.providers.jwt._bearer import (
    BearerSlotSelector,
    BearerSource,
    BearerSourceItem,
    BearerTokenSlot,
    CompositeBearerConfig,
    OpaqueTokenSlot,
    compose_bearer_sources,
)
from litestar_security.providers.jwt._capabilities import VerifiedCapability
from litestar_security.providers.jwt._claims import JWTAlgorithm as JWTAlgorithm
from litestar_security.providers.jwt._claims import JWTClaims, JWTValidationConfig, build_access_token_claims
from litestar_security.providers.jwt._keyring import (
    LocalJWKSConfig,
    LocalKeyRing,
    VerificationKeySet,
    build_local_jwks_handler,
)
from litestar_security.providers.jwt._keys import SigningKey, VerificationKey
from litestar_security.providers.jwt._opaque import (
    OpaqueTokenClaims,
    OpaqueTokenValidationConfig,
    OpaqueTokenVerifier,
    SyncOpaqueTokenVerifier,
    normalize_opaque_verifier,
)
from litestar_security.providers.jwt._opaque import is_valid_opaque_token as is_valid_opaque_token
from litestar_security.providers.jwt._opaque import normalize_opaque_claims as normalize_opaque_claims
from litestar_security.providers.jwt._signing import SyncTokenSigner, TokenSigner, normalize_signer
from litestar_security.providers.jwt._verification import JWTVerifier, SyncJWTVerifier, normalize_verifier
from litestar_security.providers.jwt._verification import PyJWTVerifier as PyJWTVerifier
from litestar_security.providers.jwt._verification import UnverifiedJWTRoute as UnverifiedJWTRoute
from litestar_security.providers.jwt._verification import parse_unverified_jwt_route as parse_unverified_jwt_route

__all__ = (
    "BearerSlotSelector",
    "BearerSource",
    "BearerSourceItem",
    "BearerTokenSlot",
    "CompositeBearerConfig",
    "JSONValue",
    "JWTClaims",
    "JWTValidationConfig",
    "JWTVerifier",
    "LocalJWKSConfig",
    "LocalKeyRing",
    "OpaqueTokenClaims",
    "OpaqueTokenSlot",
    "OpaqueTokenValidationConfig",
    "OpaqueTokenVerifier",
    "SigningKey",
    "SyncJWTVerifier",
    "SyncOpaqueTokenVerifier",
    "SyncTokenSigner",
    "TokenSigner",
    "VerificationKey",
    "VerificationKeySet",
    "VerifiedCapability",
    "build_access_token_claims",
    "build_local_jwks_handler",
    "compose_bearer_sources",
    "normalize_opaque_verifier",
    "normalize_signer",
    "normalize_verifier",
)

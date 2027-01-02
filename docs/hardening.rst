Hardening and operations
========================

Browser sessions require native CSRF coverage. Static security headers use
Litestar's native response-header configuration and are backfilled onto every
response through a ``before_send`` hook, including handled framework errors
such as ``401``, ``403``, ``404``, and ``405``. On Litestar 3, unhandled HTTP
exceptions propagate directly to the ASGI server without running ``before_send``
hooks. Applications that want security headers on unhandled ``500`` responses
should register an application ``Exception`` handler. Use
``SecurityHeadersConfig.hardened()`` as the recommended opt-in baseline for
HSTS, frame, content-type, and referrer protection; a handler that explicitly
sets a configured header keeps its value. Optional CSP has no guessed
allowlist: applications provide every directive. Static CSP adds no send hook;
nonce CSP generates at least 128 random bits per response and uses one native
``before_send`` hook. Report-only mode emits the standard report-only header.
No CSP report collector is included.

``auth=public()`` excludes a stateless route from native CSRF. Public handlers
that establish cookie-authenticated state must instead declare
``csrf_required=True``. Conversely, ``auth=exclude()`` bypasses authentication
only: session-capable excluded routes retain their derived CSRF coverage.

Pin issuer, audience, algorithms, redirect URIs, discovery origins, JWKS URLs,
network egress, and IAP ingress. JWKS fresh hits are lock-free; misses use
single-flight refresh, bounded documents, negative caching, stale policy, and
explicit sync-worker normalization. Keep retired verification keys through the
maximum issued-token lifetime.

Store private keys, peppers, OAuth client secrets, session secrets, and
attestation roots in application secret management. Never log raw credentials,
nonces, refresh tokens, API keys, recovery codes, passkey challenges, or MFA
login challenges. Use shared atomic rate-limit, revocation, and MFA-login
challenge stores across workers and monitor verification-unavailable outcomes.

Secret encryption and signing use versioned application-owned key material.
Construct one :class:`~litestar_security.SecretKeyRing` from a master secret of
at least 32 bytes (loaded from a KMS or secret store, never source code) and
pass it as ``SecurityConfig(secret=ring)``. It derives domain-separated keys
and peppers via HKDF-SHA256 for MFA TOTP secrets (``"totp-secret"``), recovery
codes (``"recovery-codes"``), local purpose/refresh/receipt tokens, session
binding, and OAuth transactions (``"oauth-tx"`` and ``"oauth-tokens"``). When
building a protector directly, pass :class:`~litestar_security.SecretKey`
instances with exact 32-byte keys to
:class:`~litestar_security.AESGCMSecretProtector`. Rotate without invalidating
still-live envelopes: keep former versions in ``SecretKeyRing.retained`` when
promoting a new ``active_version``, or move the former active ``SecretKey`` to
``retained_keys`` before promoting a new ``active_key``. Check an
application-owned replacement with
:func:`~litestar_security.testing.assert_secret_protector_conformance`.

Before enabling ``MFAConfig.require_at_login`` in a deployment, enroll a viable
factor for every affected account and verify the completion routes with the
same CSRF and session middleware used in production. A plain Litestar ``Store``
configured via ``SecurityConfig(store=...)`` (default registry name
``DEFAULT_STORE_NAME``, ``"litestar_security"``) serializes read-modify-write
sequences with a process-local lock and is suitable only for a single worker.
Multi-worker deployments need atomic backend operations for step-up grants,
MFA-login challenges, and rate limits: subclass
:class:`~litestar_security.BaseSecurityStore` (or implement ``pop``,
``set_if_absent``, and ``increment`` on a ``RedisStore`` or ``ValkeyStore``
subclass) and validate it with
:func:`~litestar_security.testing.assert_security_store_conformance`. Treat the
reveal-once challenge and the completion proof like passwords: keep both out of
application, proxy, and audit logs.

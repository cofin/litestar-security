Changelog
=========

0.14.0
------

Breaking Changes
~~~~~~~~~~~~~~~~

* Replaced ``SecurityRouteConfig`` with
  :class:`~litestar_security.plugin.RouteSecurity` on Litestar 3's
  ``ConfigurablePlugin[RouteSecurity]`` contract, supporting
  ``exclude_from_auth``, ``.exempt()``, ``.public()``, ``.required()``,
  ``.optional()``, runtime-enforced ``rate_limits``, and ``before_send``-only
  route ``headers``.
* Removed ``SecureController`` and ``PublicController``; apply
  :class:`~litestar_security.plugin.RouteSecurity` through ``plugins=[...]``
  on routers, controllers, and handlers instead.
* Replaced mandatory ``httpx2`` runtime dependency with optional extras:
  ``litestar-security[httpx]`` (default outbound HTTP backend,
  ``httpx>=0.28.1``) and ``litestar-security[httpx2]`` (opt-in
  ``httpx2>=2.14.0``). Core ``dependencies`` now contain only
  ``litestar>=2.25.0`` and ``PyJWT[crypto]>=2.13``.
* Replaced 11 fragmented short-lived store contracts
  (``AccessTokenRevocationStore``, ``MFALoginChallengeStore``,
  ``OAuthTransactionStore``, ``OIDCSessionLogoutStore``,
  ``RecoveryTokenStore``, ``StepUpStore``, ``VerificationTokenStore``,
  ``WebAuthnChallengeStore``, ``WebSocketConnectTokenStore``, plus TOTP
  enrollment state from ``MFAStore`` and rate-limit counters previously keyed
  by ``RATE_LIMIT_STORE_NAME``) with a single Litestar-native ``Store`` via
  ``SecurityConfig.store`` (default name
  :data:`~litestar_security.DEFAULT_STORE_NAME`, ``"litestar_security"``).
  Multi-worker deployments implement
  :class:`~litestar_security.BaseSecurityStore` for atomic ``pop``,
  ``set_if_absent``, and ``increment`` operations without process locks.
* Replaced ``LoginMethodStore``, ``PasswordCredentialStore``,
  ``PasskeyStore``, ``MFAStore``, and ``OAuthAccountStore`` with unified
  :class:`~litestar_security.accounts.CredentialStore` and
  :class:`~litestar_security.accounts.CredentialState` rows so final-method
  removal checks run atomically across passwords, passkeys, TOTP, recovery
  codes, and linked OAuth accounts.
* Consolidated durable persistence onto three core stores
  (:class:`~litestar_security.accounts.AccountStore`,
  :class:`~litestar_security.accounts.CredentialStore`, and
  :class:`~litestar_security.accounts.SessionStore`) and three optional stores
  (:class:`~litestar_security.accounts.RefreshStore`,
  :class:`~litestar_security.providers.api_key.APIKeyStore`, and
  :class:`~litestar_security.accounts.InvitationStore`). Retired
  ``AccountLookup``, ``LocalAccountCapabilities``, ``NativeSessionStore``,
  ``RefreshTokenFamilyStore``, ``RegistrationStore``, ``SecurityEpochStore``,
  ``SessionRegistry``, and ``UserAuthSessionResolver``.
* Removed ``NotificationCommand`` parameters from store write methods in favor
  of async ``LocalAuthConfig.on_notify`` (and ``SecurityConfig.on_notify``)
  callbacks.
* Replaced ``SecurityConfig.service_token`` and manual
  ``CompositeBearerConfig`` / ``extend_composite_bearer`` wiring with unified
  ``SecurityConfig.bearer`` composed automatically via
  :func:`~litestar_security.providers.jwt.compose_bearer_sources`.
* Replaced ``SecurityConfig.wire_rename`` and
  ``SecurityConfig.wire_forbid_unknown_fields`` with
  ``SecurityConfig.wire=`` :class:`~litestar_security.schema.WirePolicy`.
* Removed 26 root OAuth re-exports from ``litestar_security`` (import them from
  :mod:`litestar_security.providers.oauth` or ``litestar_security.providers``),
  plus ``OAuthAccountStore``, ``InMemoryWebSocketConnectTokenStore``, and the
  redundant ``workers.py`` re-exports from ``litestar_security.config``.
* Replaced ``anyio.CapacityLimiter`` with the loop-safe native ``asyncio``
  :class:`~litestar_security.workers.WorkerLimiter` and removed direct
  ``anyio`` imports from 17 modules in ``litestar_security``.
* Removed the empty ``oauth`` extra from ``pyproject.toml`` and replaced
  fragmented in-memory stores and conformance helpers in
  :mod:`litestar_security.testing` with unified store doubles and
  :func:`~litestar_security.testing.assert_security_store_conformance`.

Added
~~~~~

* Added Litestar 3 compatibility alongside Litestar 2.25+, with lazy
  ``_v2.py`` helpers that never load on Litestar 3 and a progressive
  ``LitestarGroup`` CLI shim in ``litestar_security._cli``.
* Added backend-neutral outbound HTTP contracts in
  ``litestar_security.providers``:
  :class:`~litestar_security.providers.HTTPTransport`,
  :class:`~litestar_security.providers.HTTPPolicy`,
  :class:`~litestar_security.providers.HTTPOutcome`, and
  :class:`~litestar_security.providers.HTTPTransportError`, plus
  ``HTTPX_INSTALLED`` and ``HTTPX2_INSTALLED`` flags in
  ``litestar_security.typing`` and ``SecurityConfig.http_client`` propagation.
* Added :class:`~litestar_security.SecretKeyRing` with HKDF-SHA256
  domain-separated key derivation and shared AES-256-GCM secret protection.
* Added :func:`~litestar_security.authentication.header_mechanism` and
  :func:`~litestar_security.authentication.cookie_mechanism` helpers,
  ``SecurityConfig`` lifecycle hooks (``on_notify``, ``on_login``,
  ``on_register``, ``on_oauth_link``), custom ``StepUpFactor`` support on MFA
  and passkey routes, public
  :class:`~litestar_security.accounts.controllers.LocalAuthController`, and
  ``OAuth2Provider.fetch_identity`` in
  ``litestar_security.providers.oauth._provider``.
* Added runtime enforcement of
  :class:`~litestar_security.plugin.RateLimitRule` policies declared on
  :class:`~litestar_security.plugin.RouteSecurity`.
* Added :class:`~litestar_security.workers.WorkerLimiter`, ``run_in_worker``,
  ``run_shielded``, and ``run_with_timeout`` in
  :mod:`litestar_security.workers` using standard-library ``asyncio``.
* Added ``zuban>=0.11.0`` alongside ``mypy`` for static type checking,
  replacing ``pyright``.

Changed
~~~~~~~

* Shared ``_PinnedHTTPClient`` across JWKS, OIDC, OAuth, and opaque token
  verifiers with explicit TLS ``verify=True``, connection ``Limits``,
  closed-client guards, and IP/SNI pinning.
* Shared provider resources now use refcounted lifespans in
  :class:`~litestar_security.plugin.SecurityPlugin` so resources initialize on
  first active app startup and close when the last active app exits.
* Deferred route compilation in ``_openapi.py`` to late
  ``_receive_http_handler`` registration so routes added by plugins or late
  hooks are included consistently.
* Route header overrides now execute exclusively in ``before_send`` hooks.
* Migrated package license metadata in ``pyproject.toml`` to PEP 639
  (``license = "MIT"`` and ``license-files = ["LICENSE"]``).
* Reduced :mod:`litestar_security.testing` by approximately 48 percent (4,188
  to 2,176 lines) while keeping full store and backend conformance coverage.
* Updated runnable examples to use the ``0.14.0`` configuration, store, and
  route-policy APIs.

Fixed
~~~~~

* Fixed OAuth logout response annotation (``Response[OAuthOperationSummary]``),
  switched form-encoded OAuth and back-channel logout callbacks to
  ``URLEncodedBody[...]``, and used ``scope_state(request.scope)`` for
  callback return-to tracking.
* Fixed passkey controller annotations, transport pinning, strict base64url
  ``400`` responses, and recovery-code ``amr`` recording during local login.
* Removed ``msgspec`` imports from ``litestar_security.providers``.

Removed
~~~~~~~

* Removed ``litestar_security.controllers`` (``SecureController``,
  ``PublicController``), ``litestar_security.providers.jwt._workers``,
  ``extend_composite_bearer``, ``SecurityRouteConfig``, ``oauth`` extra, and
  deprecated per-namespace store protocols and memory doubles listed under
  Breaking Changes.

Migration from 0.13.x
~~~~~~~~~~~~~~~~~~~~~

* **Route policy**: Replace ``SecurityRouteConfig(...)`` with
  :class:`~litestar_security.plugin.RouteSecurity` (``.exempt()``,
  ``.public()``, ``.required()``, ``.optional()``). Replace
  ``SecureController`` and ``PublicController`` subclasses with standard
  Litestar ``Controller`` subclasses configured via ``plugins=[RouteSecurity...]``.
* **HTTP backend extra**: Install ``litestar-security[httpx]`` (or
  ``litestar-security[httpx2]``) whenever using remote JWKS, OIDC discovery,
  OAuth clients, or opaque token verifiers.
* **Short-lived state**: Configure one Litestar ``Store`` via
  ``SecurityConfig(store=...)`` (or register a store named
  ``"litestar_security"`` in ``app.stores``). Multi-worker deployments should
  subclass :class:`~litestar_security.BaseSecurityStore` or implement native
  ``pop``, ``set_if_absent``, and ``increment`` methods.
* **Durable stores**: Migrate custom stores onto
  :class:`~litestar_security.accounts.AccountStore`,
  :class:`~litestar_security.accounts.CredentialStore`
  (:class:`~litestar_security.accounts.CredentialState` rows), and
  :class:`~litestar_security.accounts.SessionStore`, plus optional
  :class:`~litestar_security.accounts.RefreshStore`,
  :class:`~litestar_security.providers.api_key.APIKeyStore`, and
  :class:`~litestar_security.accounts.InvitationStore`. Move email/SMS
  delivery out of store writes into ``on_notify``.
* **Config fields**: Replace ``service_token=...`` and manual
  :class:`~litestar_security.providers.jwt.CompositeBearerConfig` wiring with
  ``SecurityConfig(bearer=...)``. Replace ``wire_rename`` and
  ``wire_forbid_unknown_fields`` with ``wire=WirePolicy(...)``.
* **Imports**: Import OAuth symbols from
  :mod:`litestar_security.providers.oauth` or ``litestar_security.providers``
  instead of ``litestar_security``. Import worker primitives from
  :mod:`litestar_security.workers` instead of ``litestar_security.config``.
* **Testing**: Replace deleted per-namespace memory stores and conformance
  functions with ``InMemorySecurityBackend`` and
  :func:`~litestar_security.testing.assert_security_store_conformance`.

0.13.0
------

Added
~~~~~

* Added opaque OAuth 2.0 bearer token verification alongside JWT slots in
  :class:`~litestar_security.providers.jwt.CompositeBearerConfig`
  (`#144 <https://github.com/cofin/litestar-security/issues/144>`__):

  * Added :class:`~litestar_security.providers.jwt.OpaqueTokenClaims`,
    :class:`~litestar_security.providers.jwt.OpaqueTokenValidationConfig`,
    :class:`~litestar_security.providers.jwt.OpaqueTokenVerifier`,
    :class:`~litestar_security.providers.jwt.SyncOpaqueTokenVerifier`,
    :func:`~litestar_security.providers.jwt.normalize_opaque_verifier`, and
    :class:`~litestar_security.providers.jwt.OpaqueTokenSlot` in
    ``litestar_security.providers.jwt``.
  * Extended :class:`~litestar_security.providers.jwt.CompositeBearerConfig`
    and ``extend_composite_bearer`` to
    support mixed JWT + opaque and opaque-only bearer compositions, routing
    valid JWS tokens strictly to JWT slots, rejecting malformed JOSE and JWE
    tokens locally without forwarding to opaque verifiers, checking prefix
    overlaps across opaque slots and
    ``APIKeyConfig(accept_authorization_bearer=True)`` at startup, omitting
    ``bearerFormat="JWT"`` in OpenAPI when opaque slots are present, and
    closing closable composite bearer verifiers during
    :class:`~litestar_security.SecurityPlugin` shutdown.
  * Added :class:`~litestar_security.providers.oauth.OAuthIntrospectionVerifier`
    (supporting :rfc:`7662` ``CLIENT_SECRET_BASIC``, ``CLIENT_SECRET_POST``,
    and ``bearer_token`` auth plus optional ``userinfo_endpoint`` enrichment),
    :class:`~litestar_security.providers.oauth.GoogleTokenInfoVerifier`
    (with :data:`~litestar_security.providers.oauth.GOOGLE_ISSUER`,
    :data:`~litestar_security.providers.oauth.GOOGLE_TOKENINFO_ENDPOINT`, and
    :data:`~litestar_security.providers.oauth.GOOGLE_USERINFO_ENDPOINT`),
    :class:`~litestar_security.providers.oauth.CachedOpaqueTokenVerifier`, and
    :class:`~litestar_security.providers.oauth.OpaqueTokenCachePolicy` in
    ``litestar_security.providers.oauth`` with per-request DNS pinning,
    bounded JSON reading, SHA-256 cache keys, and single-flight coalescing.
* :class:`~litestar_security.providers.oidc.OIDCDiscoveryClient` now parses
  and pins optional ``introspection_endpoint`` and ``userinfo_endpoint`` URLs
  onto :class:`~litestar_security.providers.oidc.OIDCMetadata`.

Fixed
~~~~~

* :class:`~litestar_security.providers.oauth.OAuthProviderClient` now
  percent-encodes ``client_id`` and ``client_secret`` using
  ``application/x-www-form-urlencoded`` rules before HTTP Basic encoding per
  :rfc:`6749` Section 2.3.1, while keeping ``GitHubOAuthProvider.revoke`` on
  standard :rfc:`7617` Basic auth.

0.12.1
------

Fixed
~~~~~

* Step-up grant issuance, step-up consumption, and authenticated passkey
  ceremonies in :func:`~litestar_security.accounts.build_mfa_routes` and
  :meth:`~litestar_security.providers.oauth.StepUpOAuthAuthorizer.from_step_up_service`
  now derive ``transport_digest`` from the attached Litestar session when no
  ``Authorization`` header is present (native ``litestar-security``
  ``session_id`` and ``binding_id``, server-side session ID, or canonicalized
  session data). They fall back to raw ``Cookie`` header bytes only when no
  session is attached, keeping step-up grants valid across responses under
  Litestar's ``CookieBackendConfig`` where each response re-encrypts the
  session cookie with a fresh AES-GCM nonce
  (`#138 <https://github.com/cofin/litestar-security/issues/138>`__).

0.12.0
------

Added
~~~~~

* Added built-in Sign in with Apple support in
  ``litestar_security.providers.oauth``:

  * :class:`~litestar_security.providers.oauth.AppleClientSecretSigner` to mint
    short-lived ``ES256`` client-secret JWTs from a PKCS#8 P-256 ``.p8`` key
    for web Services IDs and native App Bundle IDs.
  * :class:`~litestar_security.providers.oauth.AppleOAuthProvider`,
    :meth:`~litestar_security.providers.oauth.OAuthProviderRegistration.apple`,
    :func:`~litestar_security.providers.oauth.apple_jwks_source`,
    :func:`~litestar_security.providers.oauth.parse_apple_user`, and
    :func:`~litestar_security.providers.oauth.is_private_relay_email` covering
    web ``form_post`` OAuth, ``RS256`` JWKS ID-token verification, boolean and
    string ``email_verified`` / ``is_private_email`` normalization, Private
    Relay email detection, and first-login ``user`` profile extraction.
  * Native iOS ``ASAuthorizationAppleIDProvider`` verification and
    authorization-code exchange without a browser redirect or ``redirect_uri``
    via ``AppleOAuthProvider.verify_identity_token()``,
    ``AppleOAuthProvider.exchange_native()``,
    :class:`~litestar_security.providers.oauth.AppleNativeExchange`,
    :class:`~litestar_security.providers.oauth.AppleNativeUser`, and
    :class:`~litestar_security.providers.oauth.AppleNativeExchangeOutcome`.
  * Signed Apple Server-to-Server webhook verification via
    :class:`~litestar_security.providers.oauth.AppleServerNotificationVerifier`,
    :class:`~litestar_security.providers.oauth.AppleServerNotificationPayload`,
    :class:`~litestar_security.providers.oauth.AppleServerNotification`, and
    :class:`~litestar_security.providers.oauth.AppleServerNotificationEventType`.
* Added OAuth ``response_mode="form_post"`` support across
  :class:`~litestar_security.providers.oauth.OAuthEndpointConfig`,
  :class:`~litestar_security.providers.oauth.OAuthProviderClient`,
  :class:`~litestar_security.providers.oauth.OAuthProviderRegistration`,
  :class:`~litestar_security.providers.oauth.OAuthLifecycleService`,
  :class:`~litestar_security.providers.oauth.OAuthConfig`, and
  :class:`~litestar_security.providers.oauth.OAuthFormPostCallback`, including
  automatic ``POST /auth/oauth/{provider}/callback`` registration with CSRF
  coexistence, ``SameSite=None`` browser-binding cookies for ``form_post``
  flows, per-provider callback delivery-mode enforcement, and
  ``user_cancelled_authorize`` cancellation handling
  (`#132 <https://github.com/cofin/litestar-security/issues/132>`__).
* Added synchronous callable ``client_secret`` factory support, optional
  ``use_pkce=False`` for confidential clients, and
  ``OAuthProviderClient.exchange_authorization_code()`` for redirectless native
  authorization-code exchange.
* :class:`~litestar_security.providers.jwt.JWTValidationConfig` and
  :class:`~litestar_security.providers.jwt.BearerSlotSelector` now accept
  ``allow_missing_token_type=True`` (default ``False``) to verify and route
  access-token JWTs that omit the JOSE ``typ`` header, such as WorkOS AuthKit
  access tokens. A present ``typ`` header must still match ``token_types``,
  ``access_token_profile=True`` remains required, a selector cannot opt in
  unless its verifier does, and multiple opted-in slots sharing an issuer are
  rejected at startup
  (`#133 <https://github.com/cofin/litestar-security/issues/133>`__).

0.11.0
------

Added
~~~~~

* :class:`~litestar_security.providers.jwks.HttpxJWKSFetcher` now accepts
  ``allow_loopback_http=True`` to permit plain ``http://`` JWKS fetches
  strictly for ``127.0.0.1``, ``[::1]``, and ``localhost`` while verifying
  that ``localhost`` resolves to loopback addresses unless
  ``allow_private_hosts=True``
  (`#130 <https://github.com/cofin/litestar-security/issues/130>`__).
* Exported
  :func:`~litestar_security.providers.oauth.oauth_transaction_associated_data`
  and :func:`~litestar_security.providers.oauth.aware_utc` from
  ``litestar_security.providers.oauth`` so custom ``OAuthTransactionStore``
  and ``OAuthAccountStore`` implementations stay on public imports
  (`#130 <https://github.com/cofin/litestar-security/issues/130>`__).

Changed
~~~~~~~

* Migrated outbound provider HTTP transports, discovery clients, and test
  transport doubles from ``httpx`` to ``httpx2`` (``httpx2>=2.14.0``).

0.10.3
------

Changed
~~~~~~~

* Split the PyPI release workflow (``.github/workflows/publish.yml``) into a
  ``build`` job that builds and verifies release distributions with
  ``tools/check_release.py`` before the ``pypi`` publish job pauses for manual
  environment approval
  (`#128 <https://github.com/cofin/litestar-security/issues/128>`__).
* Use ``https://testserver.local`` in
  ``test_hybrid_bearer_csrf_exemption_respects_access_token_revocation`` so the
  integration suite runs with zero client host warnings.

0.10.2
------

Fixed
~~~~~

* ``SAFE_HTTP_METHODS`` now includes ``"QUERY"`` so default ``CSRFConfig``
  configurations with ``QUERY`` pass startup validation while keeping ``GET``,
  ``HEAD``, and ``OPTIONS`` required across Litestar 2.15+ and Litestar 3.
* :class:`~litestar_security.SecurityPlugin` and the security middleware stack
  now detect bare ``ASGIMiddleware`` ``SessionMiddleware`` instances alongside
  ``DefineMiddleware``-wrapped ones for duplicate detection, middleware
  ordering, local-session validation, CSRF session-cookie checks, and owned
  session stacking.

0.10.1
------

Fixed
~~~~~

* Header-credential CSRF exemption (``csrf_exempt_header_credentials=True``)
  now preserves CSRF validation when the OAuth browser-binding cookie
  (``__Host-litestar-security-oauth``) is present on an OAuth-enabled app.
* ``litestar security routes`` marks ``native (header-exempt)`` only on unsafe
  HTTP methods of multi-method hybrid handlers rather than on safe methods that
  still issue the CSRF cookie.
* :class:`~litestar_security.providers.iap.GoogleIAPConfig` and
  :class:`~litestar_security.providers.iap.GoogleIAPRequestAudience` validate
  bracketed IPv6 hostnames with ``ipaddress.IPv6Address`` and require
  compressed canonical form.
* :class:`~litestar_security.websocket.WebSocketSecurityConfig` rejects port
  ``0`` in HTTP(S) ``allowed_origins`` and rejects opaque or script schemes
  (``about``, ``blob``, ``data``, ``javascript``, ``vbscript``) in
  ``allowed_native_origins``.
* ``make pre-release`` bumps the version and updates ``uv.lock`` before
  building documentation and distributions, matching ``make release``.

0.10.0
------

Added
~~~~~

* Public rate-limit operation keys and an optional local access-token
  revocation lookup for token and hybrid profiles.
* Native CSRF cookie issuance from safe public handlers and a configurable
  exemption for requests with verified header credentials and no security cookies.
* Explicit allowlists for native webview WebSocket origins.

Fixed
~~~~~

* WebSocket connect-token redemption deadlines no longer expire established
  connections before their issuing credentials expire.
* ``FrozenDict`` rejects re-initialization through ``__init__`` with
  ``TypeError`` on both populated and empty instances.
* :class:`~litestar_security.providers.iap.GoogleIAPRequestAudience` and
  :class:`~litestar_security.providers.iap.GoogleIAPConfig` reject non-canonical
  HTTPS authorities, including mixed-case hostnames, port ``0``, and
  leading-zero ports, at startup.
* ``SecurityConfig.iap`` accepts any non-text ``Sequence`` of
  ``GoogleIAPConfig`` entries, matching its type annotation.

Changed
~~~~~~~

* Single-class callback redirect and return-destination helpers in
  ``providers/oauth/_routes.py`` are scoped onto their owning classes.

0.9.5
-----

Fixed
~~~~~

* The generated OAuth callback redirects only the failures its ``error``
  reason codes name. Any other error raised while the callback completes, such
  as a server fault, a throttled request, or a permission error, keeps its
  HTTP status and headers and reaches the application's exception handlers
  instead of redirecting with ``?error=invalid_callback``.
* :func:`~litestar_security.providers.oauth.decode_provider_tokens` raises
  ``ValueError`` for a deeply nested payload, as documented, instead of
  ``RecursionError``.
* ``SecurityConfig.iap`` rejects a value or sequence entry that is not a
  ``GoogleIAPConfig`` at startup, and ``SecurityConfig.iap_configs`` reads a
  list assigned after construction as separate entries.
* :class:`~litestar_security.providers.iap.GoogleIAPRequestAudience` rejects
  an origin with an empty port, such as ``https://api.example.com:``.

Changed
~~~~~~~

* Google IAP verification prepares the assertion header name and the
  additional claim names once at startup instead of on every request, and
  frozen mappings are built without an intermediate copy.
* The OAuth account store conformance check compares retained provider tokens
  with ``==``.

0.9.4
-----

Added
~~~~~

* :class:`~litestar_security.providers.iap.GoogleIAPClaims` exposes
  ``identity_source``, ``workforce_identity``
  (:class:`~litestar_security.providers.iap.GoogleIAPWorkforceIdentity`),
  ``iam_principal``, and ``additional_claims``, a read-only mapping of the
  verified top-level claims named in
  ``GoogleIAPConfig(additional_claim_names=...)``. A malformed federated claim
  rejects the assertion
  (`#108 <https://github.com/cofin/litestar-security/issues/108>`__).
* :class:`~litestar_security.providers.iap.GoogleIAPConfig` accepts ``name``,
  an alternate ``https`` ``issuer``, ``subject_required=False``, and a callable
  ``audience``. :class:`~litestar_security.providers.iap.GoogleIAPRequestAudience`
  expects ``aud`` to equal a configured origin followed by the request path.
  Each mechanism still accepts exactly one ``iss``
  (`#109 <https://github.com/cofin/litestar-security/issues/109>`__).
* ``SecurityConfig.iap`` accepts a sequence of ``GoogleIAPConfig`` entries with
  distinct names and header names, and ``SecurityConfig.iap_configs`` returns
  them in registration order
  (`#109 <https://github.com/cofin/litestar-security/issues/109>`__).
* An ``IdentityResolver`` may return ``NoCredentials()`` when verified claims
  carry no identity for the application. That mechanism then contributes no
  principal or evidence and any other presented credential decides
  (`#109 <https://github.com/cofin/litestar-security/issues/109>`__).

Changed
~~~~~~~

* ``GoogleIAPClaims.subject`` and ``GoogleIAPClaims.normalized_subject`` are
  typed ``str | None``. They are ``None`` only when the mechanism sets
  ``subject_required=False`` and the assertion has no ``sub``.
* ``GoogleIAPClaims.spiffe_id`` reads ``iam_principal`` before the subject, so
  ``is_agent_identity`` and ``is_machine_principal`` hold for assertions
  without ``sub``
  (`#108 <https://github.com/cofin/litestar-security/issues/108>`__).
* ``IdentityResolution`` includes ``NoCredentials``.

0.9.3
-----

Fixed
~~~~~

* A generated OAuth callback with no ``state`` parameter no longer fails
  parameter validation with a JSON ``400``. It is treated like a forged or
  replayed ``state``: the browser goes to ``failure_redirect`` with
  ``?error=invalid_callback``, or receives the classified JSON error when
  ``failure_redirect`` is not set
  (`#105 <https://github.com/cofin/litestar-security/issues/105>`__).

0.9.2
-----

Fixed
~~~~~

* The generated ``GET {route_prefix}/oauth/{provider}/callback`` route now
  sends the browser back to the application. Session logins, links, scope
  upgrades, and revalidations answer with ``303 See Other`` to the
  transaction's validated ``return_to`` instead of a JSON body. Token logins
  and OIDC reauthentication still answer with JSON because their bodies carry
  credentials that must not travel in a URL
  (`#103 <https://github.com/cofin/litestar-security/issues/103>`__).
* A provider callback carrying ``?error=`` (for example, the user cancelling
  on the consent screen) no longer fails parameter validation. The callback
  consumes the transaction and redirects to its ``return_to`` with
  ``?error=access_denied`` or ``?error=provider_error``. Failures after the
  transaction is consumed redirect the same way with ``provider_error``,
  ``account_conflict``, ``account_error``, ``unavailable``, or
  ``invalid_callback``
  (`#103 <https://github.com/cofin/litestar-security/issues/103>`__).

Added
~~~~~

* :class:`~litestar_security.providers.oauth.OAuthConfig` accepts
  ``callback_redirect`` (default ``True``; ``False`` restores JSON callback
  responses) and ``failure_redirect``, a same-site path used when a failing
  callback's transaction cannot be resolved. Without ``failure_redirect`` such
  failures keep their classified JSON error
  (`#103 <https://github.com/cofin/litestar-security/issues/103>`__).

Changed
~~~~~~~

* :class:`~litestar_security.providers.oauth.OAuthLifecycle` gains
  ``cancel_callback(provider=, state=, request=)``, which consumes a callback
  the provider answered with an error and returns its ``return_to``. Custom
  ``OAuthLifecycle`` implementations must add it;
  :class:`~litestar_security.providers.oauth.OAuthLifecycleService` provides
  it. ``complete_callback()`` is unchanged.

0.9.1
-----

Fixed
~~~~~

* Every mapping the library freezes is now a read-only ``dict`` subclass
  instead of ``MappingProxyType``, so ``json``, ``msgspec``, and Litestar's
  serializers encode it directly. This covers OAuth and OIDC
  :attr:`ProviderIdentity.raw_claims <litestar_security.providers.oauth.ProviderIdentity.raw_claims>`,
  JWT ``raw`` claims and headers, authorization snapshot ``tenant_roles`` and
  ``attributes``, IAP sign-in attributes, Keycloak client roles, session
  display metadata, and configuration mappings. Persisting GitHub profile
  claims (which include a nested ``plan`` object) to a JSON column no longer
  fails with ``Unsupported type: <class 'mappingproxy'>``. The mappings still
  reject assignment and other in-place changes with ``TypeError``.

0.9.0
-----

Fixed
~~~~~

* :class:`~litestar_security.providers.oauth.GitHubOAuthProvider` accepts
  GitHub's documented token response. A missing ``expires_in`` now yields
  ``expires_at=None`` on
  :class:`~litestar_security.providers.oauth.ProviderTokenSet`,
  :class:`~litestar_security.providers.oauth.ProviderGrant`, and
  :class:`~litestar_security.providers.oauth.ProviderTokenReference` instead of
  failing the callback, and the new
  ``OAuthEndpointConfig.response_scope_separator`` (``","`` for GitHub, ``" "``
  by default) parses comma-separated granted scopes. Custom
  ``OAuthAccountStore`` implementations
  must persist an absent expiry
  (`#100 <https://github.com/cofin/litestar-security/issues/100>`__).
* :func:`~litestar_security.providers.oauth.encode_provider_tokens` and
  :func:`~litestar_security.providers.oauth.decode_provider_tokens` expose the
  canonical retained-token plaintext so stores no longer hand-write a format
  that can drop fields, and
  ``assert_oauth_account_store_conformance``
  now checks retained-token round-trips (including an absent expiry) and
  version-checked ``replace_tokens`` and ``discard_tokens`` for stores that
  retain tokens
  (`#100 <https://github.com/cofin/litestar-security/issues/100>`__).

0.8.0
-----

Added
~~~~~

* :class:`~litestar_security.providers.jwks.JWKSJWTVerifier` is exported from
  :mod:`litestar_security.providers.jwks` and :mod:`litestar_security.providers`
  for synchronous JWKS-backed JWT verification, and
  :func:`~litestar_security.providers.oidc.oidc_provider`,
  :func:`~litestar_security.providers.oidc.google_oidc_provider`, and
  :func:`~litestar_security.providers.oidc.keycloak_oidc_provider` accept
  ``jwks`` directly (mutually exclusive with ``verifier``, with optional
  ``worker_limits``) so synchronous OIDC setup uses public APIs only
  (`#98 <https://github.com/cofin/litestar-security/issues/98>`__).
* Usernameless (discoverable credential) passkey authentication is supported by
  making ``account_id`` optional on
  :class:`~litestar_security.accounts.schemas.PasskeyAuthenticationStart`,
  :class:`~litestar_security.accounts.schemas.PasskeyVerification`,
  :class:`~litestar_security.accounts.WebAuthnChallenge` (for authentication
  ceremonies only), and
  :meth:`~litestar_security.accounts.PasskeyService.begin_authentication`.
  :meth:`~litestar_security.accounts.PasskeyService.authenticate` returns
  :class:`~litestar_security.accounts.VerifiedPasskeyAuthentication` carrying
  the resolved ``account_id`` and
  :class:`~litestar_security.AuthenticationEvidence` while enforcing strict
  bound/unbound ceremony symmetry, and passkey registration requests
  ``residentKey: "preferred"`` so new credentials are discoverable where the
  authenticator supports it. ``discoverable_authentication=False`` on
  :class:`~litestar_security.config.PasskeyConfig` or
  :class:`~litestar_security.accounts.PasskeyService` turns usernameless
  ceremonies off
  (`#97 <https://github.com/cofin/litestar-security/issues/97>`__).
* :meth:`~litestar_security.providers.oauth.StepUpOAuthAuthorizer.from_step_up_service`
  constructs an OAuth step-up authorizer over
  :class:`~litestar_security.accounts.StepUpService` and
  ``SecurityEpochStore`` with default
  ``Authorization``/``Cookie`` transport-binding derivation matching the
  generated step-up controller.

Changed
~~~~~~~

* ``WebAuthnChallengeStore`` implementations
  must persist ``account_id=None`` for discoverable authentication challenges;
  SQL-backed stores need a nullable column.
  ``assert_webauthn_challenge_store_conformance``
  checks the round trip.
* :class:`~litestar_security.accounts.schemas.PasskeyVerification` is
  constructed with keyword arguments only.
* :meth:`~litestar_security.accounts.PasskeyService.begin_authentication` can
  return ``InvalidCredentials`` when a discoverable ceremony is refused.
* Generated passkey step-up verifies through
  :meth:`~litestar_security.accounts.PasskeyService.authenticate`, the single
  extension point for assertion policy.

Fixed
~~~~~

* :meth:`~litestar_security.accounts.MFAService.begin_totp_enrollment` passes
  ``name`` and ``issuer_name`` as keyword arguments to
  ``pyotp.TOTP.provisioning_uri`` for ``pyotp >= 2.11`` compatibility
  (`#94 <https://github.com/cofin/litestar-security/issues/94>`__).
* The generated ``POST <prefix>/step-up/{purpose}`` controller registers the
  OAuth step-up purposes ``oauth-link``, ``oauth-unlink``,
  ``oauth-scope-upgrade``, and ``oauth-provider-token-management`` with strong
  factors (``password`` and ``passkey``) while remaining deny-by-default for
  unknown purposes
  (`#95 <https://github.com/cofin/litestar-security/issues/95>`__).
* :class:`~litestar_security.accounts.MFARequired` and
  :class:`~litestar_security.accounts.schemas.LocalMFAChallenge` expose active
  ``totp_method_ids``, and
  :meth:`~litestar_security.accounts.MFALoginService.verify` resolves active
  TOTP factors through ``LoginMethodStore``
  via :meth:`~litestar_security.accounts.MFAService.verify_any_totp` when
  ``method_id`` is omitted on ``/login/mfa`` or ``/token/mfa``
  (`#96 <https://github.com/cofin/litestar-security/issues/96>`__).

0.7.3
-----

Changed
~~~~~~~

* Upgrade ``ruff`` and ``ruff-pre-commit`` to v0.17.6
  (`#89 <https://github.com/cofin/litestar-security/pull/89>`__,
  `#92 <https://github.com/cofin/litestar-security/pull/92>`__),
  and ``conventional-pre-commit`` to v4.5.0
  (`#92 <https://github.com/cofin/litestar-security/pull/92>`__).

Fixed
~~~~~

* :attr:`litestar_security.providers.iap.GoogleIAPClaims.spiffe_id` recognizes
  nonprod Google Cloud Agent Identity subjects
  (``principal://agents-nonprod.global....`` and
  ``principalSet://agents-nonprod.global....``) issued by staging and autopush
  environments, so
  :attr:`~litestar_security.providers.iap.GoogleIAPClaims.is_agent_identity` and
  :attr:`~litestar_security.providers.iap.GoogleIAPClaims.is_machine_principal`
  return ``True`` for those callers
  (`#91 <https://github.com/cofin/litestar-security/issues/91>`__, `#92 <https://github.com/cofin/litestar-security/pull/92>`__).

0.7.2
-----

Added
~~~~~

* ``GitHubOAuthProvider`` accepts an optional asynchronous ``resolver``
  parameter for DNS-pinned address resolution, matching ``OAuthProviderClient``
  (`#88 <https://github.com/cofin/litestar-security/pull/88>`__).
* ``OAuthProviderClient.stream_pinned`` exposes DNS-pinned outbound HTTP
  response streaming with bound ``Host`` headers and TLS SNI for custom
  ``OAuthProvider`` implementations
  (`#88 <https://github.com/cofin/litestar-security/pull/88>`__).

Changed
~~~~~~~

* :meth:`~litestar_security.plugin.SecurityPlugin.on_app_init` reuses a single
  compiled ``OpenAPISchemeSet`` across OpenAPI component registration and route
  policy compilation instead of scanning the authentication registry twice at
  startup, and ``OAuthLocalAuthTransport`` removes per-request
  ``inspect.isawaitable`` branching during local login, re-authentication, and
  logout coordination
  (`#88 <https://github.com/cofin/litestar-security/pull/88>`__).
* Adopt the official Litestar Security brand banners, favicons, Shibuya theme
  styling, and categorized documentation navigation in ``docs/`` and
  ``README.md``
  (`#88 <https://github.com/cofin/litestar-security/pull/88>`__).
* Update GitHub Actions workflows to ``pypa/gh-action-pypi-publish`` v1.14.3
  (`#84 <https://github.com/cofin/litestar-security/pull/84>`__),
  ``astral-sh/setup-uv`` v10.3.3
  (`#85 <https://github.com/cofin/litestar-security/pull/85>`__),
  and ``amannn/action-semantic-pull-request`` v6.1.2
  (`#86 <https://github.com/cofin/litestar-security/pull/86>`__), and upgrade
  ``ruff`` and ``ruff-pre-commit`` to v0.17.4
  (`#87 <https://github.com/cofin/litestar-security/pull/87>`__,
  `#88 <https://github.com/cofin/litestar-security/pull/88>`__).

Fixed
~~~~~

* Synchronize generated ``operationId`` listings in ``docs/generated-routes.rst``
  (``PasskeyAuthenticationVerify``, ``OAuthRevalidate``, ``OAuthReauthenticate``),
  hierarchical ``exclude_from_auth`` guidance in ``docs/resource-server.rst``, and
  store conformance helper coverage in ``docs/customization.rst``
  (`#88 <https://github.com/cofin/litestar-security/pull/88>`__).

0.7.1
-----

Fixed
~~~~~

* :mod:`litestar_security.accounts` now exports
  :class:`~litestar_security.accounts.Argon2PasswordHasher`,
  :class:`~litestar_security.accounts.MFAService`,
  :class:`~litestar_security.accounts.MFALoginService`, and
  :class:`~litestar_security.accounts.PyWebAuthnVerifier` directly at import time
  so runtime annotations succeed without optional extras installed, enforcing
  the ``[argon2]``, ``[mfa]``, and ``[passkeys]`` extras strictly at adapter
  instantiation (`#75 <https://github.com/cofin/litestar-security/issues/75>`__, `#83 <https://github.com/cofin/litestar-security/pull/83>`__).
  :class:`~litestar_security.typing.MissingDependencyError` also maps optional
  modules to their declared ``litestar-security`` extra names instead of
  distribution names.
* :class:`~litestar_security.AuthenticationRegistry` wraps custom
  :class:`~litestar_security.CredentialSlot` implementations owning
  ``authorization.bearer`` when coordinating
  :class:`~litestar_security.providers.api_key.APIKeyConfig`
  ``accept_authorization_bearer=True`` prefixes, and includes
  ``additional_security_schemes`` when emitting RFC 9728
  ``WWW-Authenticate: Bearer resource_metadata="..."`` challenges on ``401``
  responses (`#80 <https://github.com/cofin/litestar-security/issues/80>`__, `#83 <https://github.com/cofin/litestar-security/pull/83>`__).
* :attr:`litestar_security.providers.iap.GoogleIAPClaims.spiffe_id` rejects URI
  query and fragment components, ``.``/``..`` path segments, trailing slashes,
  and leading or trailing dots in the authority (`#81 <https://github.com/cofin/litestar-security/issues/81>`__, `#83 <https://github.com/cofin/litestar-security/pull/83>`__).
* Correct the :class:`~litestar_security.providers.iap.GoogleIAPClaims`
  principal resolver return contract and Bearer API-key configuration references
  in ``docs/providers.rst`` (`#83 <https://github.com/cofin/litestar-security/pull/83>`__).

0.7.0
-----

Added
~~~~~

* :class:`~litestar_security.providers.api_key.APIKeyConfig` adds
  ``accept_authorization_bearer: bool = False`` (`#80 <https://github.com/cofin/litestar-security/issues/80>`__, `#82 <https://github.com/cofin/litestar-security/pull/82>`__).
  When enabled, :class:`~litestar_security.providers.api_key.APIKeyConfig` extracts
  prefixed API keys from ``Authorization: Bearer <prefix>_<key_id>_<secret>`` when
  its dedicated header is absent, coordinates prefix exclusion automatically with a
  co-registered :class:`~litestar_security.providers.jwt.CompositeBearerConfig`,
  :class:`~litestar_security.providers.oidc.ServiceTokenConfig`, or
  :class:`~litestar_security.accounts.LocalAuth` Bearer JWT slot,
  and projects both the ``APIKey`` header scheme and ``APIKeyBearer`` HTTP Bearer
  scheme into OpenAPI.
* :class:`~litestar_security.providers.iap.GoogleIAPClaims` adds
  ``normalized_subject``, ``spiffe_id``, ``is_service_account``,
  ``is_agent_identity``, and ``is_machine_principal`` properties
  (`#81 <https://github.com/cofin/litestar-security/issues/81>`__, `#82 <https://github.com/cofin/litestar-security/pull/82>`__) so application
  identity resolvers can distinguish human Google Workspace assertions from
  allowlisted Google Cloud service accounts (``*.gserviceaccount.com``) and
  Vertex AI Agent Engine / GKE Workload Identity SPIFFE workload principals
  (``principal://agents.global....``, ``principalSet://agents.global....``,
  ``spiffe://...``).

Changed
~~~~~~~

* Update GitHub Actions workflows to ``actions/deploy-pages`` v5.0.1 (`#63 <https://github.com/cofin/litestar-security/pull/63>`__),
  ``codecov/codecov-action`` v7.1.1 (`#67 <https://github.com/cofin/litestar-security/pull/67>`__),
  ``astral-sh/setup-uv`` v10.2.0 (`#70 <https://github.com/cofin/litestar-security/pull/70>`__),
  ``actions/upload-artifact`` v7.0.2 (`#73 <https://github.com/cofin/litestar-security/pull/73>`__),
  and ``actions/download-artifact`` v8.0.2 (`#74 <https://github.com/cofin/litestar-security/pull/74>`__, `#82 <https://github.com/cofin/litestar-security/pull/82>`__).

Fixed
~~~~~

* Pure ``litestar_security.accounts`` contracts, value records, exceptions,
  :class:`~litestar_security.accounts.AESGCMSecretProtector`,
  :class:`~litestar_security.accounts.StepUpService`,
  :class:`~litestar_security.accounts.PasskeyService`,
  :class:`~litestar_security.accounts.LocalAuth`,
  :class:`~litestar_security.accounts.LocalAuthConfig`,
  :class:`~litestar_security.accounts.LocalAuthService`, controller builders, and
  ``litestar_security.testing`` in-memory stores and conformance harnesses no
  longer require the optional ``argon2``, ``mfa`` (``pyotp``), or ``passkeys``
  (``webauthn``) extras (`#75 <https://github.com/cofin/litestar-security/issues/75>`__, `#56 <https://github.com/cofin/litestar-security/pull/56>`__, `#82 <https://github.com/cofin/litestar-security/pull/82>`__).
  Only the concrete third-party SDK adapter classes
  (:class:`~litestar_security.accounts.Argon2PasswordHasher`,
  :class:`~litestar_security.accounts.MFAService`,
  :class:`~litestar_security.accounts.MFALoginService`, and
  :class:`~litestar_security.accounts.PyWebAuthnVerifier`) require their
  corresponding optional package.

0.6.0
-----

Changed (breaking)
~~~~~~~~~~~~~~~~~~

* The ``all`` extra is removed. Install the capabilities a deployment actually
  uses instead: ``argon2``, ``mfa``, ``passkeys``, and ``oauth`` remain, and
  they compose — ``pip install 'litestar-security[mfa,passkeys]'``. Replace
  ``litestar-security[all]`` with the explicit set.
* ``requires_team_role`` is replaced by :func:`~litestar_security.requires_tenant_role`
  with parameter ``tenant_parameter: str = "tenant_id"``, unifying multi-tenancy
  authorization around tenants across the codebase.
* :class:`~litestar_security.AuthorizationSnapshot` replaces ``team_roles`` with
  ``tenant_roles: Mapping[str, frozenset[str]]``.
* :class:`~litestar_security.CredentialRestrictions` removes ``team_ids`` and
  uses ``tenant_ids`` exclusively for tenant scoping bounds.

Added
~~~~~

* :func:`~litestar_security.requires_tenant_role` evaluates role membership within a
  tenant identified by a parsed path parameter.
* ``litestar security routes`` renders the compiled security posture of every
  registered route: policy, whether authentication runs, CSRF enforcement, and
  inherited guards. Excluded routes that still carry an inherited guard are
  flagged, because guards are cumulative in Litestar and such a route is still
  denied.
* ``SecurityConfig.exclude_opt_key`` configures the name of the route ``opt``
  key that excludes a route from authentication, mirroring ``exclude_opt_key``
  on Litestar's own security backends. Defaults to ``exclude_from_auth``.
* ``ProtectedResourceConfig.register_route`` suppresses registration of the
  RFC 9728 metadata route while keeping the document described and advertised.
  RFC 9728 pins the document to the application root, so two plugins that both
  publish it otherwise fail at startup with a duplicate handler registration.

Fixed
~~~~~

* ``exclude_from_auth`` is read by truthiness, as Litestar reads it. A falsy
  value means "authenticate this route" instead of raising at startup, so a
  handler can opt back in underneath an excluded router and configurations that
  asset plugins expose no longer prevent an application from starting.
* An exclusion no longer derives a CSRF demand. A single excluded route could
  previously make an application with a session-capable mechanism fail to start
  unless it configured native CSRF or a named ``ExternalCSRF``, which meant
  mounting an asset plugin forced an unrelated CSRF decision. Excluded routes
  are left to Litestar's own CSRF middleware; session-capable protected routes
  still require CSRF coverage.


0.5.0
-----

Added
~~~~~

* Layer-level route exclusions: routers and controllers now support
  ``opt={"exclude_from_auth": True}`` or ``exclude_from_auth=True``, allowing
  plugin-mounted subtrees (such as static-file routers from ``litestar-vite``)
  to be exempted from global security requirements without raising configuration
  errors. Child routes retain the ability to override parent exclusion policies.
* Per-account conditional MFA login challenges: ``MFAConfig.require_at_login``
  now accepts ``"enrolled"`` in addition to boolean flags. When enabled, only
  accounts that have enrolled a second factor (TOTP or passkey) receive an MFA
  challenge during password login, allowing accounts without configured factors
  to log in directly.
* Configurable password policy: ``PasswordPolicy`` now defaults to a minimum
  length of 12 characters (lowered from 15). ``LocalAuthConfig`` and
  ``RegistrationPolicy`` accept a customizable ``PasswordPolicy`` instance to
  configure custom minimum/maximum lengths and byte sizes for account
  registration, password changes, and recovery flows.
* Backend conformance test hooks: ``assert_security_backend_conformance`` now accepts
  a ``create_account`` async hook and an ``identifiers`` factory taking
  ``(namespace, sequence)``, enabling relational and strict database backends with
  typed account columns and foreign-key constraints to participate in full conformance
  verification. Without a factory, ``create_account`` receives the fixed conformance
  account identifiers; with one, it receives the factory-derived identifiers instead,
  and every account-scoped identifier the per-store scenarios reference comes from the
  factory. Accounts the scenarios register through the store itself keep their
  backend-generated identifiers and need no seeding.
* ``LoginMethodStore`` gains ``list_methods``, the port that reports an account's
  viable login methods. This is a breaking change for every custom
  ``LoginMethodStore`` implementation: the MFA service validates any supplied
  login-method store against the protocol in every ``require_at_login`` mode, so
  implementations must add ``list_methods`` before upgrading.
  ``require_at_login="enrolled"`` reads the enrolled set through it.

Fixed
~~~~~

* Session rotation recovery: ``NativeSessionAuth.establish`` falls back to creating
  a new session when rebinding a stale or expired session cookie, preventing 503
  ``VerificationUnavailable`` errors during login.
* Optional dependency isolation in testing: ``litestar_security.testing`` uses lazy
  attribute resolution for optional MFA and WebAuthn symbols, allowing unit tests and
  test kits to import cleanly without requiring optional dependencies installed.


0.4.0
-----

Changed (breaking)
~~~~~~~~~~~~~~~~~~

* Public records, transport shapes, and verifier protocols now use semantic
  names. The release renames ``LocalAccountRecord`` to ``LocalAccountState``,
  ``SessionRecord`` to ``UserAuthSession``, ``StepUpRecord`` to
  ``StepUpGrantState``, ``PasskeyRecord`` to ``PasskeyMetadata``,
  ``APIKeyRecord`` to ``APIKeyState``, ``WebSocketConnectTokenRecord`` to
  ``WebSocketConnectAuthorization``, ``AssertionRecordStatus`` to
  ``PasskeyAssertionStatus``, and ``InvalidWebAuthnResponseError`` to
  ``WebAuthnVerificationError``.
* The remaining protocol and wire names change from ``RequestAuthenticator``
  to ``CredentialVerifier``, ``JWKSFetchRequest``/``JWKSFetchResponse`` to
  ``JWKSFetchTarget``/``JWKSFetchOutcome``, ``OAuthHTTPRequest`` to
  ``OAuthRequestObservation``, ``RouteStatus`` to ``OperationMessage``,
  ``OAuthRouteStatus`` to ``OAuthOperationSummary``,
  ``ConsumeStatus``/``ConsumeOutcome`` to
  ``VerificationStatus``/``VerificationOutcome``, and ``JWKSCacheEntry`` to
  ``JWKSSource``. No compatibility aliases are provided; generated clients and
  stored OpenAPI fixtures must be regenerated.
* ``OAuthRouteService`` is replaced by the presentation-neutral
  ``OAuthLifecycle`` protocol. Custom controllers call ``begin()``,
  ``complete_callback()``, ``establish_login()``, unlink, revoke, logout,
  operations. The concrete ``OAuthLifecycleService.callback()`` remains the
  generated-route adapter.
* OAuth persistence is one atomic ``OAuthAccountStore`` aggregate. Provider
  identities are globally unique by provider, issuer, and subject, one account
  can link at most one identity for a provider, scope upgrades confirm the
  callback identity exactly, and unlink is provider-bound. Split token-vault,
  login-resolution, and revocation-retry store APIs are removed.
* Authorization guard factories consistently use the ``requires_*`` prefix:
  for example, ``require_scope`` becomes ``requires_scope`` and
  ``require_all_of`` becomes ``requires_all_of``. The singular spellings are
  removed without aliases.

Added
~~~~~

* ``ResolvedUserAuthSession`` and ``UserAuthSessionResolver`` let session and
  hybrid profiles perform one consistent authoritative session/account read.
  A configured resolver never falls back after an invalid result or outage;
  applications may omit it to retain the composed three-read path.
* Remote-key authentication uses a shared 128-entry LRU of prepared verifiers.
  A selected key change replaces cached material even when ``kid`` and
  algorithm are unchanged.
* Google IAP assertions enforce the ten-minute maximum lifetime plus twice the
  configured skew. ``GoogleIAPClaims`` now exposes hosted domain, access
  levels, device ID, and a validated immutable ``GoogleIAPExternalIdentity``
  instead of arbitrary nested claims. IAP authenticates only the WebSocket
  upgrade; long-lived sockets still require evidence-expiry and authorization
  refresh supervision.
* ``MemoryOAuthTransactionStore`` performs bounded expiry cleanup and defaults
  to a maximum of 1,024 live transactions, rejecting new state at capacity.
* OAuth provider confirmation is split into two explicit operations.
  ``REVALIDATE`` confirms possession of the exact linked identity and never
  produces freshness evidence. Capability-gated OIDC ``REAUTHENTICATE`` uses
  ``max_age``, requires signed ``auth_time``, enforces configured ACR/AMR,
  account epoch and browser/session bindings, and returns one purpose-bound
  ``StepUpCredential``. Generated routes expose ``/revalidate`` and
  ``/reauthenticate/{purpose}`` under each provider.
* ``discover_oidc_provider()`` and ``discover_google_oidc_provider()`` compose
  generic or Google OIDC providers from application-owned shared discovery and
  JWKS resources. GitHub profile and verified-email requests now run
  concurrently through the provider's bounded async HTTP client.


0.3.0
-----

Changed (breaking)
~~~~~~~~~~~~~~~~~~

* Public domain and protocol types now use semantic names. No compatibility
  aliases are provided: ``TOTPEnrollment`` becomes
  ``TOTPProvisioningGrant``, ``RecoveryCodes`` becomes
  ``RecoveryCodeGrant``, ``StepUpGrant`` becomes ``StepUpCredential``,
  ``AssertionRecordResult`` becomes ``AssertionRecordStatus``,
  ``PasskeySummary`` becomes ``PasskeyRecord``, ``PasswordPolicyResult``
  becomes ``PasswordPolicyDecision``, ``PasswordVerificationResult`` becomes
  ``PasswordVerificationOutcome``, ``RateLimitRequest`` becomes
  ``RateLimitAttempt``, ``LocalAccount`` becomes ``LocalAccountRecord``,
  ``InvalidLifecycleRequest`` becomes ``LifecycleRejected``,
  ``PasswordChangeResult`` becomes ``PasswordChangeOutcome``,
  ``RevokeLoginMethodResult`` becomes ``RevokeLoginMethodOutcome``,
  ``RegistrationResult`` becomes ``RegistrationOutcome``, ``ConsumeResult``
  becomes ``ConsumeOutcome``, ``PasswordResetResult`` becomes
  ``PasswordResetOutcome``, ``RotateRefreshResult`` becomes
  ``RefreshRotationOutcome``, ``PrepareRefreshResult`` becomes
  ``RefreshPreflightOutcome``, ``RefreshTokenResponse`` becomes ``TokenPair``,
  and ``UnlinkResult`` becomes ``UnlinkOutcome``.
* Generated-route schemas follow the same rule:
  ``LocalMFARequiredResponse`` to ``LocalMFAChallenge``,
  ``LocalMFACompletionRequest`` to ``LocalMFACompletion``,
  ``LocalRegistrationRequest`` to ``LocalRegistration``,
  ``LocalInvitationRegistrationRequest`` to ``LocalInvitationRegistration``,
  ``LocalIdentifierRequest`` to ``LocalIdentifier``, ``LocalTokenRequest`` to
  ``LocalToken``, ``LocalPasswordResetRequest`` to ``LocalPasswordReset``,
  ``LocalPasswordChangeRequest`` to ``LocalPasswordChange``,
  ``LocalAccountResponse`` to ``LocalAccount``, ``RouteStatusResponse`` to
  ``RouteStatus``, ``LocalSessionResponse`` to ``LocalSession``, and
  ``LocalSessionListResponse`` to ``LocalSessionList``.
* The remaining account schemas are renamed: ``TOTPEnrollmentRequest`` to
  ``TOTPEnrollment``, ``TOTPEnrollmentResponse`` to ``TOTPProvisioning``,
  ``TOTPVerificationRequest`` to ``TOTPVerification``,
  ``StepUpAuthorizedRequest`` to ``StepUpAuthorization``,
  ``RecoveryCodesResponse`` to ``RecoveryCodes``, ``StepUpRequest`` to
  ``StepUpVerification``, ``StepUpResponse`` to ``StepUpGrant``,
  ``PasskeyRegistrationOptionsRequest`` to ``PasskeyRegistrationStart``,
  ``PasskeyAuthenticationOptionsRequest`` to ``PasskeyAuthenticationStart``,
  ``PasskeyVerifyRequest`` to ``PasskeyVerification``,
  ``PasskeyOptionsResponse`` to ``PasskeyOptions``, and
  ``PasskeySummaryResponse`` to ``PasskeySummary``.
* OAuth schemas are renamed: ``OAuthRouteResponse`` to ``OAuthRouteStatus``,
  ``OAuthLinkRequest`` to ``OAuthLink``, ``OAuthScopeRequest`` to
  ``OAuthScopeUpgrade``, ``OAuthStepUpRequest`` to ``OAuthStepUp``,
  ``OIDCBackchannelLogoutRequest`` to ``OIDCBackchannelLogout``, and
  ``OAuthLogoutResult`` to ``OAuthLogout``.
* Custom ``JWKSCache`` implementations must return a stable
  ``JWKSCacheCoordinator`` from ``coordinator(issuer, jwks_uri)``. It owns
  refresh, forced-refresh, negative-cache, and lifecycle state shared by every
  provider using that cache.

Added
~~~~~

* ``SecurityConfig(exclude=[...])`` accepts path patterns that remove matching
  routes from security. Excluded operations are anonymous in runtime policy and
  OpenAPI. Conflicting route-level ``auth`` is rejected, and unmatched patterns
  warn once. See the composition guide.
* ``ProtectedResourceConfig`` publishes an RFC 9728 protected-resource metadata
  document. Its path derives from the resource URL and optional ``route_prefix``;
  the root-resource default is ``/.well-known/oauth-protected-resource``. The
  endpoint is anonymous, supports conditional ``304`` responses, and configures
  cache age, authorization servers, scopes, bearer methods, and documentation
  URL. ``ProtectedResourceMetadata`` and ``build_protected_resource_handler``
  expose the document contract and handler builder. See the resource-server
  guide.
* Applicable RFC 6750 Bearer challenges advertise the canonical metadata URL in
  ``resource_metadata``. Set ``advertise_resource_metadata=False`` to disable
  the hint without removing the endpoint.
* ``CachedJWKSProvider(cache=...)`` accepts a ``JWKSCache``.
  ``InMemoryJWKSCache`` remains the default. Sharing a cache shares immutable
  ``JWKSSnapshot`` values and refresh coordination across providers.
* ``OIDCDiscoveryClient.discover(issuer, discovery_url=...)`` supports metadata
  outside the conventional well-known URL. The override must use the issuer's
  exact origin.
* ``RouteDocs`` lets applications rename and describe generated-route tag groups
  and transform operation IDs and route names. Stable group keys remain fixed,
  and unknown groups are rejected. See the generated-routes guide.
* ``SecurityConfig.wire_rename`` applies one generated-body naming policy to
  request decoding, response encoding, and OpenAPI. It accepts ``lower``,
  ``upper``, ``camel``, ``pascal``, ``kebab``, or a callable; the default stays
  snake case. ``wire_forbid_unknown_fields`` controls unknown request members
  and defaults to strict rejection.
* ``WirePolicy``, ``wire_struct()``, ``RouteError``, and ``ProblemDetail`` expose
  generated-route wire and error-schema contracts.
* ``RaisedErrorSchema`` declares the schema and media type produced by custom
  exception rendering. It changes only OpenAPI; exception handling remains
  application-owned.

Changed
~~~~~~~

* All ten generated tag groups now include descriptions and pass through the
  application's ``RouteDocs`` configuration.
* Generated OAuth routes now let application exception handlers render provider
  and account failures. Status codes, sanitized messages, and ``Retry-After``
  behavior are unchanged.
* Raised ``400``, ``401``, ``429``, and ``503`` responses are documented as
  ``RouteError`` rather than ``RouteStatus``. ``RouteStatus`` remains the body
  returned by success and conflict responses, and typed second-factor
  challenges retain their own schemas. Generated clients should be regenerated.
* With ``ProblemDetailsPlugin(enable_for_all_http_exceptions=True)``, generated
  routes document raised errors as ``ProblemDetail`` with
  ``application/problem+json``. Default plugin configuration leaves the
  document unchanged.
* Generated routes warn once when a custom response class could invalidate
  documented response bodies. A complete ``RaisedErrorSchema`` supplies the
  missing OpenAPI contract and suppresses the warning.

Fixed
~~~~~

* Providers sharing a ``JWKSCache`` coalesce cold, expired, and unknown-key
  refreshes into one upstream fetch. Closing one provider does not cancel
  shared work still used by another.
* Path exclusions compile consistently across runtime authentication and
  OpenAPI, including routes registered by other Litestar plugins.
* Generated error schemas match the bodies and media types applications render
  without overwriting returned response schemas.

Development
~~~~~~~~~~~

* Reorganized tests by behavior and introduced shared fixtures, adversarial
  corpora, provider performance checks, and shuffled CI execution.
* Replaced the global 100% branch-coverage requirement with a 95% global gate
  plus a hard 100% gate for security-critical authentication, authorization,
  token, OAuth transaction, refresh, and WebSocket paths.
* Moved architecture and forbidden-import checks into lint-time tooling,
  removed Hypothesis and low-signal structural tests, and made lint include
  untracked source files.
* Updated CI actions and removed duplicate optional-extra synchronization.

0.2.0
-----

Changed (breaking)
~~~~~~~~~~~~~~~~~~

* ``intersect_authorization`` is renamed ``resolve_authorization``. The old name
  described the implementation rather than the result, and ``resolve_`` matches
  the naming the rest of the surface uses. No alias ships for the old name.
* The WebSocket ticket family is renamed for what it authorizes, because the
  library already issues access and refresh tokens to users and "ticket" gave no
  clue which kind of value one was:

  .. list-table::
     :header-rows: 1

     * - Before
       - After
     * - ``WebSocketTicketRecord``
       - ``WebSocketConnectTokenRecord``
     * - ``IssuedWebSocketTicket``
       - ``IssuedWebSocketConnectToken``
     * - ``WebSocketTicketStore``
       - ``WebSocketConnectTokenStore``
     * - ``WebSocketTicketService``
       - ``WebSocketConnectTokenService``
     * - ``InMemoryWebSocketTicketStore``
       - ``InMemoryWebSocketConnectTokenStore``
     * - ``WebSocketTicketUnavailableError``
       - ``WebSocketConnectTokenUnavailableError``
     * - ``issue_websocket_ticket()``
       - ``issue_websocket_connect_token()``

* Fields on public WebSocket types move with that rename, so an application
  constructing them by keyword must be updated: ``WebSocketHandshake.ticket``
  becomes ``.connect_token``, ``WebSocketConnectTokenRecord.ticket_id`` becomes
  ``.connect_token_id``, and ``WebSocketSecurityConfig.ticket_store``,
  ``.ticket_ttl``, ``.maximum_ticket_ttl`` and ``.ticket_query_parameter`` take
  the matching ``connect_token`` names.
* Three WebSocket values on the wire change with the name. The handshake query
  parameter defaults to ``connect_token`` rather than ``ticket``, so a browser
  that builds the URL itself sends the new name unless the application sets
  ``connect_token_query_parameter`` back to ``ticket``. The issued credential is
  prefixed ``wsct.`` rather than ``wst.``. The HMAC domain separator becomes
  ``litestar-security/websocket-connect-token/v1``, which invalidates every
  stored digest; connect tokens are short-lived, so an in-flight credential
  fails closed and the client requests another. The evidence a connection
  records also reads ``websocket-connect-token``.
* Every generated ``/auth`` body is now ``snake_case``. The MFA, passkey,
  step-up, and OAuth provider routes previously used camel-case members on both
  requests and responses: ``stepUpGrant``, ``methodId``, ``enrollmentId``,
  ``userName``, ``accountId``, ``providerAccountId``, ``credentialId``,
  ``displayName``, ``createdAt``, ``lastUsedAt``, ``expiresAt``,
  ``provisioningUri``, ``backupEligible``, ``backupState``, and ``returnTo``
  are now spelled with underscores. Local account, session, token, and password
  routes were already ``snake_case`` and are unchanged.
* Every generated ``/auth`` body now rejects a member it does not model with a
  ``400``. Previously an unrecognized field was silently discarded, so a client
  on a stale spelling of an optional field received a successful response with
  the field's default rather than an error.
* Six MFA and passkey routes advertised ``201 Created`` while returning
  ``200 OK``, and the OAuth revoke and logout routes returned ``201`` for
  operations that create nothing. Every route now declares the status it
  returns. Enrolling a TOTP factor and registering a passkey still return
  ``201``.
* The three removal routes moved from ``DELETE`` with a request body to
  ``POST``, since the step-up grant they require travels in that body:
  ``POST /auth/mfa/totp/{method_id}/remove``,
  ``POST /auth/passkeys/{credential_id}/remove``, and
  ``POST /auth/oauth/{provider}/links/{provider_account_id}/unlink``.
* The body those three share, and the recovery-code replacement body, was named
  ``RecoveryCodesRequest`` even where no recovery code was involved. It is now
  ``StepUpAuthorizedRequest``.
* ``LocalRouteResponse`` and ``MFAStatusResponse`` were identical single-field
  bodies and are replaced by one ``RouteStatusResponse``.
* The OAuth lifecycle response carried three unrelated values in
  ``provider_account_id``: the provider account, the local account, and a count
  of revoked sessions rendered as a string. These are now
  ``provider_account_id``, ``account_id``, and ``revoked_sessions``, and a
  response omits the members its operation did not resolve.
* ``OIDCSessionLogoutStore`` now owns atomic back-channel ``jti`` replay
  consumption. ``revoke_frontchannel()`` additionally requires the caller's
  browser-binding digest and returns ``int | None`` so a rejected binding is
  distinguishable from a successful zero-session revocation. Custom stores must
  implement the widened protocol.
* WebSocket connect-token stores and callers must preserve the account
  ``security_epoch``. Issuance requires the epoch, and consumption requires an
  authoritative asynchronous epoch callback so a burned token cannot establish
  a connection after account-wide revocation.
* Argon2, TOTP, and WebAuthn are no longer installed by the core distribution.
  Applications using local passwords, MFA, or passkeys must install
  ``litestar-security[argon2]``, ``litestar-security[mfa]``, or
  ``litestar-security[passkeys]`` respectively; ``litestar-security[all]``
  installs every optional feature.

Added
~~~~~

* ``WireStruct``, the shared base carrying that convention, is exported from the
  package root so applications can define their own schemas on the same
  casing and strictness policy.
* ``litestar_security.typing`` exposes dependency-availability flags and
  ``require_dependency``, which raises where a capability is used and names the
  distribution to install. The flags resolve when they are read, so importing
  the module never imports what it describes.
* Typed ``SecureController`` and ``PublicController`` base classes compile an
  ``auth`` ``ClassVar`` into native Litestar route metadata, with explicit
  precedence and bypass-conflict validation.
* ``exclude()`` is a first-class authentication policy for routes that bypass
  the security evaluator while retaining ordinary CSRF derivation. It rejects
  contradictory authentication policy at application startup.
* ``LocalKeyRing`` can mint and verify bounded, purpose-specific capability
  JWTs for application-owned flows such as signed download URLs.
* ``MFAConfig.require_at_login`` adds password-login MFA completion routes:
  ``POST /auth/login/mfa`` and ``POST /auth/token/mfa``. A verified password can
  now return the typed ``MFARequired`` outcome backed by an atomic,
  digest-only, reveal-once ``MFALoginChallengeStore``.
* ``HttpxJWKSFetcher`` provides a default bounded httpx transport with ETag
  revalidation, redirect and environment-proxy refusal, public-address
  validation, injectable DNS/transport seams, and owned-client lifecycle.
* ``forwarded_client_key()`` derives rate-limit keys from explicitly trusted
  proxy CIDRs using a bounded right-to-left ``X-Forwarded-For`` walk and safe
  peer fallback.
* ``AESGCMSecretProtector`` and ``AESGCMOAuthTransactionProtector`` provide
  versioned, non-deterministic authenticated encryption with associated-data
  binding for MFA secrets and OAuth transaction/vault state.
* ``WebSocketConnectTokenIssuer`` resolves a named WebSocket handler's compiled
  security plan and mints a policy-bound connect token through the
  ``websocket_connect_tokens`` dependency.
* ``InMemoryLocalAccountStore`` and ``InMemorySecurityBackend.accounts`` provide
  deterministic references for local-account, native-session, refresh-family,
  registration, recovery, purpose-token, and login-method ports. The aggregate
  backend exposes separate MFA, passkey, OAuth/OIDC, API-key, and WebSocket
  reference attributes.
* ``litestar_security.testing`` now exports reference resolvers, revocation
  sources, and conformance helpers for the shipped atomic security contracts and
  protectors. ``StoreConformanceFactories`` and
  ``assert_security_backend_conformance`` run an application's selected
  backend scenarios.
* ``StepUpOAuthAuthorizer`` bridges OAuth link/unlink operations to local
  step-up grants. The OAuth testing surface also includes an encrypted
  revocation-retry store and atomic OIDC session-logout references.

Security
~~~~~~~~

* Bearer and session assurance is anchored to the original authentication
  time, preserves evidence expiry through session establishment, and fails
  closed when a token omits or corrupts the required freshness claims.
* Recovery-code digests are account-bound. Passkey counters remain monotonic
  from zero, clone-risk state cannot be silently cleared, and the attestation
  trait is set only after cryptographic chain verification.
* Discovered OIDC authorization, token, and end-session endpoints must share the
  issuer origin or appear in ``allowed_oauth_origins``. OAuth token and
  revocation requests pin a freshly resolved public IP while retaining the
  original HTTP Host and TLS SNI, reject mixed/private DNS answers, compression,
  redirects, and oversized responses, and keep JWKS trust separate. GitHub
  profile responses are independently bounded and reject compression.
* WebSocket connect tokens carry the account security epoch and revalidate it
  after atomic consumption. Policy fingerprints use a versioned canonical JSON
  encoding rather than representation-dependent values.
* Static security headers are backfilled onto error responses as well as
  successful responses. Dynamic nonce CSP replaces stale/conflicting response
  values deterministically, ``SecurityHeadersConfig.hardened()`` supplies an
  opt-in baseline, and notification destinations reject control characters.
* Front-channel OIDC logout is browser-binding aware and rate limited. Security
  evaluators and generated routes classify application-port failures and fail
  closed without exposing provider or credential details.

Changed
~~~~~~~

* ``litestar_security.accounts`` and ``litestar_security.websocket`` were
  reorganized internally. Unrenamed account and configuration imports remain
  available from their documented package exports: account wire schemas and
  generated controllers moved into ``schemas`` and ``controllers``
  sub-packages, and the WebSocket module became a package of layered modules.
  The worker budget, metrics port, and blocking-call bridge now live in
  ``litestar_security.workers``; ``litestar_security.config`` re-exports them.
* OAuth now has a formal zero-dependency ``oauth`` feature marker. Core and
  ``accounts`` imports remain usable when optional feature packages are absent;
  accessing an unavailable feature raises an actionable installation error.
* ``RateLimiter.acquire()`` now promises exact atomic admission. The reference
  ``StoreRateLimiter`` serializes complete multi-bucket accounting across
  instances in one process and documents that applications need an atomic
  backend for multi-process deployment.
* The default local-account rate-limit map is exhaustive and deny-by-default,
  covering factor removal, verification confirmation, OAuth logout, and
  step-up operations. Recovery and verification requests equalize durable-store
  work for absent and present identifiers.
* Authorization resolution only narrows credential-derived team roles, verifier
  caches share configured worker budgets, and local password reauthentication
  checks current account state and security epoch.
* Public routes remain excluded from native CSRF unless they declare
  ``csrf_required=True``; authentication bypass routes retain ordinary CSRF
  derivation instead of inheriting the public-route exception.

0.1.0
-----

Added
~~~~~

* Typed principal/context/session runtime, authentication policy, authorization
  guards, native OpenAPI, and strict failure outcomes.
* Explicit local session, token, and hybrid account lifecycle with rotating
  refresh families, MFA, passkeys, step-up, rate limiting, and generated routes.
* OAuth/OIDC, Google IAP, GitHub, Keycloak, opaque API-key, external workload
  JWT, team/tenant, and WebSocket integrations.
* Local signing/JWKS, strict discovery, bounded remote rotation, optional CSP,
  native security headers, conformance helpers, deterministic examples, and
  complete release automation.

Deferred
~~~~~~~~

* DPoP.
* Production mTLS.
* Full Keycloak UMA.

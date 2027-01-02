Authentication providers
========================

Choose the provider that matches where identity is established:

* Local accounts support session, token, and hybrid applications.
* OAuth and OpenID Connect support browser sign-in and account linking.
* Google IAP verifies the assertion added by the IAP proxy for one exact
  audience.
* API keys authenticate service clients from a digest-only application store.
* Workload JWTs and opaque OAuth 2.0 bearer tokens authenticate callers
  through pinned issuers, audiences, JWKS endpoints, RFC 7662 introspection,
  or Google ``tokeninfo``.

Adding a provider makes its authentication mechanism available. Route policy
decides where it is accepted, and an application ``authorization_resolver``
loads scopes, roles, capabilities, teams, and tenants for the verified
principal.

Outbound HTTP backends and transports
--------------------------------------

Providers that make outbound HTTP calls (JWKS fetchers, OIDC discovery, OAuth
providers, Sign in with Apple, and opaque token verifiers) share one pinned
client built on :class:`~litestar_security.providers.HTTPTransport` and
:class:`~litestar_security.providers.HTTPPolicy`. Responses return
:class:`~litestar_security.providers.HTTPOutcome`, and validation or network
failures raise :class:`~litestar_security.providers.HTTPTransportError`.

Install an optional HTTP extra for built-in outbound requests:

* ``litestar-security[httpx]`` installs ``httpx`` as the default outbound HTTP
  backend.
* ``litestar-security[httpx2]`` installs ``httpx2`` for opt-in
  ``http_backend="httpx2"`` selection.

Runtime availability is exposed through ``HTTPX_INSTALLED`` and
``HTTPX2_INSTALLED`` in :mod:`litestar_security.typing`.

Pass a custom :class:`~litestar_security.providers.HTTPTransport` via
``SecurityConfig(http_client=...)`` to apply it as the default transport across
owned outbound provider clients (OAuth providers, JWKS providers and fetchers,
and bearer token verifiers). Clients configured with an explicit ``transport=``
or ``http_backend=`` keep their own setting:

.. code-block:: python

   from litestar_security import SecurityConfig


   security = SecurityConfig(http_client=custom_transport)

Individual providers and verifiers also accept ``transport=``, ``resolver=``,
and ``http_backend=`` directly.

OAuth transaction and token protection
--------------------------------------

OAuth transactions (PKCE verifier, nonce, and callback bindings) are stored in
the application's Litestar ``Store`` or
:class:`~litestar_security.BaseSecurityStore` (``SecurityConfig(store=...)``,
defaulting to ``app.stores.get(DEFAULT_STORE_NAME)`` under namespace
``"oauth_tx"``). Durable OAuth links, grants, retained tokens, and revocation
retry state live in ``CredentialStore`` as ``CredentialState`` rows with
``kind="oauth"``, paired with ``AccountStore``.

Pass a :class:`~litestar_security.SecretKeyRing` to ``SecurityConfig(secret=...)``
so the plugin derives domain-separated AES-256-GCM keys and peppers for
transactions and retained tokens automatically. When wiring
``OAuthTransactionService`` or ``OAuthAccountService`` directly, construct an
:class:`~litestar_security.AESGCMSecretProtector` with versioned
:class:`~litestar_security.SecretKey` values:

.. code-block:: python

   from litestar_security import AESGCMSecretProtector, SecretKey
   from litestar_security.providers.oauth import (
       OAuthAccountService,
       OAuthTransactionService,
   )


   protector = AESGCMSecretProtector(
       active_key=SecretKey(
           "v2",
           application_secret_store.get_bytes("oauth-secret-protector/v2"),
       ),
       retained_keys=(
           SecretKey(
               "v1",
               application_secret_store.get_bytes("oauth-secret-protector/v1"),
           ),
       ),
   )
   transactions = OAuthTransactionService(
       store=security_store,
       pepper=application_secret_store.get_bytes("oauth-tx-pepper/v2"),
       redirects=redirect_policy,
       protector=protector,
   )
   accounts = OAuthAccountService(
       account_store,
       credential_store,
       protector=protector,
   )

The values returned by ``application_secret_store`` are application-owned,
exactly 32-byte key material from a KMS or secret store, never hard-coded
literals. During rotation, retain the previous key before making the new key
active, then remove it only after envelopes under the earlier version have
expired or been replaced.

Run :func:`~litestar_security.testing.assert_secret_protector_conformance`
against a fresh protector factory,
:func:`~litestar_security.testing.assert_credential_store_conformance` against
your ``CredentialStore`` factory, and
:func:`~litestar_security.testing.assert_security_store_conformance` against
your Litestar ``Store`` factory to verify these contracts.

``CredentialStore`` is the shared durable boundary across passwords, TOTP,
recovery codes, passkeys, and OAuth links. ``OAuthAccountService`` persists
each link as a ``CredentialState`` record keyed by ``lookup_key`` and handles
provisioning, exact identity linking, scope upgrades, refresh
compare-and-swap, and revocation retry staging; the library ships no ORM or
database-specific adapter.

Token responses that omit ``expires_in`` produce credentials that do not
expire: ``ProviderTokenSet.expires_at``, ``ProviderGrant.expires_at``, and
``ProviderTokenReference.expires_at`` are ``None``, so a store must persist an
absent expiry. GitHub OAuth app tokens take this form. A present ``expires_in``
must still be a positive integer.

A store that retains tokens should encrypt the output of
``encode_provider_tokens()`` and restore it with ``decode_provider_tokens()``
rather than define its own format; the pair preserves every field, including
an absent expiry, and rejects malformed plaintext with ``ValueError``:

.. code-block:: python

   from litestar_security.providers.oauth import decode_provider_tokens, encode_provider_tokens


   protected = await protector.protect(encode_provider_tokens(tokens), associated_data=aad)
   restored = decode_provider_tokens(await protector.unprotect(protected, associated_data=aad))

Custom OAuth transaction helpers can also use
``oauth_transaction_associated_data()`` to build the domain-separated AEAD
associated data for PKCE verifiers and nonces, and ``aware_utc()`` to validate
and normalize timezone-aware timestamps to UTC without private imports.

:func:`~litestar_security.testing.assert_credential_store_conformance` checks
atomic ``create``, version-checked ``compare_and_update``, and final-method
``remove`` semantics across all ``CredentialState`` rows, including retained
OAuth token updates and absent-expiry round-trips.

``OAuthEndpointConfig.response_scope_separator`` controls how the ``scope``
member of a token response is split. It defaults to the RFC 6749 space;
``GitHubOAuthProvider`` sets it to a comma to match GitHub's responses.
Authorization requests always send space-separated scopes.

Declarative providers and custom OAuth subclasses
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Pass ``providers=(...)`` to :class:`~litestar_security.providers.oauth.OAuthConfig`
alongside ``SecurityConfig(secret=..., store=..., accounts=..., credentials=..., sessions=...)``
so ``SecurityPlugin`` binds ``OAuthTransactionService``, ``OAuthAccountService``,
and ``OAuthLifecycleService`` at startup. ``OAuthConfig`` accepts either
``providers=`` or a pre-built ``oauth_service=``, never both:

.. code-block:: python

   from litestar_security import SecretKeyRing, SecurityConfig
   from litestar_security.providers.oauth import (
       GitHubOAuthProvider,
       OAuthConfig,
       OAuthProviderRegistration,
       SecretStr,
   )


   github = GitHubOAuthProvider(
       client_id="github-client-id",
       client_secret=SecretStr(application_secret_store.get_str("oauth/github-secret")),
   )
   security = SecurityConfig(
       secret=SecretKeyRing.from_secret(master_secret),
       store=security_store,
       accounts=account_store,
       credentials=credential_store,
       sessions=session_store,
       oauth=OAuthConfig(
           providers=(
               OAuthProviderRegistration(
                   provider=github,
                   redirect_uri="https://app.example.com/auth/oauth/github/callback",
                   default_scopes=frozenset({"read:user", "user:email"}),
               ),
           ),
           allowed_return_to=("/", "/dashboard"),
           failure_redirect="/login",
       ),
   )

To integrate a custom OAuth 2.0 provider, subclass ``OAuth2Provider`` (from
``litestar_security.providers.oauth._provider``) and override
``fetch_identity(http, tokens)``. The base class handles authorization URLs,
PKCE, code exchange, refresh, and scope validation:

.. code-block:: python

   from litestar_security.providers.oauth import (
       OAuthProviderClient,
       ProviderIdentity,
       ProviderTokenSet,
   )
   from litestar_security.providers.oauth._provider import OAuth2Provider


   class ExampleOAuthProvider(OAuth2Provider):
       async def fetch_identity(
           self, http: OAuthProviderClient, tokens: ProviderTokenSet
       ) -> ProviderIdentity:
           outcome = await http.exchange_pinned(
               "GET",
               "https://api.example.com/userinfo",
               headers={"Authorization": f"Bearer {tokens.access_token.get_secret_value()}"},
           )
           ...

To customize generated OAuth routes, set ``register_routes=False`` on
``OAuthConfig`` and subclass ``OAuthController`` (from
``litestar_security.providers.oauth._routes``) in your application routes.

Callback redirects
~~~~~~~~~~~~~~~~~~

The provider sends the browser to ``GET /auth/oauth/{provider}/callback``, so
the generated route answers with ``303 See Other`` to the ``return_to`` the
flow began with. That value was checked against
``OAuthRedirectPolicy.return_to`` when the flow started:

.. code-block:: python

   from litestar_security.providers.oauth import OAuthConfig


   oauth = OAuthConfig(
       oauth_service=oauth_service,
       failure_redirect="/login",
   )

``GET /auth/oauth/github/login?return_to=/dashboard`` ends at ``/dashboard``
once the session is established. Links, scope upgrades, and revalidations
redirect the same way. Token logins and OIDC reauthentication answer with JSON
because their bodies carry credentials that must not appear in a URL.

A failure redirects to ``return_to`` with an ``error`` query parameter:

* ``access_denied``: the user declined on the provider's consent screen.
* ``provider_error``: the provider returned another error or could not be
  reached.
* ``account_conflict``: the provider identity is linked to another account.
* ``account_error``: the account operation was refused.
* ``unavailable``: transaction or local-session storage is unavailable.
* ``invalid_callback``: the callback did not match a pending transaction, or
  the local sign-in was rejected.

Any other error raised while the callback completes, such as a server fault or
a throttled request, is not redirected. It keeps its HTTP status and reaches
the application's exception handlers.

When the failing callback's transaction cannot be resolved, for example a
missing, forged, or replayed ``state``, the browser goes to
``failure_redirect`` instead.
Without ``failure_redirect`` those failures answer with the classified JSON
error. Pass ``callback_redirect=False`` to answer every callback with JSON.

Redirecting a failure or a revalidation to ``return_to`` relies on
``OAuthLifecycleService`` consuming the transaction. With a custom
``OAuthLifecycle`` those cases go to ``failure_redirect`` or answer with JSON.

Custom controllers that call ``OAuthLifecycleService.complete_callback()``
directly are unaffected: it still returns the presentation-neutral outcome and
raises the same exceptions.

Provider confirmation
~~~~~~~~~~~~~~~~~~~~~

``POST /auth/oauth/{provider}/revalidate`` confirms that the browser still
controls the exact identity linked to the local account. It does not assert
fresh authentication and cannot issue a step-up credential.

``POST /auth/oauth/{provider}/reauthenticate/{purpose}`` is available only for
providers implementing ``OAuthReauthenticationProvider`` and purposes present
in that provider's ``OIDCReauthenticationPolicy`` mapping. OIDC reauthentication
uses ``max_age`` (zero forces authentication), requires signed ``auth_time``,
and checks the configured ACR and AMR requirements before issuing a one-use,
purpose-bound ``StepUpCredential``. GitHub account selection is not fresh
authentication and therefore cannot provide this capability.

Use ``discover_oidc_provider()`` or ``discover_google_oidc_provider()`` when the
application owns shared ``OIDCDiscoveryClient`` and ``JWKSProvider`` resources.
The returned provider owns only its OAuth HTTP client; closing it does not close
the shared discovery or JWKS resources.

When discovery metadata is already available, the synchronous factories
``oidc_provider()``, ``google_oidc_provider()``, and
``keycloak_oidc_provider()`` accept either an explicit ``verifier=`` or a
shared ``jwks=`` provider (mutually exclusive, with optional ``worker_limits=``
when using ``jwks=``). Passing ``jwks=`` constructs a ``JWKSJWTVerifier``
pinned to the metadata issuer, client audience, and allowed ID-token
algorithms:

.. code-block:: python

   from litestar_security.providers.oidc import oidc_provider


   provider = oidc_provider(
       name="corp",
       client_id="corp-web",
       client_secret=client_secret,
       metadata=metadata,
       jwks=jwks_provider,
       worker_limits=workers,
   )

OAuth step-up authorization
~~~~~~~~~~~~~~~~~~~~~~~~~~~

Link, unlink, scope-upgrade, and provider-token-management routes require a
purpose-bound step-up grant. Use
``StepUpOAuthAuthorizer.from_step_up_service()`` to connect the local
``StepUpService`` and ``AccountStore`` to ``OAuthConfig`` without
re-implementing request transport-binding extraction:

.. code-block:: python

   from litestar_security.providers.oauth import StepUpOAuthAuthorizer


   step_up_authorizer = StepUpOAuthAuthorizer.from_step_up_service(
       step_up_service,
       epochs=account_store,
   )

By default, ``from_step_up_service()`` derives the transport binding from the
``Authorization`` header, then the attached Litestar session (native
``litestar-security`` session and binding IDs, server-side session ID, or
canonicalized session payload), and falls back to the raw ``Cookie`` header
only when no session is attached. This matches the generated step-up controller
and fails closed when no transport proof is present. Supply custom
``transport_binding`` or ``session_binding`` callables when an application uses
a different transport or callback-session binding.

A grant issued from provider reauthentication is bound on the callback
request, a browser redirect that carries cookies but no ``Authorization``
header. Token-mode applications that later present a bearer token must supply
a ``transport_binding`` that is stable across both requests.

Sign in with Apple
------------------

Sign in with Apple differs from standard OIDC flows in four practical ways:

* Web callbacks requesting ``name`` or ``email`` scopes arrive as a cross-site
  ``application/x-www-form-urlencoded`` ``POST`` (``response_mode=form_post``),
  which requires a ``SameSite=None; Secure`` browser-binding cookie and a
  public callback handler that coexists with CSRF protection.
* The client secret is a short-lived ``ES256`` JWT signed with the application's
  ``.p8`` key rather than a static secret.
* Apple delivers the user's name only on the first authorization via an
  unsigned ``user`` form field, may send ``email_verified`` and
  ``is_private_email`` as strings (``"true"`` / ``"false"``), and issues
  ``@privaterelay.appleid.com`` relay addresses.
* Native iOS apps authenticate through ``ASAuthorizationAppleIDProvider`` using
  an App Bundle ID audience without a browser redirect or ``redirect_uri``.

Web sign-in (``form_post``)
~~~~~~~~~~~~~~~~~~~~~~~~~~~

Use :class:`~litestar_security.providers.oauth.AppleClientSecretSigner`,
:class:`~litestar_security.providers.oauth.AppleOAuthProvider`,
:func:`~litestar_security.providers.oauth.apple_jwks_source`, and
:meth:`~litestar_security.providers.oauth.OAuthProviderRegistration.apple` to
configure web sign-in alongside native or external CSRF:

.. code-block:: python

   from litestar_security.providers.jwks import CachedJWKSProvider, HttpxJWKSFetcher
   from litestar_security.providers.oauth import (
       AppleClientSecretSigner,
       AppleOAuthProvider,
       OAuthProviderRegistration,
       apple_jwks_source,
   )


   jwks = CachedJWKSProvider(
       entries=(apple_jwks_source(),),
       fetcher=HttpxJWKSFetcher(),
       fetcher_owned=True,
   )
   signer = AppleClientSecretSigner(
       team_id="TEAMID1234",
       key_id="KEYID12345",
       client_id="com.example.web",
       private_key=application_secret_store.get_bytes("apple/auth-key-p8"),
   )
   apple = AppleOAuthProvider(
       client_id="com.example.web",
       client_secret=signer,
       jwks=jwks,
       native_client_ids=frozenset({"com.example.ios"}),
   )
   registration = OAuthProviderRegistration.apple(
       provider=apple,
       redirect_uri="https://app.example.com/auth/oauth/apple/callback",
   )

When ``OAuthConfig`` uses a ``response_mode="form_post"`` registration (either
through ``providers=(registration,)`` or an ``OAuthLifecycleService``), it
automatically mounts ``POST /auth/oauth/{provider}/callback``
(``operationId="OAuthFormPostCallback"``) with ``auth=public()`` so cross-site
``form_post`` callbacks succeed alongside ``CSRFConfig``. Mixed apps (for
example GitHub on ``query`` and Apple on ``form_post``) mount both ``GET`` and
``POST`` callback routes and enforce each provider's configured delivery mode.

For ``form_post`` registrations, ``OAuthLifecycleService`` sets
``SameSite=None; Secure; HttpOnly`` on ``__Host-litestar-security-oauth`` so
the browser attaches the binding cookie to Apple's cross-site ``POST`` while
keeping ``SameSite=Lax`` for ``query`` providers. First-login ``user`` JSON is
parsed into ``ProviderIdentity.display_name`` (and ``raw_claims["apple_user"]``)
without trusting unsigned email values over the verified ``id_token``.

Native iOS exchange
~~~~~~~~~~~~~~~~~~~

Native iOS applications receive an ``identity_token`` (and optional
``authorization_code`` and first-login name) from
``ASAuthorizationAppleIDProvider``. Verify the token and optionally exchange
the authorization code with
:meth:`~litestar_security.providers.oauth.AppleOAuthProvider.exchange_native`
(or verify only with ``verify_identity_token()``):

.. code-block:: python

   from litestar import post
   from litestar.params import JSONBody
   from litestar_security import public
   from litestar_security.providers.oauth import AppleNativeExchange


   @post("/auth/apple/native", auth=public())
   async def apple_native_login(data: JSONBody[AppleNativeExchange]) -> dict[str, str]:
       outcome = await apple.exchange_native(
           identity_token=data.identity_token,
           authorization_code=data.authorization_code,
           nonce=data.nonce,
           raw_nonce=data.raw_nonce,
           user=data.user,
       )
       return {"subject": outcome.identity.subject, "audience": outcome.audience}

When ``client_secret`` is an ``AppleClientSecretSigner``, ``exchange_native()``
automatically signs a short-lived ``ES256`` client secret for the matched App
Bundle ID audience and exchanges ``authorization_code`` at Apple's token
endpoint without a ``redirect_uri``. Supply ``client_secret=None`` when your
application only verifies native ``identity_token`` JWTs without exchanging
authorization codes.

Server-to-Server notifications
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Verify Apple's signed account-change webhooks (``consent-revoked``,
``account-delete``, ``email-disabled``, and ``email-enabled``) with
:class:`~litestar_security.providers.oauth.AppleServerNotificationVerifier` and
:class:`~litestar_security.providers.oauth.AppleServerNotificationPayload`:

.. code-block:: python

   from litestar_security.providers.oauth import (
       AppleServerNotification,
       AppleServerNotificationPayload,
       AppleServerNotificationVerifier,
   )


   notification_verifier = AppleServerNotificationVerifier(
       audiences=frozenset({"com.example.web", "com.example.ios"}),
       jwks=jwks,
   )
   result = await notification_verifier.verify(payload)
   if isinstance(result, AppleServerNotification):
       ...

Google IAP human, service account, and agent identities
-------------------------------------------------------

When Google Identity-Aware Proxy fronts an application used by both Google
Workspace users and non-interactive callers (such as Cloud Run service accounts,
Vertex AI Agent Engine reasoning engines, or GKE Workload Identity workloads),
``GoogleIAPClaims`` exposes structured classification helpers so your
``IdentityResolver[GoogleIAPClaims, User]`` does not have to parse ``sub``
prefixes or ``email`` suffixes manually:

* ``claims.normalized_subject`` strips the leading ``accounts.google.com:``
  prefix added to Google-issued IAP assertions. It is ``None`` only when the
  mechanism sets ``subject_required=False`` and the assertion has no ``sub``.
* ``claims.is_service_account`` is ``True`` only for Google-issued assertions
  (no ``external_identity`` or ``hosted_domain``) whose ``email`` ends with
  ``gserviceaccount.com`` or ``.gserviceaccount.com``.
* ``claims.spiffe_id`` returns the validated ``principal://agents.global....``,
  ``principalSet://agents.global....``, ``principal://agents-nonprod.global....``,
  ``principalSet://agents-nonprod.global....``, or ``spiffe://...`` URI when
  present (and ``None`` for human users, service accounts, or GCIP external
  identities). It reads ``claims.iam_principal`` first and the subject second.
* ``claims.is_agent_identity`` and ``claims.is_machine_principal`` classify
  SPIFFE / Agent Identity workloads and combined non-human principals.
* ``claims.identity_source``, ``claims.workforce_identity`` (``iam_principal``
  and ``workforce_pool_name``), and ``claims.iam_principal`` carry the
  federated identity claims of a Workforce Identity Federation or workload
  assertion. A malformed value rejects the assertion.
* ``claims.additional_claims`` holds the verified top-level claims named in
  ``GoogleIAPConfig(additional_claim_names=...)``, as a read-only mapping.
  Claims outside that allowlist are not exposed.

.. code-block:: python

   from litestar_security import IdentityResolution, InvalidCredentials, Principal
   from litestar_security.providers.iap import GoogleIAPClaims


   class IAPPrincipalResolver:
       def __init__(
           self,
           *,
           allowed_domains: frozenset[str],
           allowed_service_accounts: frozenset[str],
           allowed_spiffe_ids: frozenset[str],
       ) -> None:
           self._allowed_domains = allowed_domains
           self._allowed_service_accounts = allowed_service_accounts
           self._allowed_spiffe_ids = allowed_spiffe_ids

       async def resolve(self, claims: GoogleIAPClaims) -> IdentityResolution[dict[str, str]]:
           if claims.spiffe_id in self._allowed_spiffe_ids and claims.spiffe_id is not None:
               user = {"id": claims.spiffe_id, "kind": "agent"}
               return Principal(id=claims.spiffe_id, display_name=claims.spiffe_id, user=user)
           subject = claims.normalized_subject
           if subject is None:
               return InvalidCredentials()
           if claims.hosted_domain in self._allowed_domains and claims.email:
               user = {"id": subject, "email": claims.email, "kind": "human"}
               return Principal(id=subject, display_name=claims.email, user=user)
           if claims.is_service_account and claims.email in self._allowed_service_accounts:
               user = {"id": subject, "email": claims.email, "kind": "service_account"}
               return Principal(id=subject, display_name=claims.email, user=user)
           return InvalidCredentials()

Several Google IAP assertion headers
------------------------------------

``SecurityConfig.iap`` accepts one ``GoogleIAPConfig`` or a sequence of them.
Each entry is its own mechanism with its own header, issuer, audience rule,
and resolver, so an application can verify a second ES256 assertion header
signed by the same key set next to the default one. Every entry needs a
distinct ``name`` and ``header_name``.

.. code-block:: python

   from litestar_security import SecurityConfig
   from litestar_security.providers.iap import GoogleIAPConfig, GoogleIAPRequestAudience


   security = SecurityConfig(
       iap=[
           GoogleIAPConfig(
               audience="/projects/123/global/backendServices/456",
               identity_resolver=iap_resolver,
               jwks=jwks,
               subject_required=False,
           ),
           GoogleIAPConfig(
               name="workload-assertion",
               header_name="X-Example-Assertion",
               issuer="https://issuer.example.com",
               audience=GoogleIAPRequestAudience("https://api.example.com"),
               identity_resolver=iap_resolver,
               jwks=jwks,
               subject_required=False,
           ),
       ],
   )

The options that differ from the default mechanism are all explicit:

* ``issuer`` accepts one alternate ``https`` issuer. A mechanism accepts
  exactly its own ``iss``, so an assertion issued for one mechanism is
  rejected by the other even though both use the same keys. The JWKS provider
  needs a source for each issuer, both pointing at the IAP key set URL.
* ``audience`` accepts a callable that receives the connection and returns
  the accepted audience for that request. ``GoogleIAPRequestAudience`` expects
  ``aud`` to equal a configured origin followed by the raw request path, with
  no query string. The origin comes from configuration, never from the
  ``Host`` or ``X-Forwarded-*`` headers, and the comparison is an exact
  string match.
* ``name`` names the credential slot, the mechanism in route policies such as
  ``required("workload-assertion")``, the authentication evidence, and the
  OpenAPI security scheme. The default ``google-iap`` mechanism keeps the
  ``GoogleIAP`` scheme name.
* ``subject_required=False`` accepts an assertion with no ``sub``. The resolver
  receives ``claims.subject is None`` and decides from the other verified
  claims.

When a request carries both headers, both assertions are verified and both
resolvers run. A resolver returns ``NoCredentials()`` when a verified
assertion carries no identity the application can use, which leaves the
decision to the other header. A resolver that returns ``InvalidCredentials()``
rejects the request, and two headers that resolve to different principals are
also rejected.

.. code-block:: python

   from litestar_security import IdentityResolution, NoCredentials, Principal
   from litestar_security.providers.iap import GoogleIAPClaims


   class FederatedIAPResolver:
       async def resolve(self, claims: GoogleIAPClaims) -> IdentityResolution[dict[str, str]]:
           identity = claims.spiffe_id or claims.normalized_subject
           if identity is None:
               return NoCredentials()
           return Principal(id=identity, display_name=claims.email or identity, user={"id": identity})

API key Bearer extraction alongside JWTs
----------------------------------------

By default, ``APIKeyConfig`` reads keys only from its dedicated request header
(such as ``X-API-Key``). When CLI, SDK, or Model Context Protocol (MCP) clients
send prefixed API keys through ``Authorization: Bearer <prefix>_<key_id>_<secret>``,
enable ``accept_authorization_bearer=True``:

.. code-block:: python

   from litestar_security.providers.api_key import APIKeyConfig


   api_keys = APIKeyConfig(
       store=api_key_store,
       identity_resolver=api_key_resolver,
       pepper=api_key_pepper,
       accept_authorization_bearer=True,
   )

When ``accept_authorization_bearer=True`` is combined with
``SecurityConfig(bearer=...)``, ``ServiceTokenConfig``, or ``LocalAuth`` Bearer
tokens in the same ``SecurityConfig``, ``litestar-security`` automatically
routes ``Authorization: Bearer <prefix>_...`` credentials to the API key slot
while non-prefixed Bearer tokens continue through the JWT or opaque slot, and
projects both the header ``APIKey`` scheme and ``APIKeyBearer`` HTTP Bearer
scheme into OpenAPI. Startup validation rejects any prefix overlap between an
API key prefix and an ``OpaqueTokenSlot``.

Opaque OAuth 2.0 access tokens
------------------------------

Some OAuth 2.0 providers, including Google and RFC 7662 authorization servers,
issue opaque bearer access tokens instead of self-contained JWTs. Pass one or
more bearer sources to ``SecurityConfig(bearer=...)`` to accept opaque tokens
on their own or alongside signed JWT slots, ``ServiceTokenConfig``, local
access tokens, and prefixed API keys. ``SecurityConfig.bearer`` accepts
``ServiceTokenConfig``, ``BearerTokenSlot``, ``OpaqueTokenSlot``,
``JWTVerifier``, ``GoogleTokenInfoVerifier``, ``OAuthIntrospectionVerifier``,
or ``(source, resolver)`` pairs, and auto-composes them with
``LocalAuth.tokens`` or ``LocalAuth.hybrid`` under one
``authorization.bearer`` slot.

Google access tokens
~~~~~~~~~~~~~~~~~~~~

Use :class:`~litestar_security.providers.oauth.GoogleTokenInfoVerifier` with
:class:`~litestar_security.providers.oauth.CachedOpaqueTokenVerifier` to
verify Google OAuth 2.0 access tokens through
``oauth2.googleapis.com/tokeninfo`` over ``POST`` with an ``Authorization``
header (never in the URL query string):

.. code-block:: python

   from datetime import timedelta

   from litestar_security import Principal, SecurityConfig
   from litestar_security.providers.jwt import (
       BearerSlotSelector,
       BearerTokenSlot,
       OpaqueTokenClaims,
       OpaqueTokenSlot,
   )
   from litestar_security.providers.oauth import (
       CachedOpaqueTokenVerifier,
       GOOGLE_USERINFO_ENDPOINT,
       GoogleTokenInfoVerifier,
       OpaqueTokenCachePolicy,
   )


   class OpaqueUserResolver:
       async def resolve(self, claims: OpaqueTokenClaims) -> Principal[dict[str, str]]:
           account_key = f"{claims.issuer}:{claims.subject}"
           return Principal(
               id=account_key,
               display_name=claims.email if claims.email_verified else account_key,
               user={"id": account_key},
           )


   google_verifier = CachedOpaqueTokenVerifier(
       GoogleTokenInfoVerifier(
           audiences="1234567890-app.apps.googleusercontent.com",
           required_scopes=frozenset({"openid", "https://www.googleapis.com/auth/userinfo.email"}),
           userinfo_endpoint=GOOGLE_USERINFO_ENDPOINT,
       ),
       policy=OpaqueTokenCachePolicy(ttl=timedelta(seconds=60), maximum_entries=1_024),
   )

   security = SecurityConfig(
       bearer=(
           BearerTokenSlot(
               name="local-jwt",
               selector=BearerSlotSelector(
                   issuers=frozenset({jwt_validation.issuer}),
                   audiences=jwt_validation.audiences,
               ),
               verifier=jwt_verifier,
               resolver=jwt_resolver,
           ),
           OpaqueTokenSlot(
               name="google-oauth",
               verifier=google_verifier,
               prefixes=("ya29.",),
               resolver=OpaqueUserResolver(),
           ),
       ),
   )

When the composed bearer mechanism contains any ``OpaqueTokenSlot``, OpenAPI
omits ``bearerFormat: "JWT"`` on the HTTP bearer scheme and ``SecurityPlugin``
closes any verifier exposing ``aclose()`` during application shutdown. Both
``GoogleTokenInfoVerifier`` and ``OAuthIntrospectionVerifier`` accept
``http_policy=HTTPPolicy(...)``, ``transport=``, ``resolver=``, and
``http_backend=`` (defaulting to ``SecurityConfig.http_client`` when unset).

RFC 7662 token introspection
~~~~~~~~~~~~~~~~~~~~~~~~~~~~

For authorization servers that expose an :rfc:`7662` introspection endpoint,
use :class:`~litestar_security.providers.oauth.OAuthIntrospectionVerifier`
with :class:`~litestar_security.providers.jwt.OpaqueTokenValidationConfig`.
:class:`~litestar_security.providers.oidc.OIDCDiscoveryClient` also parses
optional ``introspection_endpoint`` and ``userinfo_endpoint`` URLs onto
:class:`~litestar_security.providers.oidc.OIDCMetadata` under the same HTTPS
and origin-pinning rules as other OAuth endpoints:

.. code-block:: python

   from litestar_security.providers.jwt import OpaqueTokenValidationConfig
   from litestar_security.providers.oauth import (
       CachedOpaqueTokenVerifier,
       OAuthClientAuth,
       OAuthIntrospectionVerifier,
       SecretStr,
   )


   introspection_verifier = CachedOpaqueTokenVerifier(
       OAuthIntrospectionVerifier(
           OpaqueTokenValidationConfig(
               issuer=metadata.issuer,
               audiences=frozenset({"orders-api"}),
               required_scopes=frozenset({"orders:read"}),
           ),
           introspection_endpoint=metadata.introspection_endpoint,
           userinfo_endpoint=metadata.userinfo_endpoint,
           client_id="orders-resource-server",
           client_secret=SecretStr(application_secret_store.get_str("oauth/introspection-secret")),
           client_auth=OAuthClientAuth.CLIENT_SECRET_BASIC,
       )
   )

``OAuthIntrospectionVerifier`` supports ``CLIENT_SECRET_BASIC`` (with
:rfc:`6749` form-encoded credentials), ``CLIENT_SECRET_POST``, and a separate
resource-server ``bearer_token``. Both ``client_secret`` and ``bearer_token``
accept a ``SecretStr`` or a synchronous factory callable.

Optional ``userinfo_endpoint`` enrichment runs only after primary
introspection or ``tokeninfo`` checks succeed (active state, audience or
client ID, expiry, and scopes), expects a JSON response, and fails closed if
``userinfo`` returns a conflicting ``sub``.

Routing, caching, and resolver rules
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

* **JOSE isolation**: Valid 3-segment JWS tokens route strictly to
  ``BearerTokenSlot``. Malformed JWS tokens and 5-segment JWE tokens whose
  first segment decodes to a JOSE header fail locally with ``401`` and never
  trigger outbound calls to an ``OpaqueTokenSlot``.
* **Prefix routing**: Multiple ``OpaqueTokenSlot`` entries must have
  non-overlapping ``prefixes``, and at most one slot may act as a catch-all
  with ``prefixes=()``. ``APIKeyConfig(accept_authorization_bearer=True)``
  cannot overlap any opaque slot prefix.
* **Identity keys and audiences**: Key application records on
  ``(claims.issuer, claims.subject)`` rather than bare ``claims.email``, and
  check ``claims.email_verified`` before using an email address. Pin exact
  OAuth client IDs in ``audiences`` or ``client_ids``. Avoid accepting shared
  CLI client IDs (such as the Google Cloud CLI client ID) unless paired with
  strict ``required_scopes`` and downstream authorization checks.
* **Revocation window**: ``CachedOpaqueTokenVerifier`` keys entries by the
  SHA-256 digest of the token (never storing raw bearer strings), caches only
  ``Authenticated`` outcomes, coalesces concurrent identical lookups, and
  caps each entry at ``min(policy.ttl, expires_at - now)`` (maximum 5 minutes).
  Revoked tokens remain accepted until the cached entry expires unless your
  application calls ``invalidate(token)`` or ``clear()``.
* **Maximum lifetime**: Setting ``OpaqueTokenValidationConfig.maximum_lifetime``
  rejects responses that omit ``iat``. Google ``tokeninfo`` commonly omits
  ``iat``, so leave ``maximum_lifetime=None`` unless your issuer returns it.

Tenant authorization
--------------------

Once authentication and authorization resolution are configured, a guard can
check the tenant named by the route:

.. code-block:: python

   from litestar import get

   from litestar_security import requires_tenant_role, required


   @get(
       "/tenants/{tenant_id:str}",
       auth=required(),
       guards=[requires_tenant_role(tenant_parameter="tenant_id", roles={"owner"})],
   )
   async def tenant_settings(tenant_id: str) -> dict[str, str]:
       return {"tenant_id": tenant_id}

The guard compares the path value with the server-resolved authorization
snapshot. A client cannot gain access by changing ``tenant_id``.

See :doc:`jwt-and-jwks` for local signing, OIDC discovery, remote keys, and
rotation. The repository's ``api-tenant-service`` example combines an API key,
a workload JWT, and tenant authorization.

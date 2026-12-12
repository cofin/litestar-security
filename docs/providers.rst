Authentication providers
========================

Choose the provider that matches where identity is established:

* Local accounts support session, token, and hybrid applications.
* OAuth and OpenID Connect support browser sign-in and account linking.
* Google IAP verifies the assertion added by the IAP proxy for one exact
  audience.
* API keys authenticate service clients from a digest-only application store.
* Workload JWTs authenticate non-user services through a pinned issuer,
  audience, and JWKS endpoint.

Adding a provider makes its authentication mechanism available. Route policy
decides where it is accepted, and an application ``authorization_resolver``
loads scopes, roles, capabilities, teams, and tenants for the verified
principal.

OAuth transaction and token protection
--------------------------------------

The in-memory OAuth references require an ``OAuthTransactionProtector`` so
that the PKCE verifier, nonce, and refreshable provider tokens are not kept as
plaintext. The first-party AES-256-GCM protector supplies that port to the
transaction store and aggregate account store:

.. code-block:: python

   from litestar_security.providers.oauth import (
       AESGCMOAuthTransactionProtector,
       MemoryOAuthAccountStore,
       MemoryOAuthTransactionStore,
       OAuthTransactionProtectorKey,
   )


   protector = AESGCMOAuthTransactionProtector(
       active_key=OAuthTransactionProtectorKey(
           "v2",
           application_secret_store.get_bytes("oauth-transaction-protector/v2"),
       ),
       retained_keys=(
           OAuthTransactionProtectorKey(
               "v1",
               application_secret_store.get_bytes("oauth-transaction-protector/v1"),
           ),
       ),
   )
   transactions = MemoryOAuthTransactionStore(protector=protector)
   accounts = MemoryOAuthAccountStore(
       provider="github",
       client_id="github-client-id",
       protector=protector,
   )

The values returned by ``application_secret_store`` are application-owned,
exactly 32-byte key material from a KMS or secret store, never hard-coded
literals. During rotation, retain the previous key before making the new key
active, then remove it only after envelopes under the earlier version have
expired or been replaced.

An application may instead supply its own protector. Run
:func:`~litestar_security.testing.assert_oauth_transaction_protector_conformance`
against a fresh instance factory to verify the public protection contract.

``OAuthAccountStore`` is the durable application boundary for provisioning,
exact identity linking, grants, retained tokens, refresh compare-and-swap, and
revocation retry staging. Implement each operation as one database transaction;
the library ships no ORM or database-specific adapter.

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

Custom ``OAuthTransactionStore`` and ``OAuthAccountStore`` implementations can
also use ``oauth_transaction_associated_data()`` to build the domain-separated
AEAD associated data for PKCE verifiers and nonces, and ``aware_utc()`` to
validate and normalize timezone-aware timestamps to UTC without private
imports.

:func:`~litestar_security.testing.assert_oauth_account_store_conformance`
checks retained tokens whenever a store accepts ``retain_tokens=True``: they
must round-trip with an absent expiry, and ``replace_tokens`` and
``discard_tokens`` must act only at the observed version.

``OAuthEndpointConfig.response_scope_separator`` controls how the ``scope``
member of a token response is split. It defaults to the RFC 6749 space;
``GitHubOAuthProvider`` sets it to a comma to match GitHub's responses.
Authorization requests always send space-separated scopes.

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
``StepUpService`` and ``SecurityEpochStore`` to ``OAuthConfig`` without
re-implementing request transport-binding extraction:

.. code-block:: python

   from litestar_security.providers.oauth import StepUpOAuthAuthorizer


   step_up_authorizer = StepUpOAuthAuthorizer.from_step_up_service(
       step_up_service,
       epochs=security_epoch_store,
   )

By default, ``from_step_up_service()`` derives the transport binding from the
``Authorization`` header with ``Cookie`` fallback, matching the generated
step-up controller, and fails closed when neither header is present. Supply
custom ``transport_binding`` or ``session_binding`` callables when an
application uses a different transport or callback-session binding.

A grant issued from provider reauthentication is bound on the callback
request, a browser redirect that carries cookies but no ``Authorization``
header. Token-mode applications that later present a bearer token must supply
a ``transport_binding`` that is stable across both requests.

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
``CompositeBearerConfig``, ``ServiceTokenConfig``, or ``LocalAuth`` Bearer
tokens in the same ``SecurityConfig``, ``litestar-security`` automatically
routes ``Authorization: Bearer <prefix>_...`` credentials to the API key slot
while non-prefixed Bearer tokens continue through the JWT slot, and projects
both the header ``APIKey`` scheme and ``APIKeyBearer`` HTTP Bearer scheme into
OpenAPI.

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

Customization and application ownership
=======================================

Core integration ports are deliberately small and atomic. Implement the
protocols needed by the selected feature, then run the matching helpers from
``litestar_security.testing``. ``InMemorySecurityBackend`` and deterministic
provider transports are references for tests and examples, not production
persistence.

Verify your backend
===================

Pass a fresh, isolated instance of each application-owned port to its matching
conformance helper. The ``0.14.0`` persistence model uses three core durable
stores, three optional durable stores, and one Litestar-native store for
short-lived state:

.. list-table::
   :header-rows: 1
   :widths: 30 42 28

   * - Protocol / Tier
     - Conformance helper
     - Reference
   * - ``AccountStore`` (core durable)
     - :func:`~litestar_security.testing.assert_account_store_conformance`
     - ``InMemorySecurityBackend.accounts``
   * - ``CredentialStore`` (core durable, ``CredentialState`` rows)
     - :func:`~litestar_security.testing.assert_credential_store_conformance`
     - ``InMemorySecurityBackend.credentials``
   * - ``SessionStore`` (core durable)
     - :func:`~litestar_security.testing.assert_session_store_conformance`
     - ``InMemorySecurityBackend.sessions``
   * - ``RefreshStore`` (optional durable)
     - :func:`~litestar_security.testing.assert_refresh_store_conformance`
     - ``InMemorySecurityBackend.refresh_tokens``
   * - ``APIKeyStore`` (optional durable)
     - :func:`~litestar_security.testing.assert_api_key_store_conformance`
     - ``InMemorySecurityBackend.api_keys``
   * - ``InvitationStore`` (optional durable, ``RegistrationPolicy.invite_only`` only)
     - :func:`~litestar_security.testing.assert_invitation_store_conformance`
     - ``InMemorySecurityBackend.invitations``
   * - Litestar ``Store`` / ``BaseSecurityStore`` (short-lived state)
     - :func:`~litestar_security.testing.assert_security_store_conformance`
     - ``InMemorySecurityBackend.store``

``CredentialStore`` stores ``CredentialState`` rows for ``password``, ``totp``,
``recovery_set``, ``passkey``, and ``oauth`` records so final-method removal is
checked atomically across all viable login kinds. Short-lived state (OAuth
transactions, MFA login challenges, TOTP enrollments, WebAuthn challenges,
step-up grants, verification and recovery tokens, WebSocket connect tokens,
OIDC logout markers, revoked JTIs, and rate-limit counters) shares the single
Litestar ``Store`` bound via ``SecurityConfig(store=...)``.

Supply only the capabilities that the application implements. Each factory must
return a new store so isolation checks catch shared state:

.. code-block:: python

   from litestar_security.testing import (
       InMemorySecurityBackend,
       StoreConformanceFactories,
       assert_security_backend_conformance,
   )


   async def verify_backend() -> None:
       await assert_security_backend_conformance(
           StoreConformanceFactories(
               account_store=lambda: InMemorySecurityBackend().accounts,
               credential_store=lambda: InMemorySecurityBackend().credentials,
               session_store=lambda: InMemorySecurityBackend().sessions,
               api_key_store=lambda: InMemorySecurityBackend().api_keys,
               store=lambda: InMemorySecurityBackend().store,
           )
       )

Run :func:`~litestar_security.testing.assert_secret_protector_conformance` to
verify custom ``SecretProtector`` implementations. Rate limiters (including
``StoreRateLimiter``) use the standalone
:func:`~litestar_security.testing.assert_rate_limiter_conformance` helper
because their factory is not a security-store factory.

Litestar store and multi-worker backends
========================================

By default, ``SecurityConfig(store=None)`` resolves
``app.stores.get(DEFAULT_STORE_NAME)`` (where ``DEFAULT_STORE_NAME`` is
``"litestar_security"``). You can pass an explicit store registry name
(``SecurityConfig(store="litestar_security")``) or a concrete Litestar
``Store`` instance.

Plain Litestar ``Store`` backends serialize read-modify-write sequences through
an in-process lock, matching Litestar's single-process ``Store`` contract. For
multi-worker deployments, subclass :class:`~litestar_security.BaseSecurityStore`
(or define ``pop``, ``set_if_absent``, and ``increment`` directly on a
``RedisStore`` or ``ValkeyStore`` subclass) to run native atomic backend
operations without process locks:

.. code-block:: python

   from datetime import timedelta

   from litestar_security import BaseSecurityStore


   class RedisSecurityStore(BaseSecurityStore):
       async def pop(self, key: str) -> bytes | None:
           return await self._client.getdel(key)

       async def set_if_absent(self, key: str, value: bytes, *, expires_in: timedelta) -> bool:
           ttl = max(1, int(expires_in.total_seconds()))
           return bool(await self._client.set(key, value, ex=ttl, nx=True))

       async def increment(self, key: str, *, window_seconds: int, cost: int = 1) -> int:
           count = int(await self._client.incrby(key, cost))
           if count == cost:
               await self._client.expire(key, window_seconds)
           return count

In production Redis or Valkey deployments, run ``INCRBY`` and ``EXPIRE`` in one
server-side script so a crash between commands cannot leave a counter without
an expiry. For SQL backends, override the same three hooks with single-statement
atomic queries (for example, ``DELETE FROM security_kv WHERE key = :key RETURNING value``,
``INSERT ... ON CONFLICT (key) DO NOTHING``, and an atomic counter upsert) and
verify the subclass with
:func:`~litestar_security.testing.assert_security_store_conformance`.

Custom authentication mechanisms
================================

Use :func:`~litestar_security.header_mechanism` and
:func:`~litestar_security.cookie_mechanism` to register self-extracting header
or cookie authentication mechanisms without writing a separate
``CredentialSlot``:

.. code-block:: python

   from litestar_security import Principal, SecurityConfig, cookie_mechanism, header_mechanism


   header_auth = header_mechanism(
       "internal-token",
       header_name="X-Internal-Token",
       verify=verify_internal_token,
       resolver=internal_resolver,
   )
   cookie_auth = cookie_mechanism(
       "legacy-cookie",
       cookie_name="legacy_session",
       verify=verify_legacy_cookie,
       resolver=legacy_resolver,
   )
   security = SecurityConfig(mechanisms=(header_auth, cookie_auth))

When any ``AuthenticationMechanism`` authenticator also implements
``CredentialSlot`` (exposes ``extract(connection)``),
``AuthenticationRegistry`` extracts and registers its slot automatically unless
another slot already owns that name.

Testing-only resolver and WebSocket lifetime references keep examples small:

.. code-block:: python

   from litestar_security import Principal
   from litestar_security.context import AuthorizationSnapshot
   from litestar_security.testing import (
       InMemoryWebSocketRevocationSource,
       StaticAuthorizationResolver,
       StaticAuthorizationSnapshotRefresher,
       StaticIdentityResolver,
   )


   identity = StaticIdentityResolver(Principal(id="test-user"))
   authorization = StaticAuthorizationResolver(
       AuthorizationSnapshot(scopes={"reports:read"})
   )
   revocations = InMemoryWebSocketRevocationSource()
   refresher = StaticAuthorizationSnapshotRefresher(
       AuthorizationSnapshot(scopes={"reports:read"})
   )

These deterministic objects are for tests and examples, not production identity
resolution, authorization, or cross-worker revocation delivery.

Async implementations stay on the event loop. Wrap a complete synchronous port
in ``BlockingIntegration`` so the runtime can use the configured bounded
``WorkerLimiter`` (native ``asyncio`` semaphores). Do not wrap individual calls
or perform hidden blocking I/O in async methods.

Litestar Security does not install a general administrator API. The
``custom-admin`` example owns a controller and applies application guards while
orchestrating disable, forced reset, and credential/factor/session/key
revocation services:

.. code-block:: console

   LITESTAR_SECURITY_EXAMPLE=custom-admin uv run litestar --app examples.app:create_app run

Provider HTTP transports, delivery commands, audit sinks, metrics, rate-limit
stores, user resolution, role/team/tenant snapshots, and key-management clients
remain application choices.

Integrating an external DI container
====================================

Applications that manage services in an external dependency injection container
can bridge request-scoped security state without coupling Litestar Security to
a specific container library:

* Read the authenticated principal and security context directly from
  ``request.user`` (:class:`~litestar_security.Principal`) and
  ``request.auth`` (:class:`~litestar_security.SecurityContext`), or from
  ``connection.user`` and ``connection.auth`` on WebSockets.
* Pass container-managed stores, services, or resolvers into
  :class:`~litestar_security.SecurityConfig` at startup, or wrap a request-scoped
  bridge in an :class:`~litestar_security.authentication.IdentityResolver` or
  :class:`~litestar_security.authentication.AuthorizationResolver` that reads
  container context from ``connection.scope["state"]``.
* On Litestar 3, ``SecurityPlugin`` registers default typed providers for
  :class:`~litestar_security.Principal`,
  :class:`~litestar_security.SecurityContext`, and
  :class:`~litestar_security.WebSocketConnectTokenIssuer` without overwriting
  existing app-level typed providers in ``app_config.dependencies``. If your
  container registers typed providers for those classes first, your bindings
  stay in control.

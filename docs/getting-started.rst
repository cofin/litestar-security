Getting started
===============

Install Litestar Security (requires Python 3.10 or newer and
``litestar>=2.25.0``):

.. tab-set::

   .. tab-item:: uv
      :sync: uv

      .. code-block:: console

         $ uv add litestar-security

   .. tab-item:: pip
      :sync: pip

      .. code-block:: console

         $ pip install litestar-security

   .. tab-item:: pdm
      :sync: pdm

      .. code-block:: console

         $ pdm add litestar-security

   .. tab-item:: poetry
      :sync: poetry

      .. code-block:: console

         $ poetry add litestar-security

Install an extra only for the optional capability your application uses:

.. list-table:: Optional installation extras
   :header-rows: 1
   :widths: 28 72

   * - Extra
     - Enables
   * - ``litestar-security[argon2]``
     - Argon2-backed local-password authentication (``Argon2PasswordHasher``).
   * - ``litestar-security[cli]``
     - Click dependency for the ``litestar security`` CLI command group. The
       core package imports and builds an application without ``click`` or
       ``rich``.
   * - ``litestar-security[httpx]``
     - Default outbound HTTP backend for JWKS, OIDC discovery, OAuth, and
       opaque token calls. Already present under Litestar 2; install this
       extra explicitly under Litestar 3.
   * - ``litestar-security[httpx2]``
     - Optional alternate outbound HTTP backend (``httpx2``).
   * - ``litestar-security[mfa]``
     - TOTP, recovery codes, and step-up authentication, including the
       reference ``AESGCMSecretProtector`` implementation.
   * - ``litestar-security[passkeys]``
     - WebAuthn passkeys (``PyWebAuthnVerifier``).

Extras are additive, so install the ones a deployment actually uses:

.. tab-set::

   .. tab-item:: uv
      :sync: uv

      .. code-block:: console

         $ uv add "litestar-security[argon2,mfa,passkeys]"

   .. tab-item:: pip
      :sync: pip

      .. code-block:: console

         $ pip install "litestar-security[argon2,mfa,passkeys]"

   .. tab-item:: pdm
      :sync: pdm

      .. code-block:: console

         $ pdm add "litestar-security[argon2,mfa,passkeys]"

   .. tab-item:: poetry
      :sync: poetry

      .. code-block:: console

         $ poetry add "litestar-security[argon2,mfa,passkeys]"

JWT and JWKS validation, API-key authentication, IAP verification, and OIDC
token verification are part of the core installation and need no extra.

Add the plugin and mark public routes explicitly:

.. code-block:: python

   from litestar import Litestar, get
   from litestar.di import NamedDependency

   from litestar_security import (
       SecurityConfig,
       SecurityContext,
       SecurityPlugin,
       public,
   )


   @get("/", auth=public(), sync_to_thread=False)
   def index(security_context: NamedDependency[SecurityContext]) -> dict[str, bool]:
       return {"authenticated": bool(security_context.evidence)}


   app = Litestar(
       route_handlers=[index],
       plugins=[SecurityPlugin(SecurityConfig())],
   )

With configured authentication mechanisms and no inherited ``auth`` policy,
routes use implicit ``required()``. Without any mechanisms they are public.
The route above stays explicit so adding a provider cannot silently change its
contract.

On Litestar 3, ``SecurityPlugin`` also registers typed providers for
``Principal``, ``SecurityContext``, and ``WebSocketConnectTokenIssuer``, so
handlers can inject them with ``TypeDependency[...]`` as well as
``NamedDependency[...]``. Existing app-level typed providers for those keys
are preserved.

Choose authentication
---------------------

Local accounts support three explicit transports:

* ``LocalAuth.session`` uses a native Litestar session plus an independent
  binding cookie and requires CSRF.
* ``LocalAuth.tokens`` issues short-lived access JWTs and rotating opaque
  refresh tokens without a session.
* ``LocalAuth.hybrid`` exposes separate browser and API routes.

For a session application, install Litestar's session middleware on the app.
``SecurityPlugin`` detects it; do not extract the backend from the middleware
configuration. Configure shared secrets and stores once on ``SecurityConfig``:

.. code-block:: python

   from litestar import Litestar
   from litestar.config.csrf import CSRFConfig
   from litestar.middleware.session.client_side import CookieBackendConfig

   from litestar_security import SecretKeyRing, SecurityConfig, SecurityPlugin
   from litestar_security.accounts import LocalAuth

   session_config = CookieBackendConfig(secret=session_secret)
   security_config = SecurityConfig(
       secret=SecretKeyRing.from_secret(master_secret),
       store="litestar_security",
       accounts=account_store,
       credentials=credential_store,
       sessions=session_store,
       local_auth=LocalAuth.session(),
   )

   app = Litestar(
       csrf_config=CSRFConfig(secret=csrf_secret),
       middleware=[session_config.middleware],
       stores={"litestar_security": security_store},
       plugins=[SecurityPlugin(security_config)],
   )

The application supplies ``session_secret``, ``csrf_secret``, ``master_secret``,
``security_store``, and the durable store implementations from its settings and
persistence layers. Exactly one native ``CSRFConfig`` or
``SecurityConfig.external_csrf`` integration is required for session
authentication.

``SecurityPlugin`` binds ``secret``, ``store``, ``accounts``, ``credentials``,
``sessions``, ``refresh_tokens``, and ``invitations`` from ``SecurityConfig``
into ``local_auth`` (and into ``mfa``, ``passkeys``, and ``oauth`` when
configured). When ``SecurityConfig.store`` is omitted, the plugin looks up
``DEFAULT_STORE_NAME`` (``"litestar_security"``) in ``app.stores``. Plain
Litestar ``Store`` backends serialize compound operations within one process;
multi-worker deployments can subclass ``BaseSecurityStore`` for native atomic
operations.

Native session storage stays in Litestar's session middleware because Litestar
owns the session cookie and serialization lifecycle. Client-side sessions need
no session middleware store. For server-side sessions, configure
``ServerSideSessionConfig(store="sessions")`` and register the matching
``Litestar(stores={"sessions": ...})`` value.

See :doc:`accounts` for the account-store contracts and :doc:`providers` for
external authentication.

Run an example
--------------

The repository includes complete local factories:

.. code-block:: console

   LITESTAR_SECURITY_EXAMPLE=local-session uv run litestar --app examples.app:create_app run
   LITESTAR_SECURITY_EXAMPLE=local-token uv run litestar --app examples.app:create_app run
   LITESTAR_SECURITY_EXAMPLE=local-hybrid uv run litestar --app examples.app:create_app run
   LITESTAR_SECURITY_EXAMPLE=no-session uv run litestar --app examples.app:create_app run

The examples use ephemeral keys and in-memory stores. Replace them before
production. See :doc:`examples` for every available mode.

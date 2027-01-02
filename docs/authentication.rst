Authentication and authorization
================================

Credential slots own physical transport locations. A presented malformed or
invalid credential is terminal; it is never treated as absence to unlock a
weaker alternative. Successful credentials must resolve to the same subject,
and credential-granted scopes, teams, roles, capabilities, tenants, and
resource permissions intersect.

Use ``public()``, ``required()``, ``any_of()``, ``all_of()``, or ``at_least()``
through the route ``auth`` keyword. Runtime admission and native OpenAPI
security projection compile from the same normalized policy. Authentication
failure is ``401``, guard denial is ``403``, and unavailable verification fails
closed as ``503``.

Native ownership
----------------

Route decorators accept ``auth`` directly:

.. code-block:: python

   @get("/", auth=public())
   async def index() -> None:
       return None

Applications, routers, and controllers inherit policy through Litestar's
native ``opt`` mapping:

.. code-block:: python

   app = Litestar(
       route_handlers=[api_router],
       opt={"auth": required()},
       plugins=[SecurityPlugin(config)],
   )

.. code-block:: python

   class AccountController(Controller):
       opt = {"auth": required("session")}

On Litestar 3, attach typed per-layer policy with
``plugin_configs=[RouteSecurity(...)]`` on ``Litestar``, ``Router``,
``Controller``, or route decorators:

.. code-block:: python

   from litestar_security import RouteSecurity


   class AccountController(Controller):
       plugin_configs = [RouteSecurity.required("session")]

``RouteSecurity`` provides four class-method constructors:

* ``RouteSecurity.public(issue_csrf_cookie=False, ...)`` for anonymous routes;
* ``RouteSecurity.exempt(...)`` for routes excluded from authentication
  (sets ``exclude_from_auth=True``);
* ``RouteSecurity.required(*mechanisms, ...)`` for authenticated routes; and
* ``RouteSecurity.optional(*mechanisms, policy=None, ...)`` for routes that
  accept both anonymous and authenticated callers.

Its fields are ``auth``, ``exclude_from_auth`` (there is no ``exempt=`` field),
``require``, ``replace_require``, ``csrf_required``, ``headers``, and
``rate_limits``. When layers merge:

* The closest layer declaring ``auth`` or ``exclude_from_auth`` wins.
* ``require`` appends outer predicates by default. Set ``replace_require=True``
  to drop inherited predicates. ``RouteSecurity.public()``,
  ``RouteSecurity.exempt()``, and ``exclude()`` drop outer ``require``
  predicates unless the inner layer declares its own ``require``.
* The closest non-``None`` ``headers`` or ``rate_limits`` wins. Pass ``False``
  to disable inherited app or router rules.
* ``rate_limits`` are enforced at runtime by the security middleware against
  ``SecurityConfig.store`` (a Litestar ``Store`` or ``BaseSecurityStore``,
  defaulting to ``DEFAULT_STORE_NAME`` = ``"litestar_security"``).
* ``csrf_required=True`` is valid only on HTTP route handlers, not on apps,
  routers, or controllers.

For applications supporting both Litestar 2.25+ and Litestar 3, keep
``opt={"auth": ...}`` and ``auth=`` on decorators. Startup validation rejects
mixing ``opt`` and ``RouteSecurity`` policy keys on the same ownership layer.

Custom controller class attributes are not propagated by Litestar; put
``auth`` in ``opt`` or attach ``RouteSecurity`` in ``plugin_configs``. With
configured mechanisms and no inherited policy, the plugin uses implicit
``required()``; without mechanisms it uses ``public()``.

The ``auth`` policy also compiles for WebSocket and raw ASGI handlers.
``csrf_required=True`` is HTTP-only and is reserved for exceptional public
routes that establish cookie-authenticated state. Session-capable policies
derive CSRF coverage automatically. A native CSRF exclusion key such as
``exclude_from_csrf=True`` is accepted only when the derived policy is not
session-capable.

Keep authorization in Litestar's native ``guards=[...]``. Litestar's
``security=`` parameter remains reserved for the OpenAPI requirements projected
from ``auth``. To protect schema endpoints, supply a custom OpenAPI router or
controller with ``opt={"auth": ...}``.

Schema endpoints are recognized by the handler Litestar generated for them, not
by their URL. An application route is authenticated by its own ``auth`` even
when it sits under the configured OpenAPI base path, so ``path="/api"`` on
:class:`~litestar.openapi.OpenAPIConfig` never relaxes ``/api/orders``. A route
served by an application handler is always treated as an application route; to
serve documentation from your own handlers, declare ``opt={"auth": public()}``
on the router or controller that owns them.

Authorization guards compose separately:

* ``requires_scope`` and ``requires_capability``;
* ``requires_role`` and ``requires_tenant_role``;
* ``requires_tenant``; and
* ``requires_assurance`` for recent or stronger evidence.

Compose predicates with ``requires_all_of``, ``requires_any_of``,
``requires_one_of``, and ``requires_at_least``. These names are distinct from the
unprefixed authentication-policy helpers, which compose mechanism names.

The ``principal`` and ``security_context`` dependencies remain typed on public
and protected routes. ``current_user`` is the explicit narrowing dependency
that rejects anonymous and userless service principals.

Custom mechanisms
-----------------

Use ``header_mechanism`` and ``cookie_mechanism`` to build custom header or
cookie mechanisms without writing separate slot extractors. Both helpers wrap
an authenticator that implements ``CredentialSlot``, so the registry extracts
and registers the slot automatically. ``header_mechanism`` sets
``header_credential=True`` for explicit-header CSRF exemptions, and
``cookie_mechanism`` sets ``session_capable=True`` so session-style CSRF
protection applies.

Any custom mechanism whose authenticator implements ``CredentialSlot`` (a
callable ``extract`` method and matching ``slot`` name) registers its slot
automatically when passed in ``SecurityConfig(mechanisms=[...])``.

CSRF for cookie-session SPAs
----------------------------

Use a safe public route on the application's origin to issue the CSRF cookie
before the first login or other state-changing request.

.. code-block:: python

   from litestar import Litestar, get
   from litestar.config.csrf import CSRFConfig
   from litestar_security import SecurityPlugin, public


   @get("/auth/csrf", auth=public(issue_csrf_cookie=True), status_code=204)
   async def issue_csrf_cookie() -> None:
       return None


   app = Litestar(
       route_handlers=[issue_csrf_cookie],
       csrf_config=CSRFConfig(secret=csrf_signing_secret, cookie_secure=True, cookie_samesite="lax"),
       plugins=[SecurityPlugin(security_config)],
   )

Fetch ``/auth/csrf`` before posting to the login endpoint. For a same-origin
SPA, keep the CSRF cookie readable by JavaScript and read ``csrftoken`` from
``document.cookie``. Send its value in the ``x-csrftoken`` header on unsafe
requests. These are Litestar's default names. Keep the session and binding
cookies HttpOnly and use HTTPS in production. ``SameSite=Lax`` suits a
same-site deployment. Cross-site requests require an explicit credentialed
CORS policy and cookies configured for cross-site use.

On hybrid routes, ``SecurityConfig(csrf_exempt_header_credentials=True)``
exempts unsafe requests authenticated exclusively through explicit bearer or
API-key headers when they have no session, binding, or CSRF cookie. A custom
mechanism can declare ``header_credential=True`` if its credential slot reads
only explicit headers. An explicit ``csrf_required=True`` preserves validation
for every request to the route. The option requires native Litestar CSRF.

Where this differs from plain Litestar
======================================

Two differences are deliberate. An excluded route still receives the anonymous
``Principal`` and ``SecurityContext``; plain Litestar leaves ``scope["user"]``
and ``scope["auth"]`` unset, which would make the reserved dependencies
unusable on those routes. And only the OPTIONS handlers Litestar generates skip
authentication, where plain Litestar skips every ``OPTIONS`` request by default;
an application's own ``OPTIONS`` handler is authenticated like any other route.

Everything else follows the framework, including the parts that surprise people.
``exclude_from_auth`` is read by truthiness, and guards are cumulative, so an
excluded route beneath a guarded owner is still denied exactly as it would be
without this plugin.

Routes another plugin registered (static assets, a queue dashboard, a debug
toolbar) carry no ``auth`` of their own and so compile to implicit
``required()``. Exclude them by path with ``SecurityConfig(exclude=[...])``; see
:doc:`composition`.

See :doc:`providers` to choose and configure an authentication source.

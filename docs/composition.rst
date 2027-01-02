=============================
Composing with other plugins
=============================

A Litestar application rarely contains only its own handlers. Static assets, a
job-queue dashboard, a schema browser, and a debug toolbar all arrive as routes
that another plugin registered, and none of them carry an ``auth`` policy of
their own.

With mechanisms configured, a route that declares no policy compiles to implicit
``required()``. That includes routes this application did not write, so a
freshly added static files router answers ``401`` until it is excluded.

This is Litestar's behavior, not a Litestar Security quirk
==========================================================

Plain Litestar does the same thing. An application using
:class:`~litestar.security.jwt.JWTAuth` without an exclusion also answers ``401``
for ``/static/app.css``: the authentication middleware runs for every path it is
not told to skip. Litestar's answer is the middleware's ``exclude`` argument,
and ``exclude`` on :class:`~litestar_security.SecurityConfig` is the same
mechanism, spelled the same way.

Litestar's other escape hatch, the ``opt={"exclude_from_auth": True}`` key,
is resolved hierarchically across ownership layers (``RouteHandler`` > ``Controller`` > ``Router`` > ``App``).
Placing ``opt={"exclude_from_auth": True}`` on a router (such as those returned by
:func:`~litestar.static_files.create_static_files_router` or asset plugins like ``litestar-vite``)
excludes every route in that subtree from authentication. Child layers (such as a :class:`~litestar.controller.Controller` declaring
``opt={"auth": required(...)}`` or ``plugin_configs=[RouteSecurity.required(...)]``)
mounted inside an excluded router override the parent and authenticate. For
public application routes that require typed request context, use
``opt={"auth": public()}`` or ``plugin_configs=[RouteSecurity.public()]``.

The key is read exactly as Litestar reads it, by **truthiness**. A falsy value
means "authenticate this route", so a handler can opt back in underneath an
excluded router:

.. code-block:: python

   @get("/assets/private.css", opt={"exclude_from_auth": False})
   async def private_asset() -> str: ...

The key's name is a convention, not a fixed string. Litestar's own security
backends expose it as ``exclude_opt_key``, and so does
:class:`~litestar_security.SecurityConfig`:

.. code-block:: python

   config = SecurityConfig(mechanisms=[api_key_mechanism], exclude_opt_key="skip_my_auth")

What an exclusion does not do
=============================

An exclusion suppresses **authentication**. It does not suppress
authorization guards, and it takes no CSRF position.

Litestar resolves ``guards=[...]`` cumulatively across ownership layers, and no
layer can un-inherit a guard an ancestor declared. An excluded route beneath a
guarded owner is therefore still denied, in plain Litestar exactly as here.
This is why an application-wide guard composes badly with plugin-mounted routes:

.. code-block:: python

   # Every route the application mounts, including another plugin's assets,
   # inherits this guard and is denied.
   app = Litestar(route_handlers=[...], guards=[requires_role("member")])

Scope guards to the routers and handlers that need them instead. Run
``litestar security routes`` to see which routes are excluded and which of them
still carry an inherited guard.

Excluding paths
===============

``exclude`` accepts one regular expression or a sequence of them:

.. code-block:: python

   from litestar import Litestar
   from litestar.static_files import create_static_files_router

   from litestar_security import SecurityConfig, SecurityPlugin

   config = SecurityConfig(
       mechanisms=[api_key_mechanism],
       exclude=["^/static", "^/assets"],
   )

   app = Litestar(
       route_handlers=[
           api_router,
           create_static_files_router(path="/static", directories=["public"]),
       ],
       plugins=[SecurityPlugin(config)],
   )

Patterns are matched against the **route path** as Litestar registered it, not
against the request URL. A static files router mounted at ``/static`` registers
``/static/{file_path:path}``, which ``^/static`` matches.

An excluded route is not authenticated, and it contributes an anonymous security
requirement to OpenAPI rather than the configured schemes. That last part is why
the pattern is applied when routes are compiled rather than per request: a
runtime-only bypass would leave the OpenAPI document claiming a route is
protected while it is not.

An excluded route still receives the anonymous :class:`~litestar_security.Principal`
and its :class:`~litestar_security.SecurityContext`, so ``principal`` and
``security_context`` stay injectable there. Plain Litestar leaves those scope
keys unset; populating them is a deliberate difference that keeps the reserved
dependencies usable on every route.

.. warning::

   ``exclude`` removes authentication from every route it matches. Write the
   narrowest pattern that covers the mount point, and anchor it with ``^``.

What the compiler checks
========================

A pattern is anchored at the start of the route path. ``"^/static"`` and
``"/static"`` both exclude ``/static/{file_path:path}``; a bare ``"static"``
does not, because it does not match from position zero. Litestar's runtime
middleware searches anywhere in the path instead, so a pattern that Litestar
would treat as matching mid-path leaves the route protected here. The
difference only ever resolves towards keeping a route authenticated.

A route that declares its own ``auth`` **and** matches an exclusion pattern is
rejected at startup rather than resolved in either direction:

.. code-block:: text

   Route declares auth but matches a security exclusion pattern for GET /assets/report

The policy is resolved through Litestar's ownership layers, so an
application-wide ``opt={"auth": ...}`` default counts as a declaration for every
route beneath it, including excluded ones. Scope such a default to the router
that owns the application's own routes, and let policy-less routes take the
implicit default.

A pattern that matches no registered route is reported once at startup:

.. code-block:: text

   LitestarWarning: Litestar Security exclusion patterns match no registered route: ^/nowhere

It warns rather than raises. Litestar answers the strictly worse case (a
pattern greedily matching every path, disabling the middleware outright) with a
warning too, and a pattern written for a route that exists only in production or
only when an optional plugin is installed stays legitimate.

Patterns for route-registering plugins
======================================

Each of these registers routes the application did not declare. Exclude the
path the plugin is configured to mount at; the pattern is the mount path
anchored with ``^``.

.. list-table::
   :header-rows: 1
   :widths: 25 45 30

   * - Plugin
     - What it registers
     - Pattern to add
   * - ``litestar-vite``
     - A static files route serving the built frontend bundle, plus the dev
       server proxy while running in development.
     - ``^`` and the configured asset URL, for example ``"^/static"``
   * - ``litestar-saq``
     - The queue dashboard router and the API it reads from.
     - ``^`` and the configured web path, for example ``"^/saq"``
   * - ``litestar-queues``
     - The queue management and status routes.
     - ``^`` and the configured route prefix
   * - ``litestar-asyncapi``
     - The AsyncAPI schema document and its documentation UI.
     - ``^`` and the configured schema path
   * - ``debug-toolbar``
     - The toolbar panel routes and their assets.
     - ``^`` and the configured toolbar path

Read the mount path off the plugin's own configuration rather than assuming a
default, and confirm it against the routes the built application actually
registered:

.. code-block:: python

   for route in app.routes:
       print(route.path)

A pattern that names a path no route uses warns at startup, so a wrong guess
does not fail silently.

Leaving a plugin's routes protected
===================================

Excluding is a choice, not an obligation. A dashboard is often exactly what
should stay behind authentication, and leaving it out of ``exclude`` keeps the
implicit ``required()`` default. To give it a policy of its own instead, wrap
the plugin's router in one that carries the policy:

.. code-block:: python

   from litestar import Router

   from litestar_security import required

   operations = Router(path="/", route_handlers=[queue_router], opt={"auth": required("session")})

Because the wrapper declares a policy, the wrapped routes must not also match an
exclusion pattern.

Per-layer ``plugin_configs`` on Litestar 3
==========================================

On Litestar 3, :class:`~litestar_security.SecurityPlugin` implements
``ConfigurablePlugin[RouteSecurity]`` with :class:`~litestar_security.RouteSecurity`.
Instead of ``opt`` dictionaries, layers attach typed ``plugin_configs`` on
``Litestar``, ``Router``, ``Controller``, or route decorators:

.. code-block:: python

   from datetime import timedelta

   from litestar import Litestar, Router, get

   from litestar_security import (
       RateLimitRule,
       RouteSecurity,
       SecurityConfig,
       SecurityPlugin,
       requires_role,
   )

   @get("/health", plugin_configs=[RouteSecurity.public()])
   async def health() -> dict[str, str]:
       return {"status": "ok"}

   admin = Router(
       path="/admin",
       route_handlers=[...],
       plugin_configs=[
           RouteSecurity.required(
               "session",
               require=(requires_role("admin"),),
               rate_limits=(RateLimitRule(limit=60, window=timedelta(minutes=1), key_by="subject"),),
           ),
       ],
   )

   app = Litestar(route_handlers=[health, admin], plugins=[SecurityPlugin(SecurityConfig(...))])

Use the classmethod constructors ``RouteSecurity.public()``,
``RouteSecurity.exempt()``, ``RouteSecurity.required(*mechanisms, ...)``, and
``RouteSecurity.optional(*mechanisms, policy=None, ...)``, or instantiate
:class:`~litestar_security.RouteSecurity` directly with these fields:

.. list-table::
   :header-rows: 1
   :widths: 22 28 50

   * - Field
     - Type and default
     - Purpose
   * - ``auth``
     - ``AuthenticationPolicy | None = None``
     - Route authentication policy.
   * - ``exclude_from_auth``
     - ``bool | None = None``
     - Excludes the layer from authentication when ``True`` (set via
       ``RouteSecurity.exempt()``).
   * - ``require``
     - ``tuple[AuthorizationPredicate, ...] = ()``
     - Authorization predicates enforced in ``SecurityMiddleware``.
   * - ``replace_require``
     - ``bool = False``
     - When ``True``, discards inherited outer ``require`` predicates.
   * - ``csrf_required``
     - ``bool | None = None``
     - Allows ``True`` only on individual HTTP route handlers.
   * - ``headers``
     - ``SecurityHeadersConfig | Literal[False] | None = None``
     - Per-layer browser headers override; ``False`` disables inherited headers.
   * - ``rate_limits``
     - ``tuple[RateLimitRule, ...] | Literal[False] | None = None``
     - Per-layer runtime rate-limit rules; ``False`` disables inherited rules.

``RouteSecurity.merge()`` resolves layers outermost-to-innermost:

- The closest layer declaring ``auth`` or ``exclude_from_auth`` wins.
- ``RouteSecurity.public()``, ``RouteSecurity.exempt()``, and ``exclude()``
  drop outer ``require`` predicates unless the inner layer declares its own
  ``require`` entries. Prefer ``require=(...)`` on ``RouteSecurity`` over
  Litestar ``guards=[...]`` on app or router layers so public or excluded child
  routes are not blocked by cumulative ancestor guards.
- ``require`` appends ``(*outer.require, *self.require)`` by default. Set
  ``replace_require=True`` to replace outer predicates instead.
- The closest non-``None`` ``headers`` or ``rate_limits`` value wins. Set
  ``headers=False`` or ``rate_limits=False`` to disable inherited rules; an
  empty ``rate_limits=()`` tuple raises ``ImproperlyConfiguredException``.
- ``csrf_required`` preserves outer-layer provenance so declaring
  ``csrf_required=True`` on an app, router, or controller fails startup
  validation.
- ``alters_schema(mode)`` returns ``False`` because route security config does
  not change JSON schemas.

Mixing ``opt`` policy keys and :class:`~litestar_security.RouteSecurity` on the
same layer fails startup validation. Litestar also rejects routes declaring
:class:`~litestar_security.RouteSecurity` when
:class:`~litestar_security.SecurityPlugin` is not registered on the
application.

Runtime-enforced ``rate_limits`` execute inside ``SecurityMiddleware`` using
the Litestar ``Store`` configured via ``SecurityConfig(store=...)`` (defaulting
to the ``DEFAULT_STORE_NAME`` registry entry, ``"litestar_security"``, when
pre-init routes declare rate limits and ``store`` is omitted). When a
:class:`~litestar_security.RateLimitRule` budget is exceeded, the middleware
raises ``429`` with a ``Retry-After`` header. If no store is bound or the store
fails at runtime, the middleware fails closed with ``503``.

Plugin registration order
=========================

Litestar executes ``InitPlugin.on_app_init`` hooks in the order plugins appear
in ``Litestar(plugins=[...])``. There is no plugin priority setting.

Routes added after ``SecurityPlugin.on_app_init`` (such as Litestar 3
``OpenAPIPlugin`` ``/schema`` routes and later sibling plugins) still compile
through ``_receive_http_handler``, which applies CSRF opt updates and OpenAPI
``security`` projections. Even so, placing ``SecurityPlugin`` after
``ProblemDetailsPlugin`` and route-registering plugins remains recommended:

.. code-block:: python

   from litestar import Litestar
   from litestar.plugins.problem_details import ProblemDetailsPlugin

   from litestar_security import SecurityConfig, SecurityPlugin

   app = Litestar(
       route_handlers=[api_router],
       plugins=[
           ProblemDetailsPlugin(),
           other_route_plugin,
           SecurityPlugin(SecurityConfig(...)),
       ],
   )

Registering ``SecurityPlugin`` last lets route compilation inspect every
application and plugin route before startup finishes and detects problem-details
response rewriting accurately.

See :doc:`authentication` for the policy helpers themselves.

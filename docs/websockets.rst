WebSocket security
==================

WebSocket authentication uses the same principal, context, policy, and guards
as HTTP. Browser cookie authentication additionally requires an exact allowed
``Origin``. Non-browser clients may use the ``Authorization`` header. Bearer
credentials in query strings are prohibited.

Authentication, authorization, and verification availability map to distinct
close codes (``4401``, ``4403``, and ``1013`` by default). On Litestar 3,
unhandled application exceptions raised inside a WebSocket handler propagate
to the ASGI server instead of closing with code ``4500``, while plugin-owned
security denials keep their configured close codes. Long-lived sockets may use
a bounded detached authorization
snapshot refresher and an application revocation event source. The runtime does
not retain a request database transaction for the socket lifetime.

One-time WebSocket connect tokens are short-lived, stored by digest, bound to
their route, Origin, and policy, and atomically consumed. They are useful when a
browser cannot present the normal credential transport. This is the pattern
often called a WebSocket *ticket*; it is named for what it authorizes here,
because the library already issues access and refresh tokens to users and
"ticket" gave no clue which one a value was. CSP ``connect-src`` is
complementary browser hardening, not server-side authentication or Origin
validation.

Configure ``SecurityConfig(store=...)`` (defaulting to
``app.stores.get(DEFAULT_STORE_NAME)`` where
:data:`~litestar_security.DEFAULT_STORE_NAME` is ``"litestar_security"``) so
the plugin injects a :class:`~litestar_security.WebSocketConnectTokenIssuer`
into authenticated mint endpoints. Tokens are stored under the ``"ws_connect"``
namespace keyed by secret digest: presenting a wrong secret misses without
burning the live token, while presenting the right secret pops the entry once
before route, Origin, policy, and epoch checks run. Pass a dedicated Litestar
``Store`` to :class:`~litestar_security.WebSocketSecurityConfig` via
``connect_token_store`` only when connect tokens must use a separate backend.
Use the registered WebSocket handler name and the exact browser Origin that
will open the connection:

.. code-block:: python

   from typing import Any

   from litestar import post
   from litestar.di import NamedDependency

   from litestar_security import (
       Principal,
       SecurityContext,
       WebSocketConnectTokenIssuer,
       required,
   )


   @post("/connect-tokens", auth=required())
   async def mint_connect_token(
       principal: NamedDependency[Principal[Any]],
       security_context: NamedDependency[SecurityContext],
       security_epoch: NamedDependency[int],
       websocket_connect_tokens: NamedDependency[WebSocketConnectTokenIssuer],
   ) -> dict[str, str]:
       issued = await websocket_connect_tokens.issue(
           "reports.socket",
           principal=principal,
           context=security_context,
           origin="https://browser.example",
           security_epoch=security_epoch,
       )
       return {"connect_token": issued.value}

The application-owned ``security_epoch`` dependency must return the account's
current authoritative epoch. Password resets and other security changes then
invalidate outstanding connect tokens. Local-auth configuration automatically
wires its account store for handshake-time epoch revalidation.

The client supplies ``connect_token`` to the WebSocket handshake and presents
that exact Origin. ``issue_websocket_connect_token()`` and
``WebSocketConnectTokenService`` remain available when an application needs
manual control of the connect-token bindings or storage service.

The redemption deadline is the earlier of the connect-token TTL and the
issuing credential's expiry. After redemption, the socket follows the issuing
credential's expiry and the earliest deadline of any other authenticated
credential on the connection. Non-expiring credentials can open sockets with
no scheduled expiry. A revocation source closes active sockets on application
events, and a snapshot refresher rechecks authorization during the connection.
The underlying Litestar ``Store`` / :class:`~litestar_security.BaseSecurityStore`
persists serialized ``WebSocketConnectAuthorization`` entries (including
optional UTC ``credential_expires_at``) under ``"ws_connect"``. Explicit
``None`` represents a non-expiring credential. If a legacy entry omits the
field, the socket retains the entry's redemption deadline.

Native webview origins
----------------------

Use ``allowed_native_origins`` to opt in to exact custom-scheme webview origins.
Keep HTTP and HTTPS origins in ``allowed_origins``.

.. code-block:: python

   from litestar_security import WebSocketSecurityConfig

   websocket = WebSocketSecurityConfig(
       allowed_origins=frozenset({"https://browser.example"}),
       allowed_native_origins=frozenset({"tauri://localhost", "capacitor://localhost"}),
   )

Configure the Origin your target webview sends in its handshake and use that
same value when minting a connect token. Native entries use lowercase
``scheme://host`` and reject ports, paths, user information, wildcards, and
opaque origins such as ``null``.

Run the tested mode:

.. code-block:: console

   LITESTAR_SECURITY_EXAMPLE=websocket uv run litestar --app examples.app:create_app run

SQL stores for local authentication
===================================

Run the local account, session, purpose-token, rate-limit, and WebSocket
connect-token stores on PostgreSQL or SQLite 3.35 and later. Both integrations
use the application's database configuration. Configure workers that serve
the same application with the same database, table names, and security secrets.

SQLSpec
-------

Install the adapter and an async database driver.

.. code-block:: console

   pip install 'litestar-security[argon2,sqlspec]' 'sqlspec[asyncpg]'

Use ``sqlspec[aiosqlite]`` with ``AiosqliteConfig`` for file-backed SQLite.

.. code-block:: python

   from sqlspec.adapters.asyncpg import AsyncpgConfig

   from litestar_security.accounts.sqlspec import SecurityBackend

   def make_backend(dsn: str) -> SecurityBackend[object]:
       return SecurityBackend(AsyncpgConfig(connection_config={"dsn": dsn}))

Advanced Alchemy
----------------

.. code-block:: console

   pip install 'litestar-security[advanced-alchemy,argon2]' asyncpg

Pass the application's ``SQLAlchemyAsyncConfig`` to the adapter. SQLite uses
the ``aiosqlite`` driver and a ``sqlite+aiosqlite:///`` connection string.

.. code-block:: python

   from advanced_alchemy.config import SQLAlchemyAsyncConfig

   from litestar_security.accounts.advanced_alchemy import SecurityBackend

   def make_backend(dsn: str) -> SecurityBackend[object]:
       return SecurityBackend(SQLAlchemyAsyncConfig(connection_string=dsn))

Use a ``postgresql+asyncpg://`` connection string for this example. Keep the
pool or engine on the application's event loop and close it at shutdown.

Schema and local authentication
-------------------------------

Apply the statements from ``backend.schema_statements()`` in your deployment
migrations. For development, ``await backend.create_schema()`` creates missing
tables. The ``table_prefix`` constructor argument namespaces the default
table names.

Pass the backend to ``LocalAuth.session()`` as ``accounts``. Use
``backend.rate_limiter()`` as the profile's ``rate_limiter`` for shared counters.
The session profile uses the same backend for login, session rebinding, logout,
and revocation. It still requires native Litestar session middleware and CSRF
configuration. Configure ``notification_protector`` on ``SecurityBackend`` when
enabling the built-in verification or password-recovery delivery flows.

.. code-block:: python

   from litestar_security.accounts import LocalAuth, LocalAuthSecrets, SessionBindingConfig

   local_auth = LocalAuth.session(
       accounts=backend,
       rate_limiter=backend.rate_limiter(),
       secrets=LocalAuthSecrets.session(purpose_token_pepper=purpose_token_pepper),
       binding=SessionBindingConfig(pepper=session_binding_pepper),
   )

Pass ``backend.websocket_connect_tokens`` to
``WebSocketSecurityConfig(connect_token_store=...)`` so the issuing and
accepting workers can share one-time tokens. A successful redemption consumes
the matching digest atomically. Schedule ``await backend.purge_expired()``
to remove expired sessions, purpose tokens, notification deliveries, rate-limit
buckets, and connect tokens.

Existing account tables
-----------------------

Use ``user_table`` for the account table name and ``session_table`` to rename
the session table. Use ``AccountColumns`` from either adapter module to map
different account field names. When migrations already manage the account table, call
``schema_statements(include_account=False)`` to generate the companion tables.

The account table needs a primary key, a unique normalized login identifier,
display name, active and verified flags, security epoch, and an optional password
hash. PostgreSQL native UUID keys and SQLite UUID keys stored as 32 hexadecimal
characters use ``uuid_ids=True``. Litestar Security carries UUID account IDs as
canonical strings. Registration generates a UUID for either key mode.

``AccountMixin`` supplies the default account columns for
SQLAlchemy models with a text primary key. Supply a synchronous ``to_user``
function when the application needs to build ``Principal.user`` from the
account row. The configured password hash column is removed before projection.

Audit and notification delivery
-------------------------------

Mutations write their audit event to the audit table in the same transaction.
For registration verification and password recovery, configure a
``notification_protector``, such as ``AESGCMSecretProtector`` with a key
dedicated to notification delivery. Keep previously active keys available
until their pending deliveries expire. The token table stores a digest, and
the outbox stores the encrypted message.

Run one delivery worker or use idempotent delivery keyed by token ID. Call
``await backend.pending_notifications()`` to retrieve a batch of
``(token_id, notification)`` pairs. After sending a message, call
``await backend.acknowledge_notification(token_id)``.

LocalAuth token and hybrid profiles require separately configured
refresh-family persistence. MFA and passkey capabilities use their own
application stores.

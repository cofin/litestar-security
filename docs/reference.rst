API reference
=============

Public package
--------------

.. automodule:: litestar_security
   :members:
   :no-index:

Configuration
-------------

.. automodule:: litestar_security.config
   :members:
   :exclude-members: BlockingIntegration, NoOpSecurityMetrics, SecurityMetrics, WorkerLimits

Workers
-------

.. automodule:: litestar_security.workers
   :members:

Plugin
------

.. automodule:: litestar_security.plugin
   :members:

Browser response headers
------------------------

.. automodule:: litestar_security.headers
   :members:

Authentication
--------------

.. automodule:: litestar_security.authentication
   :members:

Security context
----------------

.. automodule:: litestar_security.context
   :members:

Wire schemas
------------

.. automodule:: litestar_security.schema
   :members:

Authorization guards
--------------------

.. automodule:: litestar_security.guards
   :members:

Local accounts
--------------

.. automodule:: litestar_security.accounts
   :members:

.. automodule:: litestar_security.accounts.operations
   :members:

Optional SQL persistence adapters (``litestar_security.accounts.sqlspec`` and
``litestar_security.accounts.advanced_alchemy``) are documented in
:doc:`sql-backends`.

Testing helpers
---------------

.. automodule:: litestar_security.testing
   :members:

Providers
---------

.. automodule:: litestar_security.providers.api_key
   :members:

.. automodule:: litestar_security.providers.iap
   :members:

.. automodule:: litestar_security.providers.jwt
   :members:

.. automodule:: litestar_security.providers.oidc
   :members:

.. automodule:: litestar_security.providers.jwks
   :members:
   :exclude-members: NoOpSecurityMetrics, SecurityMetrics, WorkerLimits

.. automodule:: litestar_security.providers.oauth
   :members:
   :no-index:

.. automodule:: litestar_security.websocket
   :members:
   :no-index:

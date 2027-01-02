API reference
=============

Public package
--------------

.. automodule:: litestar_security
   :members:
   :exclude-members: BaseSecurityStore, DEFAULT_STORE_NAME, ROUTE_TAGS, RouteDocs, SecretKey, SecretKeyRing
   :no-index:

.. autoclass:: litestar_security.BaseSecurityStore
   :members:
   :show-inheritance:

.. autodata:: litestar_security.DEFAULT_STORE_NAME

.. autodata:: litestar_security.ROUTE_TAGS

.. autoclass:: litestar_security.RouteDocs
   :members:
   :show-inheritance:

.. autoclass:: litestar_security.SecretKey
   :members:
   :show-inheritance:

.. autoclass:: litestar_security.SecretKeyRing
   :members:
   :show-inheritance:

Configuration
-------------

.. automodule:: litestar_security.config
   :members:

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

.. autoclass:: litestar_security.accounts.controllers.LocalAuthController
   :members:
   :show-inheritance:

.. autodata:: litestar_security.accounts.controllers.StepUpFactor

.. automodule:: litestar_security.accounts.operations
   :members:

Testing helpers
---------------

.. automodule:: litestar_security.testing
   :members:

Providers
---------

.. autoclass:: litestar_security.providers.HTTPOutcome
   :members:
   :show-inheritance:

.. autoclass:: litestar_security.providers.HTTPPolicy
   :members:
   :show-inheritance:

.. autoclass:: litestar_security.providers.HTTPTransport
   :members:
   :show-inheritance:

.. autoexception:: litestar_security.providers.HTTPTransportError
   :members:
   :show-inheritance:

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

.. automodule:: litestar_security.websocket
   :members:

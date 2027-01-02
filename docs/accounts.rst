Accounts, factors, and recovery
===============================

Applications own durable local-account persistence and its transaction
boundaries through :class:`~litestar_security.accounts.AccountStore`,
:class:`~litestar_security.accounts.CredentialStore` (storing
:class:`~litestar_security.accounts.CredentialState` rows across ``password``,
``totp``, ``recovery_set``, ``passkey``, and ``oauth`` credentials), and
:class:`~litestar_security.accounts.SessionStore`. Token and hybrid profiles
add :class:`~litestar_security.accounts.RefreshStore`; invite-only registration
adds :class:`~litestar_security.accounts.InvitationStore`. Registration,
verification, password change/reset, session inventory/revocation, refresh
rotation, and login-method changes are explicit typed operations.
Enumeration-sensitive endpoints return uniform accepted responses.

Short-lived state uses a Litestar :class:`~litestar.stores.base.Store`
configured via ``SecurityConfig(store=...)``, defaulting to
``app.stores.get(DEFAULT_STORE_NAME)`` where
:data:`~litestar_security.DEFAULT_STORE_NAME` is ``"litestar_security"``. The
shared store owns the ``"step_up"``, ``"mfa_login"``, ``"webauthn"``,
``"totp_enroll"``, ``"verify"``, ``"recovery"``, and ``"revoked_jti"``
namespaces for local accounts and factors. For multi-worker atomicity, subclass
:class:`~litestar_security.BaseSecurityStore` and override ``pop``,
``set_if_absent``, and ``increment`` with native backend operations.

Verify custom store implementations with the conformance helpers in
``litestar_security.testing``:

* :func:`~litestar_security.testing.assert_account_store_conformance`
* :func:`~litestar_security.testing.assert_credential_store_conformance`
* :func:`~litestar_security.testing.assert_session_store_conformance`
* :func:`~litestar_security.testing.assert_refresh_store_conformance`
* :func:`~litestar_security.testing.assert_invitation_store_conformance`
* :func:`~litestar_security.testing.assert_security_store_conformance`

Refresh tokens are opaque, rotating, family-bound, and replay-aware. Password
or factor changes advance the authoritative security epoch so old sessions and
tokens fail closed. Idempotency receipts never store or reveal a recoverable
refresh token.

Token and hybrid profiles enforce per-token revocation before expiry when
``revoke_access_tokens=True`` (the default). Revocation lookups read the
``"revoked_jti"`` namespace from the shared security store, or from a separate
Litestar ``Store`` passed through ``access_token_revocation=store``. An entry
matching the verified token's ``jti`` (or a token missing ``jti``) returns HTTP
``401``; a lookup failure fails closed with HTTP ``503``. Applications record
revoked identifiers in ``"revoked_jti"`` until token expiry.

TOTP enrollment is pending until verified. Recovery codes are reveal-once,
peppered digests. Passkey challenges and step-up grants are short-lived,
purpose-bound, and one-time.
:meth:`~litestar_security.accounts.CredentialStore.remove` enforces final-method
protection atomically across all viable login kinds (``password``, ``passkey``,
and ``oauth``) so removing a password, provider identity, TOTP factor, or
passkey preserves at least one viable way to sign in.

Recovery-code digests are account-bound under the current ``v2`` domain. Codes
issued by an earlier release must be replaced with
``MFAService.generate_recovery_codes()`` before they can be used.

MFA secret protection
=====================

``MFAConfig`` requires a :class:`~litestar_security.SecretProtector`. Passing
``SecurityConfig(secret=ring)`` with a
:class:`~litestar_security.SecretKeyRing` derives domain-separated
``totp-secret`` AES-256-GCM keys and ``recovery-codes`` peppers automatically
via HKDF-SHA256 during ``MFAConfig.bind_runtime()``:

.. code-block:: python

   from litestar_security import MFAConfig, SecretKeyRing, SecurityConfig


   ring = SecretKeyRing.from_secrets(
       {
           "v2": application_secret_store.get_bytes("security-master/v2"),
           "v1": application_secret_store.get_bytes("security-master/v1"),
       },
       active_version="v2",
   )
   config = SecurityConfig(
       secret=ring,
       accounts=account_store,
       credentials=credential_store,
       sessions=session_store,
       mfa=MFAConfig(register_routes=False),
   )

Master secrets must be at least 32 bytes of application-owned material loaded
from a KMS or secret store, never embedded as source literals. To rotate, add
the new version to ``SecretKeyRing`` as ``active_version`` and keep older
versions in ``retained`` until every secret encrypted under them has been
replaced or expired.

When you need separate explicit key material for TOTP secrets, supply
:class:`~litestar_security.AESGCMSecretProtector` with exact 32-byte
:class:`~litestar_security.SecretKey` values:

.. code-block:: python

   from litestar_security import AESGCMSecretProtector, MFAConfig, SecretKey


   active_key = SecretKey(
       "v2",
       application_secret_store.get_bytes("mfa-secret-protector/v2"),
   )
   previous_key = SecretKey(
       "v1",
       application_secret_store.get_bytes("mfa-secret-protector/v1"),
   )
   mfa = MFAConfig(
       credentials=credential_store,
       store=security_store,
       secret_protector=AESGCMSecretProtector(
           active_key=active_key,
           retained_keys=(previous_key,),
       ),
       register_routes=False,
   )

Applications may provide their own protector. Verify it with
:func:`~litestar_security.testing.assert_secret_protector_conformance`, which
checks round-tripping, key-version labeling, associated-data authentication,
and non-deterministic protection.

Generated controllers are optional. Set ``register_routes=False`` and compose
the typed services into application-owned handlers when product behavior or
administrator workflow differs. See :doc:`customization`.

Notifications and lifecycle hooks
=================================

Store writes no longer take notification command arguments. Register an async
``on_notify`` callback on ``LocalAuthConfig`` (or on ``SecurityConfig`` to
share it across local authentication). Registration, verification resend, and
recovery token services invoke ``on_notify`` with a
:class:`~litestar_security.accounts.NotificationCommand` after storing the
short-lived token entry. Failures inside ``on_notify`` are logged without
breaking enumeration-safe responses.

Optional async lifecycle hooks can also be supplied on ``LocalAuthConfig`` or
``SecurityConfig``:

* ``on_login(account, evidence)`` runs after login commits, receiving
  ``LocalAccountState`` and ``AuthenticationEvidence``. Exceptions are logged
  without aborting the login.
* ``on_oauth_link(account_id, linked)`` runs after an OAuth account link
  commits in ``OAuthAccountService``. Exceptions are logged without aborting
  the link.
* ``on_register(account)`` is accepted and validated as an async callback on
  ``SecurityConfig``, ``LocalAuthConfig``, and ``LocalAuthService`` (it is not
  yet invoked automatically during registration).

Require MFA after password login
================================

Set ``MFAConfig(require_at_login=True)`` to require TOTP or a recovery code
after a verified password and before a local session or token pair is issued.
The configuration requires recovery-code peppers (or a ``SecretKeyRing``), a
:class:`~litestar_security.accounts.CredentialStore`, and the shared Litestar
``Store`` / :class:`~litestar_security.BaseSecurityStore` (configured via
``SecurityConfig(store=...)``). Pending challenges are stored by digest under
the ``"mfa_login"`` namespace and atomically popped once before validation.

**An account with no enrolled factor cannot complete a login.** Roll out
enrollment and retain a usable factor before enabling this deployment-wide
setting.

Set ``require_at_login="enrolled"`` to challenge only the accounts that hold a
viable TOTP or passkey factor, so unenrolled accounts sign in directly. The
enrolled set is read from
:meth:`~litestar_security.accounts.CredentialStore.list_for_account` on the
configured ``credentials`` store.

When TOTP is permitted, ``LocalMFAChallenge`` includes ``totp_method_ids``
listing the account's active TOTP method identifiers. Clients completing a TOTP
challenge on ``/login/mfa`` or ``/token/mfa`` may pass an explicit
``method_id`` or omit it; when omitted, ``MFALoginService`` resolves the
account's active TOTP methods from ``CredentialStore`` and verifies the code
against each until one succeeds atomically. Field names follow
``SecurityConfig.wire`` (a :class:`~litestar_security.WirePolicy`), so they
are ``totpMethodIds`` and ``methodId`` only under
``wire=WirePolicy(rename="camel")``.

Step-up purposes and custom factors
===================================

The generated step-up route (``POST /auth/step-up/{purpose}``) accepts
``password`` and ``passkey`` verification for local factor-management purposes
(``totp-enroll``, ``totp-remove``, ``recovery-codes``, ``passkey-register``,
``passkey-remove``) and OAuth account-management purposes:

* ``oauth-link``
* ``oauth-unlink``
* ``oauth-scope-upgrade``
* ``oauth-provider-token-management``

Unknown purposes and disallowed methods are denied by default with ``401``.
Grants issued for OAuth purposes are consumed by ``OAuthLifecycleService`` via
an ``OAuthStepUpAuthorizer`` (such as
``StepUpOAuthAuthorizer.from_step_up_service()``).

To add a custom verification factor or purpose allowlist, register async
:data:`~litestar_security.accounts.controllers.StepUpFactor` callables on
``MFAConfig.step_up_factors`` and allow them per purpose in
``MFAConfig.step_up_purposes``. Each callback receives
``(account_id, credential, request)`` and returns ``AuthenticationEvidence``,
``InvalidCredentials``, or ``VerificationUnavailable``. Custom methods consume
the ``step_up.<method>`` rate-limit operation key before verification.

Discoverable (usernameless) passkey authentication
==================================================

Passkey authentication supports both account-bound and usernameless
(discoverable) ceremonies. Omit ``account_id`` (or pass ``account_id=None``) in
``PasskeyAuthenticationStart``, ``PasskeyVerification``, and
``PasskeyService.begin_authentication()`` to start a discoverable ceremony
where the authenticator identifies the account from its stored credential.

``WebAuthnChallenge`` allows ``account_id=None`` strictly when
``purpose="authentication"``; registration challenges always require a
non-empty ``account_id``. ``PasskeyService.authenticate()`` enforces exact
ceremony symmetry: a bound challenge must be verified with the same
``account_id``, and an unbound challenge must be verified with
``account_id=None``, and returns
``VerifiedPasskeyAuthentication(account_id, evidence)`` carrying the resolved
credential owner. ``PasskeyService.verify_authentication()`` stays
account-bound: it requires an ``account_id`` and returns only the
``AuthenticationEvidence``, so use ``authenticate()`` whenever the account is
not already known.

Registration options request ``residentKey: "preferred"`` so authenticators
store a discoverable credential when they can. Credentials registered without
one keep working in account-bound ceremonies but cannot sign in usernameless.

Passkey challenges are stored under the ``"webauthn"`` namespace in the
configured Litestar ``Store`` / :class:`~litestar_security.BaseSecurityStore`,
with JSON payloads carrying ``account_id: null`` for discoverable
authentication. Verify the store with
:func:`~litestar_security.testing.assert_security_store_conformance`. To
disable discoverable authentication, set
``PasskeyConfig(discoverable_authentication=False)`` (or the same field on
``PasskeyService``): the options route then answers ``400`` when ``account_id``
is omitted and no unbound challenge is stored.

Every generated passkey route, including step-up, verifies assertions through
``PasskeyService.authenticate()``, so override that method to extend assertion
policy.

A usernameless request names no account, so only the client bucket limits it.
When the client key is also unavailable, for example behind a Unix socket or
when the extractor fails, the request is refused with ``503`` rather than
running unlimited. Configure a client-key extractor that identifies callers, or
use ``UnlimitedRateLimiter`` when limiting happens at the edge.

# Litestar Security examples

These applications are deterministic development examples. They generate
ephemeral signing material and use insecure loopback-only cookies; replace all
stores, keys, secrets, delivery hooks, and rate-limiting policy in production.

Choose one explicit transport and run it with the Litestar CLI:

```console
LITESTAR_SECURITY_EXAMPLE=local-session uv run litestar --app examples.app:create_app run
LITESTAR_SECURITY_EXAMPLE=local-token uv run litestar --app examples.app:create_app run
LITESTAR_SECURITY_EXAMPLE=local-hybrid uv run litestar --app examples.app:create_app run
LITESTAR_SECURITY_EXAMPLE=no-session uv run litestar --app examples.app:create_app run
LITESTAR_SECURITY_EXAMPLE=google-iap uv run litestar --app examples.app:create_app run
LITESTAR_SECURITY_EXAMPLE=google-oauth uv run litestar --app examples.app:create_app run
LITESTAR_SECURITY_EXAMPLE=github-oauth uv run litestar --app examples.app:create_app run
LITESTAR_SECURITY_EXAMPLE=keycloak uv run litestar --app examples.app:create_app run
LITESTAR_SECURITY_EXAMPLE=api-tenant-service uv run litestar --app examples.app:create_app run
LITESTAR_SECURITY_EXAMPLE=websocket uv run litestar --app examples.app:create_app run
LITESTAR_SECURITY_EXAMPLE=custom-admin uv run litestar --app examples.app:create_app run
```

`local-session` and `local-hybrid` explicitly install native session and CSRF
configuration. `local-token` never installs a session. `no-session` demonstrates
that public and protected request paths still receive a typed
`SecurityContext` whose session handle is `NullSessionHandle`.

Provider modes use real provider configuration over offline `FakeOAuthHTTPTransport`
and stub JWKS boundaries by default. `google-iap` admits only a signed IAP
assertion for the exact configured audience; unsigned identity headers are never
credentials. The OAuth modes wire declarative `OAuthConfig(providers=...)` with
shared `SecretKeyRing` and `InMemorySecurityBackend` stores so native login,
callback, link, unlink, scope-upgrade, revoke, and logout routes run real state
and PKCE binding. The disposable Keycloak realm lives at
`src/tests/fixtures/keycloak/realm.json`. `api-tenant-service` composes an opaque
HMAC-digested API key (`SecurityConfig.api_key`) with an external userless
workload JWT (`SecurityConfig.bearer`); application guards remain responsible
for tenant authorization.

The stub modes are not deployment configuration. Production IAP must be behind
the intended Google load-balancer boundary, OAuth clients must load real
credentials from a secret manager, and every discovery/JWKS issuer, audience,
redirect URI, and egress destination must be pinned explicitly.

`websocket` uses an explicit hybrid transport, exact same-origin checks,
prohibits bearer credentials in URLs, and installs a bounded authorization
snapshot refresher. Browser clients authenticate through the bound session
cookie; non-browser clients use the `Authorization` header. Production socket
handlers should also wire revocation events or one-time connect tokens where
immediate disconnect is required.

`custom-admin` is intentionally application code. Its guarded controller shows
where an application composes account disable, forced reset, and
factor/session/key revocation services. Litestar Security does not install an
admin API or decide an application's administrator role model.

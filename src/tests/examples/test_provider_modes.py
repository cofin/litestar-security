"""Integration tests for deterministic provider example modes."""

import json
from pathlib import Path
from typing import cast
from urllib.parse import parse_qs, urlsplit

import pytest
from examples.app import create_app
from litestar.testing import TestClient

from litestar_security import SecurityPlugin
from litestar_security.providers.oauth import OAUTH_BINDING_COOKIE_NAME


@pytest.mark.parametrize("mode", ["google-iap", "google-oauth", "github-oauth", "keycloak", "api-tenant-service"])
def test_provider_modes_boot_with_native_openapi(monkeypatch: pytest.MonkeyPatch, mode: str) -> None:
    monkeypatch.setenv("LITESTAR_SECURITY_EXAMPLE", mode)
    app = create_app()
    plugin = cast("SecurityPlugin[object]", app.plugins.init[0])
    assert isinstance(plugin, SecurityPlugin)

    with TestClient(app) as client:
        response = client.get("/")

    assert response.status_code == 200
    assert app.openapi_schema.paths["/"] is not None
    if mode == "google-iap":
        assert plugin.config.iap_configs
        assert plugin.config.iap_configs[0].audience == frozenset({"/projects/123/global/backendServices/456"})
        assert "GoogleIAP" in app.openapi_schema.components.security_schemes
    elif mode == "api-tenant-service":
        assert plugin.config.api_key is not None
        assert plugin.config.bearer is not None
        assert {"APIKey", "bearer"} <= set(app.openapi_schema.components.security_schemes)
    else:
        assert plugin.config.oauth is not None
        provider_name = {"google-oauth": "google", "github-oauth": "github", "keycloak": "keycloak"}[mode]
        assert frozenset(reg.provider.name for reg in plugin.config.oauth.providers) == frozenset({provider_name})
        assert "/auth/oauth/{provider}/login" in app.openapi_schema.paths


@pytest.mark.parametrize("mode", ["google-oauth", "github-oauth", "keycloak"])
def test_stub_provider_start_is_pkce_bound_and_secret_free(monkeypatch: pytest.MonkeyPatch, mode: str) -> None:
    monkeypatch.setenv("LITESTAR_SECURITY_EXAMPLE", mode)
    app = create_app()

    with TestClient(app) as client:
        provider_name = {"google-oauth": "google", "github-oauth": "github", "keycloak": "keycloak"}[mode]
        response = client.get(f"/auth/oauth/{provider_name}/login", params={"return_to": "/"}, follow_redirects=False)

    assert response.status_code == 302
    query = parse_qs(urlsplit(response.headers["location"]).query)
    assert query.get("code_challenge")
    assert query.get("code_challenge_method") == ["S256"]
    assert query.get("state")
    assert OAUTH_BINDING_COOKIE_NAME in response.cookies
    assert "example-access" not in response.text


def test_keycloak_realm_fixture_is_pinned_to_safe_code_flow() -> None:
    realm = json.loads(Path("src/tests/fixtures/keycloak/realm.json").read_bytes())
    client = realm["clients"][0]

    assert realm["realm"] == "litestar-security-example"
    assert client["publicClient"] is True
    assert client["standardFlowEnabled"] is True
    assert client["directAccessGrantsEnabled"] is False

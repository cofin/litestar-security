"""Installed-wheel conformance tests for the downstream backend."""

import pytest
from consumer_backend import MappingAPIKeyStore
from litestar.stores.memory import MemoryStore

from litestar_security.providers.api_key import APIKeyStore
from litestar_security.testing import (
    InMemoryCredentialStore,
    assert_api_key_store_conformance,
    assert_credential_store_conformance,
    assert_security_store_conformance,
)


def test_backend_structurally_implements_the_public_protocol() -> None:
    assert isinstance(MappingAPIKeyStore(), APIKeyStore)


@pytest.mark.anyio
async def test_backend_passes_the_imported_conformance_scenario() -> None:
    await assert_api_key_store_conformance(MappingAPIKeyStore)


@pytest.mark.anyio
async def test_unified_conformance_scenarios_are_importable() -> None:
    await assert_credential_store_conformance(InMemoryCredentialStore)
    await assert_security_store_conformance(MemoryStore)

"""Atomic provider-account lifecycle and encrypted token-vault contracts."""

import json
from base64 import urlsafe_b64decode
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field, replace
from datetime import datetime
from enum import Enum
from logging import getLogger
from typing import Any, Literal, TypeAlias, cast

from litestar.exceptions import ImproperlyConfiguredException

from litestar_security._crypto import ProtectedSecret, SecretProtector
from litestar_security._internal import aware_utc, encode_base64url, exact_bool, is_aware_datetime, strict_text
from litestar_security._store import _ProcessAsyncLock
from litestar_security.accounts._internal import new_event_id
from litestar_security.accounts._purpose_tokens import RegistrationCommand
from litestar_security.accounts._records import (
    CredentialState,
    RegistrationStatus,
    RevokeLoginMethodStatus,
    SecurityEvent,
    lifecycle_event,
    normalize_identifier,
)
from litestar_security.accounts._stores import AccountStore, CredentialStore, is_async_callback
from litestar_security.providers._internal import reject_non_finite, unique_object, validate_depth
from litestar_security.providers.oauth._provider import (
    InvalidProviderGrantError,
    OAuthProvider,
    ProviderGrant,
    ProviderIdentity,
    ProviderTokenSet,
)
from litestar_security.providers.oauth._transactions import SecretStr

__all__ = (
    "AccountLinkError",
    "InvalidProviderGrantError",
    "LinkedProviderAccount",
    "OAuthAccountError",
    "OAuthAccountService",
    "OAuthLinkHook",
    "OAuthLinkProof",
    "OAuthLoginOutcome",
    "OAuthRevocationFailure",
    "ProviderTokenReference",
    "StoredProviderTokens",
    "UnlinkOutcome",
    "UnlinkStatus",
    "decode_provider_tokens",
    "encode_provider_tokens",
)


_MAXIMUM_VAULT_DOCUMENT_DEPTH = 8
_PURPOSES = frozenset({"oauth-link", "oauth-unlink", "oauth-scope-upgrade"})
_VAULT_UNAVAILABLE = "oauth_vault_unavailable"
_REAUTHORIZATION_REQUIRED = "oauth_reauthorization_required"
_REFRESH_RACED = "oauth_refresh_raced"
_REVOCATION_PENDING = "oauth_revocation_pending"
_OAUTH_KIND: Literal["oauth"] = "oauth"
_OAUTH_TOKENS_KEY = "tokens"
_REVOCATION_RETRY_KEY = "revocation_retry"
_MAX_LOGIN_UPDATE_ATTEMPTS = 2
_LOGGER = getLogger(__name__)

OAuthLinkHook: TypeAlias = Callable[[str, "LinkedProviderAccount"], Awaitable[None]]


@dataclass(frozen=True, slots=True)
class LinkedProviderAccount:
    """One exact provider identity linked to one application account."""

    provider_account_id: str
    account_id: str
    provider: str
    issuer: str
    subject: str
    grant: ProviderGrant
    linked_at: datetime

    def __post_init__(self) -> None:
        """Require stable identifiers, a validated grant, and aware time."""
        if (
            any(
                not strict_text(value)
                for value in (self.provider_account_id, self.account_id, self.provider, self.issuer, self.subject)
            )
            or self.grant.__class__ is not ProviderGrant
            or not is_aware_datetime(self.linked_at)
        ):
            message = "Linked provider account is invalid"
            raise ValueError(message)


@dataclass(frozen=True, slots=True)
class OAuthLoginOutcome:
    """Atomic login result and first-provisioning signal."""

    linked: LinkedProviderAccount
    provisioned: bool


class UnlinkStatus(str, Enum):
    """Atomic provider unlink outcomes."""

    UNLINKED = "unlinked"
    NOT_FOUND = "not-found"
    FINAL_METHOD = "final-method"


@dataclass(frozen=True, slots=True)
class UnlinkOutcome:
    """Outcome of one atomic identity, login-method, and grant removal."""

    status: UnlinkStatus
    provider_account_id: str | None = None

    def __post_init__(self) -> None:
        """Require a provider account only for successful removal."""
        if self.status.__class__ is not UnlinkStatus or (self.status is UnlinkStatus.UNLINKED) != (
            self.provider_account_id is not None
        ):
            message = "OAuth unlink outcome is invalid"
            raise ValueError(message)


@dataclass(frozen=True, slots=True)
class ProviderTokenReference:
    """Secret-free optimistic token-vault reference."""

    provider_account_id: str
    version: int
    scopes: frozenset[str]
    expires_at: datetime | None

    def __post_init__(self) -> None:
        """Require a positive version and immutable expiry metadata."""
        if (
            not strict_text(self.provider_account_id)
            or self.version.__class__ is not int
            or self.version < 1
            or self.scopes.__class__ is not frozenset
            or (self.expires_at is not None and not is_aware_datetime(self.expires_at))
        ):
            message = "Provider token reference is invalid"
            raise ValueError(message)


@dataclass(frozen=True, slots=True)
class StoredProviderTokens:
    """Versioned decrypted tokens returned only to the refresh service."""

    reference: ProviderTokenReference
    tokens: ProviderTokenSet = field(repr=False)


@dataclass(frozen=True, slots=True)
class OAuthRevocationFailure:
    """Secret-free upstream revocation retry classification."""

    provider_account_id: str
    failed_token_types: frozenset[str]
    occurred_at: datetime


@dataclass(frozen=True, slots=True)
class OAuthLinkProof:
    """Consumed purpose-bound proof tied to account and security epoch."""

    account_id: str
    purpose: str
    security_epoch: int
    transaction_account_id: str
    transaction_security_epoch: int
    consumed: bool

    def valid_for(self, purpose: str) -> bool:
        """Return whether every callback binding remains current.

        Args:
            purpose: Required operation purpose.

        Returns:
            Whether account, epoch, purpose, and consumption all match.
        """
        return (
            self.consumed
            and self.purpose == purpose
            and purpose in _PURPOSES
            and self.account_id == self.transaction_account_id
            and self.security_epoch == self.transaction_security_epoch
            and self.security_epoch.__class__ is int
            and self.security_epoch >= 0
        )


class OAuthAccountError(RuntimeError):
    """Stable secret-free account lifecycle failure."""

    def __init__(self, code: str = "oauth_account_denied") -> None:
        """Initialize one stable application-facing code."""
        self.code = code
        super().__init__("OAuth account operation denied")


class AccountLinkError(OAuthAccountError):
    """Reject a duplicate cross-account provider identity."""


@dataclass(slots=True)
class _RefreshLock:
    lock: _ProcessAsyncLock = field(default_factory=_ProcessAsyncLock)
    references: int = 0


def _default_provider_account_id() -> str:
    return f"oauth_{new_event_id()}"


def _oauth_lookup_key(provider: str, issuer: str, subject: str) -> str:
    return f"oauth:{provider}\x00{issuer}\x00{subject}"


def _oauth_token_associated_data(provider_account_id: str, provider: str, issuer: str, key_version: str) -> bytes:
    return f"oauth-tokens-v1\0{provider_account_id}\0{provider}\0{issuer}\0{key_version}".encode()


def _oauth_retry_associated_data(provider_account_id: str, key_version: str) -> bytes:
    return f"oauth-revocation-retry-v1\0{provider_account_id}\0{key_version}".encode()


def _encode_protected_secret(protected: ProtectedSecret) -> dict[str, str]:
    return {"ciphertext": encode_base64url(protected.ciphertext), "key_version": protected.key_version}


def _decode_protected_secret(value: object) -> ProtectedSecret:
    if not isinstance(value, Mapping):
        raise TypeError
    record = cast("Mapping[str, object]", value)
    encoded = record.get("ciphertext")
    key_version = record.get("key_version")
    if not isinstance(encoded, str) or not isinstance(key_version, str):
        raise TypeError
    padded = f"{encoded}{'=' * (-len(encoded) % 4)}"
    return ProtectedSecret(ciphertext=urlsafe_b64decode(padded.encode("ascii")), key_version=key_version)


def _decode_token_entry(entry: object) -> tuple[ProtectedSecret, int, frozenset[str], datetime | None]:
    if not isinstance(entry, Mapping):
        raise TypeError
    values = cast("Mapping[str, object]", entry)
    version = values["version"]
    scopes = values["scopes"]
    expires_raw = values["expires_at"]
    if (
        not isinstance(version, int)
        or isinstance(version, bool)
        or version < 1
        or not isinstance(scopes, list)
        or any(not strict_text(scope) for scope in cast("list[object]", scopes))
        or (expires_raw is not None and not isinstance(expires_raw, str))
    ):
        raise TypeError
    expires_at = aware_utc(datetime.fromisoformat(expires_raw)) if isinstance(expires_raw, str) else None
    protected = _decode_protected_secret(values["envelope"])
    return protected, version, frozenset(cast("list[str]", scopes)), expires_at


def _decode_identity_fields(data: Mapping[str, object]) -> tuple[str, str, str]:
    provider = data.get("provider")
    issuer = data.get("issuer")
    subject = data.get("subject")
    if not strict_text(provider) or not strict_text(issuer) or not strict_text(subject):
        raise OAuthAccountError
    return provider, issuer, subject


def _decode_linked_account(record: CredentialState) -> LinkedProviderAccount:
    if record.kind != _OAUTH_KIND:
        raise OAuthAccountError
    provider, issuer, subject = _decode_identity_fields(record.data)
    raw_scopes = record.data.get("scopes")
    raw_expires = record.data.get("grant_expires_at")
    if not isinstance(raw_scopes, list) or any(not strict_text(scope) for scope in cast("list[object]", raw_scopes)):
        raise OAuthAccountError
    if raw_expires is not None and not isinstance(raw_expires, str):
        raise OAuthAccountError
    try:
        expires_at = aware_utc(datetime.fromisoformat(raw_expires)) if isinstance(raw_expires, str) else None
        grant = ProviderGrant(scopes=frozenset(cast("list[str]", raw_scopes)), expires_at=expires_at)
        return LinkedProviderAccount(
            provider_account_id=record.credential_id,
            account_id=record.account_id,
            provider=provider,
            issuer=issuer,
            subject=subject,
            grant=grant,
            linked_at=record.created_at,
        )
    except ValueError as exc:
        raise OAuthAccountError from exc


def _current_token_version(data: Mapping[str, object]) -> int:
    entry = data.get(_OAUTH_TOKENS_KEY)
    if not isinstance(entry, Mapping):
        return 0
    version = cast("Mapping[str, object]", entry).get("version")
    return version if isinstance(version, int) and not isinstance(version, bool) and version >= 1 else 0


def _apply_grant_fields(data: dict[str, object], grant: ProviderGrant) -> None:
    data["scopes"] = sorted(grant.scopes)
    data["grant_expires_at"] = grant.expires_at.isoformat() if grant.expires_at is not None else None


class OAuthAccountService:
    """Coordinate exact login, link, scope upgrade, refresh, and revocation over unified stores."""

    __slots__ = (
        "_refresh_locks",
        "_refresh_locks_guard",
        "accounts",
        "credentials",
        "event_ids",
        "identifiers",
        "on_oauth_link",
        "protector",
        "provision_unknown",
    )

    def __init__(
        self,
        accounts: AccountStore[Any],
        credentials: CredentialStore,
        *,
        protector: SecretProtector | None = None,
        provision_unknown: bool = False,
        on_oauth_link: OAuthLinkHook | None = None,
        identifiers: Callable[[], str] = _default_provider_account_id,
        event_ids: Callable[[], str] = new_event_id,
    ) -> None:
        """Create the account lifecycle service backed by unified account and credential stores.

        Args:
            accounts: Consolidated account and security-epoch store.
            credentials: Consolidated credential store shared across login methods.
            protector: Optional AEAD secret protector required when retaining tokens.
            provision_unknown: Whether unknown OAuth identities may provision new accounts.
            on_oauth_link: Optional async hook invoked post-commit when an account is linked.
            identifiers: Factory producing unique provider-account identifiers.
            event_ids: Factory producing unique security event identifiers.

        Raises:
            ImproperlyConfiguredException: If any port, flag, or callback is invalid.
        """
        accounts_value = cast("object", accounts)
        credentials_value = cast("object", credentials)
        protector_value = cast("object", protector)
        hook_value = cast("object", on_oauth_link)
        if (
            not isinstance(accounts_value, AccountStore)
            or not isinstance(credentials_value, CredentialStore)
            or (protector_value is not None and not isinstance(protector_value, SecretProtector))
            or not exact_bool(provision_unknown)
            or (hook_value is not None and not is_async_callback(hook_value))
            or not callable(identifiers)
            or not callable(event_ids)
        ):
            raise ImproperlyConfiguredException(detail="OAuth account service configuration is invalid")
        self.accounts = accounts
        self.credentials = credentials
        self.protector = protector
        self.provision_unknown = provision_unknown
        self.on_oauth_link = on_oauth_link
        self.identifiers = identifiers
        self.event_ids = event_ids
        self._refresh_locks: dict[str, _RefreshLock] = {}
        self._refresh_locks_guard = _ProcessAsyncLock()

    async def login(
        self,
        identity: ProviderIdentity,
        grant: ProviderGrant,
        tokens: ProviderTokenSet,
        *,
        retain_tokens: bool = False,
        now: datetime,
    ) -> OAuthLoginOutcome:
        """Resolve an existing OAuth link or provision a new account and credential.

        Args:
            identity: Verified provider identity.
            grant: Provider-observed scope grant.
            tokens: Newly exchanged provider token set.
            retain_tokens: Whether to store AEAD-encrypted tokens in the credential record.
            now: Timezone-aware mutation timestamp.

        Returns:
            The linked provider account and whether this call provisioned a new account.

        Raises:
            OAuthAccountError: If inputs are invalid, provisioning is disabled, or vault is missing.
            AccountLinkError: If a concurrent writer already registered the same lookup key.
        """
        self._validate_mutation_inputs(identity, grant, tokens, retain_tokens=retain_tokens, now=now)
        lookup_key = _oauth_lookup_key(identity.provider, identity.issuer, identity.subject)
        existing = await self.credentials.get_by_lookup(_OAUTH_KIND, lookup_key)
        if existing is not None:
            linked = await self._update_existing_login(
                existing, lookup_key, identity, grant, tokens, retain_tokens=retain_tokens, now=now
            )
            return OAuthLoginOutcome(linked=linked, provisioned=False)
        if not self.provision_unknown:
            raise OAuthAccountError
        if retain_tokens and self.protector is None:
            raise OAuthAccountError(_VAULT_UNAVAILABLE)
        account_id = await self._provision_account(identity, now=now)
        provider_account_id = self._new_provider_account_id()
        data = await self._new_credential_data(
            provider_account_id, identity, grant, tokens, retain_tokens=retain_tokens
        )
        record = CredentialState(
            credential_id=provider_account_id,
            account_id=account_id,
            kind=_OAUTH_KIND,
            data=data,
            version=0,
            created_at=now,
            lookup_key=lookup_key,
            display_name=identity.display_name,
        )
        event = self._event(now, operation="oauth.login", outcome="provisioned", account_id=account_id)
        if not await self.credentials.create(record, event=event):
            raise AccountLinkError
        return OAuthLoginOutcome(linked=_decode_linked_account(record), provisioned=True)

    async def link(
        self,
        proof: OAuthLinkProof,
        identity: ProviderIdentity,
        grant: ProviderGrant,
        tokens: ProviderTokenSet,
        *,
        retain_tokens: bool = False,
        now: datetime,
    ) -> LinkedProviderAccount:
        """Link a provider identity to an existing account after step-up proof validation.

        Invokes ``on_oauth_link`` after the credential write commits. Hook failures
        are logged without exception details and do not reverse the committed link.

        Args:
            proof: Consumed ``oauth-link`` proof bound to account and security epoch.
            identity: Verified provider identity to link.
            grant: Provider-observed scope grant.
            tokens: Exchanged provider token set.
            retain_tokens: Whether to store AEAD-encrypted tokens in the credential record.
            now: Timezone-aware mutation timestamp.

        Returns:
            The committed linked provider account.

        Raises:
            OAuthAccountError: If proof or inputs are invalid or vault is unavailable.
            AccountLinkError: If another account owns the lookup key or provider link exists.
        """
        if not proof.valid_for("oauth-link"):
            raise OAuthAccountError
        self._validate_mutation_inputs(identity, grant, tokens, retain_tokens=retain_tokens, now=now)
        lookup_key = _oauth_lookup_key(identity.provider, identity.issuer, identity.subject)
        existing = await self.credentials.get_by_lookup(_OAUTH_KIND, lookup_key)
        if existing is not None:
            if existing.account_id != proof.account_id:
                raise AccountLinkError
            self._verify_matching_identity(existing, identity)
            updated = await self._build_updated_record(existing, grant, tokens, retain_tokens=retain_tokens, now=now)
            event = self._event(now, operation="oauth.link", outcome="updated", account_id=proof.account_id)
            if not await self.credentials.compare_and_update(
                proof.account_id,
                _OAUTH_KIND,
                existing.credential_id,
                expected_version=existing.version,
                updated=updated,
                event=event,
            ):
                raise AccountLinkError
            linked = _decode_linked_account(updated)
        else:
            account_records = await self.credentials.list_for_account(proof.account_id, kind=_OAUTH_KIND)
            if any(rec.data.get("provider") == identity.provider for rec in account_records):
                raise AccountLinkError
            provider_account_id = self._new_provider_account_id()
            data = await self._new_credential_data(
                provider_account_id, identity, grant, tokens, retain_tokens=retain_tokens
            )
            record = CredentialState(
                credential_id=provider_account_id,
                account_id=proof.account_id,
                kind=_OAUTH_KIND,
                data=data,
                version=0,
                created_at=now,
                lookup_key=lookup_key,
                display_name=identity.display_name,
            )
            event = self._event(now, operation="oauth.link", outcome="linked", account_id=proof.account_id)
            if not await self.credentials.create(record, event=event):
                raise AccountLinkError
            linked = _decode_linked_account(record)
        await self._invoke_link_hook(proof.account_id, linked)
        return linked

    async def unlink(
        self, proof: OAuthLinkProof, provider: str, provider_account_id: str, *, now: datetime
    ) -> UnlinkOutcome:
        """Atomically remove an OAuth link while preserving another viable login method.

        Args:
            proof: Consumed ``oauth-unlink`` proof bound to account and security epoch.
            provider: Expected provider namespace owning the credential.
            provider_account_id: Exact provider-account credential identifier.
            now: Timezone-aware mutation timestamp.

        Returns:
            Mapped unlink status and removed identifier when unlinked.
        """
        if (
            not proof.valid_for("oauth-unlink")
            or not strict_text(provider)
            or not strict_text(provider_account_id)
            or not is_aware_datetime(now)
        ):
            raise OAuthAccountError
        existing = await self.credentials.get(proof.account_id, _OAUTH_KIND, provider_account_id)
        if existing is None or existing.data.get("provider") != provider:
            return UnlinkOutcome(UnlinkStatus.NOT_FOUND)
        event = self._event(now, operation="oauth.unlink", outcome="unlinked", account_id=proof.account_id)
        outcome = await self.credentials.remove(
            proof.account_id, _OAUTH_KIND, provider_account_id, require_remaining=True, event=event
        )
        if outcome.status is RevokeLoginMethodStatus.REVOKED:
            return UnlinkOutcome(UnlinkStatus.UNLINKED, provider_account_id)
        if outcome.status is RevokeLoginMethodStatus.FINAL_METHOD:
            return UnlinkOutcome(UnlinkStatus.FINAL_METHOD)
        return UnlinkOutcome(UnlinkStatus.NOT_FOUND)

    async def resolve_provider_account(self, account_id: str, provider: str) -> LinkedProviderAccount | None:
        """Resolve one account-owned OAuth link for ``provider``.

        Args:
            account_id: Application account identifier.
            provider: Provider namespace to match.

        Returns:
            The decoded linked provider account, or ``None`` when absent.

        Raises:
            OAuthAccountError: If inputs are invalid or multiple links exist for ``provider``.
        """
        if not strict_text(account_id) or not strict_text(provider):
            raise OAuthAccountError
        records = await self.credentials.list_for_account(account_id, kind=_OAUTH_KIND)
        matches = [rec for rec in records if rec.data.get("provider") == provider]
        if len(matches) > 1:
            raise OAuthAccountError
        return _decode_linked_account(matches[0]) if matches else None

    async def get_tokens(self, provider_account_id: str, *, now: datetime) -> StoredProviderTokens | None:
        """Decrypt retained provider tokens for ``provider_account_id``.

        Args:
            provider_account_id: Unique OAuth credential identifier.
            now: Timezone-aware lookup timestamp.

        Returns:
            Versioned decrypted tokens, or ``None`` when the link or token envelope is absent.

        Raises:
            OAuthAccountError: If inputs are invalid or token decryption fails.
        """
        if not strict_text(provider_account_id) or not is_aware_datetime(now):
            raise OAuthAccountError
        record = await self.credentials.get_by_id(_OAUTH_KIND, provider_account_id)
        if record is None:
            return None
        return await self._unprotect_token_record(record)

    async def apply_scope_upgrade(
        self,
        proof: OAuthLinkProof,
        provider_account_id: str,
        identity: ProviderIdentity,
        grant: ProviderGrant,
        tokens: ProviderTokenSet,
        *,
        required_scopes: frozenset[str],
        retain_tokens: bool = False,
        now: datetime,
    ) -> LinkedProviderAccount:
        """Record only the provider's actual grant after step-up."""
        if (
            not proof.valid_for("oauth-scope-upgrade")
            or not strict_text(provider_account_id)
            or required_scopes.__class__ is not frozenset
            or not required_scopes.issubset(grant.scopes)
        ):
            raise OAuthAccountError
        self._validate_mutation_inputs(identity, grant, tokens, retain_tokens=retain_tokens, now=now)
        existing = await self.credentials.get(proof.account_id, _OAUTH_KIND, provider_account_id)
        if existing is None:
            raise OAuthAccountError
        self._verify_matching_identity(existing, identity)
        updated = await self._build_updated_record(existing, grant, tokens, retain_tokens=retain_tokens, now=now)
        event = self._event(now, operation="oauth.scope_upgrade", outcome="upgraded", account_id=proof.account_id)
        if not await self.credentials.compare_and_update(
            proof.account_id,
            _OAUTH_KIND,
            provider_account_id,
            expected_version=existing.version,
            updated=updated,
            event=event,
        ):
            raise OAuthAccountError
        return _decode_linked_account(updated)

    async def refresh(self, provider_account_id: str, provider: OAuthProvider, *, now: datetime) -> ProviderTokenSet:
        """Single-flight refresh and optimistic rotation for one provider account."""
        if not strict_text(provider_account_id) or not is_aware_datetime(now):
            raise OAuthAccountError
        observed_record = await self.credentials.get_by_id(_OAUTH_KIND, provider_account_id)
        if observed_record is None:
            raise OAuthAccountError(_REAUTHORIZATION_REQUIRED)
        observed = await self._unprotect_token_record(observed_record)
        if observed is None or observed.tokens.refresh_token is None:
            raise OAuthAccountError(_REAUTHORIZATION_REQUIRED)
        entry = await self._acquire_refresh_lock(provider_account_id)
        try:
            async with entry.lock:
                current_record = await self.credentials.get_by_id(_OAUTH_KIND, provider_account_id)
                if current_record is None:
                    raise OAuthAccountError(_REAUTHORIZATION_REQUIRED)
                stored = await self._unprotect_token_record(current_record)
                if stored is None or stored.tokens.refresh_token is None:
                    raise OAuthAccountError(_REAUTHORIZATION_REQUIRED)
                if stored.reference.version != observed.reference.version:
                    return stored.tokens
                try:
                    refreshed = await provider.refresh(
                        stored.tokens.refresh_token, current_scopes=stored.tokens.scopes, now=now
                    )
                except InvalidProviderGrantError:
                    await self._discard_tokens(current_record, now=now)
                    raise OAuthAccountError(_REAUTHORIZATION_REQUIRED) from None
                if not await self._replace_tokens(
                    current_record, refreshed, token_version=stored.reference.version + 1, now=now
                ):
                    raise OAuthAccountError(_REFRESH_RACED)
                return refreshed
        finally:
            await self._release_refresh_lock(provider_account_id, entry)

    async def revoke(self, provider_account_id: str, provider: OAuthProvider, *, now: datetime) -> None:
        """Revoke retained credentials without losing material needed for retry."""
        if not strict_text(provider_account_id) or not is_aware_datetime(now):
            raise OAuthAccountError
        current_record = await self.credentials.get_by_id(_OAUTH_KIND, provider_account_id)
        if current_record is None:
            return
        stored = await self._unprotect_token_record(current_record)
        if stored is None:
            return
        failed: set[str] = set()
        if stored.tokens.refresh_token is not None:
            try:
                await provider.revoke(
                    stored.tokens.refresh_token,
                    token_type_hint="refresh_token",  # noqa: S106
                )
            except Exception:  # noqa: BLE001
                failed.add("refresh_token")
        try:
            await provider.revoke(
                stored.tokens.access_token,
                token_type_hint="access_token",  # noqa: S106
            )
        except Exception:  # noqa: BLE001
            failed.add("access_token")
        if failed:
            await self._stage_revocation_retry(current_record, stored.tokens, frozenset(failed), now=now)
            raise OAuthAccountError(_REVOCATION_PENDING)
        await self._discard_tokens(current_record, now=now)

    async def _update_existing_login(
        self,
        existing: CredentialState,
        lookup_key: str,
        identity: ProviderIdentity,
        grant: ProviderGrant,
        tokens: ProviderTokenSet,
        *,
        retain_tokens: bool,
        now: datetime,
    ) -> LinkedProviderAccount:
        current = existing
        for attempt in range(_MAX_LOGIN_UPDATE_ATTEMPTS):
            self._verify_matching_identity(current, identity)
            updated = await self._build_updated_record(current, grant, tokens, retain_tokens=retain_tokens, now=now)
            event = self._event(now, operation="oauth.login", outcome="authenticated", account_id=current.account_id)
            if await self.credentials.compare_and_update(
                current.account_id,
                _OAUTH_KIND,
                current.credential_id,
                expected_version=current.version,
                updated=updated,
                event=event,
            ):
                return _decode_linked_account(updated)
            if attempt + 1 >= _MAX_LOGIN_UPDATE_ATTEMPTS:
                break
            refreshed = await self.credentials.get_by_lookup(_OAUTH_KIND, lookup_key)
            if refreshed is None:
                break
            current = refreshed
        raise OAuthAccountError

    async def _provision_account(self, identity: ProviderIdentity, *, now: datetime) -> str:
        synthetic_identifier = f"oauth:{identity.provider}:{identity.subject}"
        primary_identifier = (
            normalize_identifier(identity.email) if identity.email is not None else synthetic_identifier
        )
        event = self._event(now, operation="oauth.login", outcome="account_created")
        outcome = await self.accounts.create_account(
            RegistrationCommand(normalized_identifier=primary_identifier, display_name=identity.display_name),
            verified=identity.email_verified,
            now=now,
            event=event,
        )
        if outcome.status is RegistrationStatus.DUPLICATE and primary_identifier != synthetic_identifier:
            retry_event = self._event(now, operation="oauth.login", outcome="account_created")
            outcome = await self.accounts.create_account(
                RegistrationCommand(normalized_identifier=synthetic_identifier, display_name=identity.display_name),
                verified=identity.email_verified,
                now=now,
                event=retry_event,
            )
        if outcome.status is not RegistrationStatus.CREATED or outcome.account is None:
            raise OAuthAccountError
        return outcome.account.account_id

    async def _new_credential_data(
        self,
        provider_account_id: str,
        identity: ProviderIdentity,
        grant: ProviderGrant,
        tokens: ProviderTokenSet,
        *,
        retain_tokens: bool,
    ) -> dict[str, object]:
        data: dict[str, object] = {
            "provider": identity.provider,
            "issuer": identity.issuer,
            "subject": identity.subject,
        }
        _apply_grant_fields(data, grant)
        if retain_tokens:
            data[_OAUTH_TOKENS_KEY] = await self._protect_token_payload(
                provider_account_id, identity.provider, identity.issuer, tokens, version=1
            )
        return data

    async def _build_updated_record(
        self,
        existing: CredentialState,
        grant: ProviderGrant,
        tokens: ProviderTokenSet,
        *,
        retain_tokens: bool,
        now: datetime,
    ) -> CredentialState:
        provider, issuer, _subject = _decode_identity_fields(existing.data)
        updated_data = dict(existing.data)
        _apply_grant_fields(updated_data, grant)
        if retain_tokens:
            next_version = _current_token_version(existing.data) + 1
            updated_data[_OAUTH_TOKENS_KEY] = await self._protect_token_payload(
                existing.credential_id, provider, issuer, tokens, version=next_version
            )
        else:
            updated_data.pop(_OAUTH_TOKENS_KEY, None)
        return replace(existing, data=updated_data, version=existing.version + 1, updated_at=now)

    async def _protect_token_payload(
        self, provider_account_id: str, provider: str, issuer: str, tokens: ProviderTokenSet, *, version: int
    ) -> dict[str, object]:
        if self.protector is None:
            raise OAuthAccountError(_VAULT_UNAVAILABLE)
        key_version = self.protector.active_key_version
        associated_data = _oauth_token_associated_data(provider_account_id, provider, issuer, key_version)
        try:
            protected = await self.protector.protect(encode_provider_tokens(tokens), associated_data=associated_data)
        except Exception as exc:
            raise OAuthAccountError(_VAULT_UNAVAILABLE) from exc
        return {
            "envelope": _encode_protected_secret(protected),
            "version": version,
            "scopes": sorted(tokens.scopes),
            "expires_at": tokens.expires_at.isoformat() if tokens.expires_at is not None else None,
        }

    async def _unprotect_token_record(self, record: CredentialState) -> StoredProviderTokens | None:
        if record.kind != _OAUTH_KIND:
            raise OAuthAccountError
        entry = record.data.get(_OAUTH_TOKENS_KEY)
        if entry is None:
            return None
        if self.protector is None:
            raise OAuthAccountError(_VAULT_UNAVAILABLE)
        provider, issuer, _subject = _decode_identity_fields(record.data)
        try:
            protected, version, scopes, expires_at = _decode_token_entry(entry)
            associated_data = _oauth_token_associated_data(
                record.credential_id, provider, issuer, protected.key_version
            )
            plaintext = await self.protector.unprotect(protected, associated_data=associated_data)
            tokens = decode_provider_tokens(plaintext)
        except Exception as exc:
            raise OAuthAccountError(_VAULT_UNAVAILABLE) from exc
        reference = ProviderTokenReference(
            provider_account_id=record.credential_id, version=version, scopes=scopes, expires_at=expires_at
        )
        return StoredProviderTokens(reference=reference, tokens=tokens)

    async def _replace_tokens(
        self, current_record: CredentialState, tokens: ProviderTokenSet, *, token_version: int, now: datetime
    ) -> bool:
        provider, issuer, _subject = _decode_identity_fields(current_record.data)
        updated_data = dict(current_record.data)
        updated_data[_OAUTH_TOKENS_KEY] = await self._protect_token_payload(
            current_record.credential_id, provider, issuer, tokens, version=token_version
        )
        updated = replace(current_record, data=updated_data, version=current_record.version + 1, updated_at=now)
        event = self._event(
            now, operation="oauth.token_refresh", outcome="rotated", account_id=current_record.account_id
        )
        return await self.credentials.compare_and_update(
            current_record.account_id,
            _OAUTH_KIND,
            current_record.credential_id,
            expected_version=current_record.version,
            updated=updated,
            event=event,
        )

    async def _discard_tokens(self, current_record: CredentialState, *, now: datetime) -> bool:
        updated_data = dict(current_record.data)
        updated_data.pop(_OAUTH_TOKENS_KEY, None)
        updated = replace(current_record, data=updated_data, version=current_record.version + 1, updated_at=now)
        event = self._event(
            now, operation="oauth.token_discard", outcome="discarded", account_id=current_record.account_id
        )
        return await self.credentials.compare_and_update(
            current_record.account_id,
            _OAUTH_KIND,
            current_record.credential_id,
            expected_version=current_record.version,
            updated=updated,
            event=event,
        )

    async def _stage_revocation_retry(
        self,
        current_record: CredentialState,
        tokens: ProviderTokenSet,
        failed_token_types: frozenset[str],
        *,
        now: datetime,
    ) -> bool:
        if self.protector is None:
            raise OAuthAccountError(_VAULT_UNAVAILABLE)
        key_version = self.protector.active_key_version
        associated_data = _oauth_retry_associated_data(current_record.credential_id, key_version)
        try:
            protected = await self.protector.protect(encode_provider_tokens(tokens), associated_data=associated_data)
        except Exception as exc:
            raise OAuthAccountError(_VAULT_UNAVAILABLE) from exc
        updated_data = dict(current_record.data)
        updated_data.pop(_OAUTH_TOKENS_KEY, None)
        updated_data[_REVOCATION_RETRY_KEY] = {
            "envelope": _encode_protected_secret(protected),
            "failed_token_types": sorted(failed_token_types),
            "occurred_at": now.isoformat(),
        }
        updated = replace(current_record, data=updated_data, version=current_record.version + 1, updated_at=now)
        event = self._event(now, operation="oauth.revoke", outcome="retry_staged", account_id=current_record.account_id)
        return await self.credentials.compare_and_update(
            current_record.account_id,
            _OAUTH_KIND,
            current_record.credential_id,
            expected_version=current_record.version,
            updated=updated,
            event=event,
        )

    async def _invoke_link_hook(self, account_id: str, linked: LinkedProviderAccount) -> None:
        if self.on_oauth_link is None:
            return
        try:
            await self.on_oauth_link(account_id, linked)
        except Exception:  # noqa: BLE001
            _LOGGER.error("OAuth link hook failed for provider %s", linked.provider)  # noqa: TRY400

    def _new_provider_account_id(self) -> str:
        identifier = self.identifiers()
        if not strict_text(identifier):
            raise OAuthAccountError
        return identifier

    def _event(self, now: datetime, *, operation: str, outcome: str, account_id: str | None = None) -> SecurityEvent:
        try:
            return lifecycle_event(
                self.event_ids, now, operation=operation, outcome=outcome, account_id=account_id, mechanism="oauth"
            )
        except ValueError as exc:
            raise OAuthAccountError from exc

    @staticmethod
    def _validate_mutation_inputs(
        identity: ProviderIdentity,
        grant: ProviderGrant,
        tokens: ProviderTokenSet,
        *,
        retain_tokens: bool,
        now: datetime,
    ) -> None:
        if (
            identity.__class__ is not ProviderIdentity
            or grant.__class__ is not ProviderGrant
            or tokens.__class__ is not ProviderTokenSet
            or not exact_bool(retain_tokens)
            or not is_aware_datetime(now)
        ):
            raise OAuthAccountError

    @staticmethod
    def _verify_matching_identity(record: CredentialState, identity: ProviderIdentity) -> None:
        if _decode_identity_fields(record.data) != (identity.provider, identity.issuer, identity.subject):
            raise OAuthAccountError

    async def _acquire_refresh_lock(self, provider_account_id: str) -> _RefreshLock:
        async with self._refresh_locks_guard:
            entry = self._refresh_locks.get(provider_account_id)
            if entry is None:
                entry = _RefreshLock()
                self._refresh_locks[provider_account_id] = entry
            entry.references += 1
            return entry

    async def _release_refresh_lock(self, provider_account_id: str, entry: _RefreshLock) -> None:
        async with self._refresh_locks_guard:
            entry.references -= 1
            if entry.references == 0 and self._refresh_locks.get(provider_account_id) is entry:
                del self._refresh_locks[provider_account_id]


def encode_provider_tokens(tokens: ProviderTokenSet) -> bytes:
    """Serialize a provider token set into the canonical plaintext that a store encrypts.

    Pair it with :func:`decode_provider_tokens` instead of hand-writing a format, so
    stored tokens keep every field, including an absent expiry.

    Args:
        tokens: Validated provider credentials.

    Returns:
        Compact, key-sorted UTF-8 JSON containing the secret values.
    """
    document = {
        "access_token": tokens.access_token.get_secret_value(),
        "token_type": tokens.token_type,
        "scopes": sorted(tokens.scopes),
        "expires_at": tokens.expires_at.isoformat() if tokens.expires_at is not None else None,
        "refresh_token": tokens.refresh_token.get_secret_value() if tokens.refresh_token is not None else None,
        "id_token": tokens.id_token.get_secret_value() if tokens.id_token is not None else None,
    }
    return json.dumps(document, separators=(",", ":"), sort_keys=True).encode()


def decode_provider_tokens(payload: bytes) -> ProviderTokenSet:
    """Parse plaintext produced by :func:`encode_provider_tokens`.

    Args:
        payload: Decrypted token plaintext.

    Returns:
        The validated provider token set.

    Raises:
        ValueError: If the payload is not a complete, well-formed token document.
    """
    try:
        document = json.loads(payload, object_pairs_hook=unique_object, parse_constant=reject_non_finite)
        validate_depth(document, maximum=_MAXIMUM_VAULT_DOCUMENT_DEPTH)
        if not isinstance(document, dict):
            raise TypeError  # noqa: TRY301
        values = cast("dict[str, object]", document)
        scopes = values["scopes"]
        expires_at = values["expires_at"]
        if (
            not isinstance(scopes, list)
            or any(not strict_text(scope) for scope in cast("list[object]", scopes))
            or (expires_at is not None and not isinstance(expires_at, str))
        ):
            raise TypeError  # noqa: TRY301
        refresh_token = values.get("refresh_token")
        id_token = values.get("id_token")
        return ProviderTokenSet(
            access_token=SecretStr(cast("str", values["access_token"])),
            token_type=cast("str", values["token_type"]),
            scopes=frozenset(cast("list[str]", scopes)),
            expires_at=datetime.fromisoformat(expires_at) if isinstance(expires_at, str) else None,
            refresh_token=SecretStr(cast("str", refresh_token)) if refresh_token is not None else None,
            id_token=SecretStr(cast("str", id_token)) if id_token is not None else None,
        )
    except (KeyError, RecursionError, TypeError, ValueError) as exc:
        message = "Provider token payload is invalid"
        raise ValueError(message) from exc

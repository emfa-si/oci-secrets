"""OCI Vault access behind a small protocol, so the web app is testable offline."""

from __future__ import annotations

import base64
import binascii
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, List, Optional, Tuple


class VaultError(Exception):
    """An OCI Vault call failed. Never carries secret content."""

    def __init__(self, status: Optional[int], code: str = "VaultError") -> None:
        self.status = status
        self.code = code or "VaultError"
        label = f"HTTP {status} " if status is not None else ""
        super().__init__(f"OCI Vault error: {label}{self.code}")


@dataclass(frozen=True)
class SecretInfo:
    id: str
    name: str
    description: str
    lifecycle_state: str
    current_version_number: Optional[int]
    time_created: str = ""
    time_updated: str = ""


@dataclass(frozen=True)
class VersionInfo:
    version_number: int
    stages: Tuple[str, ...]
    time_created: str = ""
    content_type: str = "BASE64"


def _iso(value: Any) -> str:
    if value is None:
        return ""
    if hasattr(value, "isoformat"):
        return value.isoformat()
    return str(value)


def _secret_info(raw: Any) -> SecretInfo:
    return SecretInfo(
        id=str(getattr(raw, "id", "") or ""),
        name=str(getattr(raw, "secret_name", "") or ""),
        description=str(getattr(raw, "description", "") or ""),
        lifecycle_state=str(getattr(raw, "lifecycle_state", "") or ""),
        current_version_number=getattr(raw, "current_version_number", None),
        time_created=_iso(getattr(raw, "time_created", None)),
        time_updated=_iso(getattr(raw, "time_updated", None)),
    )


def _version_info(raw: Any) -> VersionInfo:
    stages = tuple(str(item) for item in (getattr(raw, "stages", None) or []))
    return VersionInfo(
        version_number=int(getattr(raw, "version_number", 0) or 0),
        stages=stages,
        time_created=_iso(getattr(raw, "time_created", None)),
        content_type=str(getattr(raw, "content_type", "") or "BASE64"),
    )


class VaultClient:
    """Methods the console and mirror need from the vault."""

    def list_secrets(self) -> List[SecretInfo]:  # pragma: no cover - interface
        raise NotImplementedError

    def get_secret(self, name: str) -> Optional[SecretInfo]:  # pragma: no cover - interface
        raise NotImplementedError

    def list_versions(self, secret_id: str) -> List[VersionInfo]:  # pragma: no cover - interface
        raise NotImplementedError

    def create_secret(self, name: str, description: str, data: bytes) -> SecretInfo:  # pragma: no cover
        raise NotImplementedError

    def add_version(self, secret_id: str, data: bytes) -> int:  # pragma: no cover - interface
        raise NotImplementedError

    def delete_secret(self, secret_id: str) -> None:  # pragma: no cover - interface
        raise NotImplementedError

    def get_value(self, secret_id: str, version: Optional[int] = None) -> Tuple[bytes, int]:  # pragma: no cover
        raise NotImplementedError


class OciVaultClient(VaultClient):
    """OCI SDK implementation.

    `vaults_client`, `secrets_client` and `models` are injectable so unit tests
    run without credentials or network. `oci` is imported only when they are
    not supplied.
    """

    def __init__(
        self,
        *,
        region: str,
        tenancy: str,
        user: str,
        fingerprint: str,
        key_file: str,
        vault_id: str,
        compartment_id: str,
        key_id: str,
        vaults_client: Any = None,
        secrets_client: Any = None,
        models: Any = None,
    ) -> None:
        self.region = region
        self.vault_id = vault_id
        self.compartment_id = compartment_id
        self.key_id = key_id
        if vaults_client is None or secrets_client is None or models is None:
            import oci  # lazy: tests can inject fakes without the SDK

            config = {
                "user": user,
                "fingerprint": fingerprint,
                "key_file": key_file,
                "tenancy": tenancy,
                "region": region,
            }
            self._vaults = vaults_client or oci.vault.VaultsClient(config)
            self._secrets = secrets_client or oci.secrets.SecretsClient(config)
            self._models = models or oci.vault.models
        else:
            self._vaults = vaults_client
            self._secrets = secrets_client
            self._models = models

    @classmethod
    def from_config(cls, cfg: Any) -> "OciVaultClient":
        return cls(
            region=cfg.oci_region,
            tenancy=cfg.oci_tenancy_ocid,
            user=cfg.oci_user_ocid,
            fingerprint=cfg.oci_fingerprint,
            key_file=cfg.oci_key_file,
            vault_id=cfg.oci_vault_ocid,
            compartment_id=cfg.oci_compartment_ocid,
            key_id=cfg.oci_key_ocid,
        )

    def _wrap(self, exc: Exception) -> VaultError:
        status = getattr(exc, "status", None)
        code = getattr(exc, "code", None) or type(exc).__name__
        return VaultError(status if isinstance(status, int) else None, str(code))

    def _list_all(self, call: Any, *args: Any, **kwargs: Any) -> List[Any]:
        items: List[Any] = []
        page = None
        while True:
            call_kwargs = dict(kwargs)
            if page:
                call_kwargs["page"] = page
            response = call(*args, **call_kwargs)
            data = getattr(response, "data", None) or []
            items.extend(data)
            headers = getattr(response, "headers", None) or {}
            page = getattr(response, "next_page", None) or headers.get("opc-next-page")
            if not page:
                break
        return items

    def list_secrets(self) -> List[SecretInfo]:
        try:
            # Include CREATING/UPDATING summaries: a just-created secret must appear in
            # the landing list immediately; only deleted/failed states are hidden.
            raw_items = self._list_all(
                self._vaults.list_secrets,
                self.compartment_id,
                vault_id=self.vault_id,
            )
        except Exception as exc:  # noqa: BLE001 - mapped to VaultError
            raise self._wrap(exc) from None
        secrets = []
        for raw in raw_items:
            vault = getattr(raw, "vault_id", None)
            if vault is not None and vault != self.vault_id:
                continue
            state = str(getattr(raw, "lifecycle_state", "") or "").upper()
            if "DELET" in state or state == "FAILED":
                continue
            info = _secret_info(raw)
            # ListSecrets returns SecretSummary without current_version_number; GetSecret
            # supplies it (and the full description) for the console list.
            if info.id and info.current_version_number is None:
                try:
                    full = self._vaults.get_secret(info.id).data
                except Exception:  # noqa: BLE001 - list still works without enrichment
                    full = None
                if full is not None:
                    enriched = _secret_info(full)
                    info = enriched if enriched.name else SecretInfo(
                        info.id, info.name, enriched.description or info.description,
                        enriched.lifecycle_state or info.lifecycle_state,
                        enriched.current_version_number, enriched.time_created or info.time_created,
                        enriched.time_updated or info.time_updated,
                    )
            secrets.append(info)
        return sorted(secrets, key=lambda item: item.name)

    def get_secret(self, name: str) -> Optional[SecretInfo]:
        try:
            # Do not filter by lifecycle_state here: a just-created secret is briefly
            # CREATING and must still open in the console immediately after create.
            raw_items = self._list_all(
                self._vaults.list_secrets,
                self.compartment_id,
                vault_id=self.vault_id,
                name=name,
            )
        except Exception as exc:  # noqa: BLE001
            raise self._wrap(exc) from None
        candidates = []
        for raw in raw_items:
            if getattr(raw, "secret_name", None) != name:
                continue
            vault = getattr(raw, "vault_id", None)
            if vault is not None and vault != self.vault_id:
                continue
            state = str(getattr(raw, "lifecycle_state", "") or "").upper()
            if "DELET" in state or state == "FAILED":
                continue
            candidates.append(raw)
        if not candidates:
            return None
        raw = next(
            (
                item
                for item in candidates
                if str(getattr(item, "lifecycle_state", "") or "").upper() == "ACTIVE"
            ),
            candidates[0],
        )
        summary = _secret_info(raw)
        try:
            full = self._vaults.get_secret(summary.id).data
        except Exception as exc:  # noqa: BLE001
            raise self._wrap(exc) from None
        if full is not None:
            enriched = _secret_info(full)
            if enriched.name:
                return enriched
            return SecretInfo(
                summary.id, summary.name, enriched.description or summary.description,
                enriched.lifecycle_state or summary.lifecycle_state,
                enriched.current_version_number, enriched.time_created or summary.time_created,
                enriched.time_updated or summary.time_updated,
            )
        return summary

    def list_versions(self, secret_id: str) -> List[VersionInfo]:
        try:
            raw_items = self._list_all(
                self._vaults.list_secret_versions,
                secret_id,
                sort_by="VERSION_NUMBER",
                sort_order="DESC",
            )
        except Exception as exc:  # noqa: BLE001
            raise self._wrap(exc) from None
        versions = [
            _version_info(raw)
            for raw in raw_items
            if getattr(raw, "time_of_deletion", None) is None
        ]
        return sorted(versions, key=lambda item: item.version_number, reverse=True)

    def create_secret(self, name: str, description: str, data: bytes) -> SecretInfo:
        encoded = base64.b64encode(data).decode("ascii")
        try:
            details = self._models.CreateSecretDetails(
                compartment_id=self.compartment_id,
                vault_id=self.vault_id,
                key_id=self.key_id,
                secret_name=name,
                description=description or "",
                secret_content=self._models.Base64SecretContentDetails(content=encoded),
            )
            response = self._vaults.create_secret(details)
        except Exception as exc:  # noqa: BLE001
            raise self._wrap(exc) from None
        raw = getattr(response, "data", None)
        if raw is None:
            return SecretInfo("", name, description or "", "CREATING", 1)
        info = _secret_info(raw)
        if not info.name:
            info = SecretInfo(info.id, name, description or "", info.lifecycle_state, info.current_version_number, info.time_created, info.time_updated)
        return info

    def delete_secret(self, secret_id: str) -> None:
        """Schedule secret deletion (2-day retention); retry briefly while CREATING."""
        last_error: Optional[VaultError] = None
        for attempt in range(31):
            try:
                details = self._models.ScheduleSecretDeletionDetails(
                    time_of_deletion=datetime.now(timezone.utc) + timedelta(days=2)
                )
                self._vaults.schedule_secret_deletion(secret_id, details)
                return
            except Exception as exc:  # noqa: BLE001
                wrapped = self._wrap(exc)
                last_error = wrapped
                # a just-created secret is briefly CREATING; OCI rejects deletion until ACTIVE
                if wrapped.status == 409 and wrapped.code == "IncorrectState" and attempt < 30:
                    time.sleep(1)
                    continue
                raise wrapped from None
        raise last_error or VaultError(None, "DeleteFailed")

    def add_version(self, secret_id: str, data: bytes) -> int:
        encoded = base64.b64encode(data).decode("ascii")
        try:
            details = self._models.UpdateSecretDetails(
                secret_content=self._models.Base64SecretContentDetails(content=encoded)
            )
            response = self._vaults.update_secret(secret_id, details)
        except Exception as exc:  # noqa: BLE001
            raise self._wrap(exc) from None
        raw = getattr(response, "data", None)
        version = getattr(raw, "current_version_number", None)
        if version is None:
            try:
                version = getattr(self._vaults.get_secret(secret_id).data, "current_version_number", 0)
            except Exception:  # noqa: BLE001
                version = 0
        return int(version or 0)

    def get_value(self, secret_id: str, version: Optional[int] = None) -> Tuple[bytes, int]:
        try:
            if version is None:
                response = self._secrets.get_secret_bundle(secret_id)
            else:
                response = self._secrets.get_secret_bundle(secret_id, version_number=version)
        except Exception as exc:  # noqa: BLE001
            raise self._wrap(exc) from None
        bundle = getattr(response, "data", None)
        try:
            content = bundle.secret_bundle_content.content
            raw = base64.b64decode(content, validate=True)
            number = int(getattr(bundle, "version_number", 0) or 0)
            return raw, number
        except (AttributeError, TypeError, ValueError, binascii.Error):
            raise VaultError(None, "MalformedSecretBundle") from None

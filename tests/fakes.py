"""Shared test fakes: in-memory vault and Kubernetes, plus config helpers."""

from __future__ import annotations

import base64
import tempfile
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from oci_secrets.config import Config, load_config
from oci_secrets.oidc import OidcError
from oci_secrets.k8s import MANAGED_LABEL, MANAGED_VALUE, KubeConflict, KubeError
from oci_secrets.vault import SecretInfo, VersionInfo, VaultClient, VaultError


class FakeVault(VaultClient):
    def __init__(self) -> None:
        self.items: Dict[str, dict] = {}
        self._next_id = 0
        self.fail: Optional[Exception] = None

    def _check(self) -> None:
        if self.fail is not None:
            raise self.fail

    def _info(self, name: str) -> SecretInfo:
        item = self.items[name]
        return SecretInfo(
            id=item["id"],
            name=name,
            description=item["description"],
            lifecycle_state="ACTIVE",
            current_version_number=max(item["versions"]) if item["versions"] else None,
            time_created="2026-12-25T00:00:00Z",
        )

    def list_secrets(self) -> List[SecretInfo]:
        self._check()
        return sorted((self._info(name) for name in self.items), key=lambda item: item.name)

    def get_secret(self, name: str) -> Optional[SecretInfo]:
        self._check()
        return self._info(name) if name in self.items else None

    def list_versions(self, secret_id: str) -> List[VersionInfo]:
        self._check()
        for name, item in self.items.items():
            if item["id"] == secret_id:
                numbers = sorted(item["versions"], reverse=True)
                latest = numbers[0] if numbers else None
                return [
                    VersionInfo(
                        version_number=number,
                        stages=("LATEST", "CURRENT") if number == latest else ("PREVIOUS",),
                        time_created=f"2026-12-25T00:00:{number:02d}Z",
                    )
                    for number in numbers
                ]
        raise VaultError(404, "NotFound")

    def create_secret(self, name: str, description: str, data: bytes) -> SecretInfo:
        self._check()
        if name in self.items:
            raise VaultError(409, "Conflict")
        self._next_id += 1
        self.items[name] = {
            "id": f"ocid1.vaultsecret.test.{self._next_id}",
            "description": description,
            "versions": {1: data},
        }
        return self._info(name)

    def add_version(self, secret_id: str, data: bytes) -> int:
        self._check()
        for name, item in self.items.items():
            if item["id"] == secret_id:
                number = max(item["versions"]) + 1
                item["versions"][number] = data
                return number
        raise VaultError(404, "NotFound")

    def delete_secret(self, secret_id: str) -> None:
        self._check()
        for name, item in list(self.items.items()):
            if item["id"] == secret_id:
                del self.items[name]
                return
        raise VaultError(404, "NotFound")

    def get_value(self, secret_id: str, version: Optional[int] = None) -> Tuple[bytes, int]:
        self._check()
        for item in self.items.values():
            if item["id"] == secret_id:
                if not item["versions"]:
                    raise VaultError(404, "NoCurrentVersion")
                number = max(item["versions"]) if version is None else version
                if number not in item["versions"]:
                    raise VaultError(404, "VersionNotFound")
                return item["versions"][number], number
        raise VaultError(404, "NotFound")


class RecordingKube:
    def __init__(self) -> None:
        self.secrets: Dict[Tuple[str, str], dict] = {}
        self.calls: List[Tuple[str, str, str]] = []
        self.fail: Optional[Exception] = None
        self.fail_targets = set()

    def preload_unmanaged(self, namespace: str, name: str, key: str, data: bytes) -> None:
        self.secrets[(namespace, name)] = {
            "data": {key: data},
            "labels": {},
            "annotations": {},
        }

    def delete_secret(self, namespace, name) -> bool:
        if self.fail is not None:
            raise self.fail
        key = (namespace, name)
        existing = self.secrets.get(key)
        if existing is None:
            return False
        if existing["labels"].get(MANAGED_LABEL) != MANAGED_VALUE:
            raise KubeConflict("UnmanagedSecret")
        del self.secrets[key]
        self.calls.append(("delete", namespace, name))
        return True

    def upsert_secret(self, namespace, name, data, labels, annotations) -> None:
        self.calls.append(("upsert", namespace, name))
        if namespace + "/" + name in self.fail_targets:
            raise KubeError(500, "InjectedFailure")
        if self.fail is not None:
            raise self.fail
        key = (namespace, name)
        existing = self.secrets.get(key)
        if existing is not None and existing["labels"].get(MANAGED_LABEL) != MANAGED_VALUE:
            raise KubeConflict("UnmanagedSecret")
        if existing is None:
            self.secrets[key] = {
                "data": dict(data),
                "labels": dict(labels),
                "annotations": dict(annotations),
            }
        else:
            existing["data"].update(data)
            existing["labels"].update(labels)
            existing["annotations"].update(annotations)


ALLOWED_USER = "pr-fra-usr-dionis"


class FakeOidc:
    """Fake OIDC interaction: records params and returns configurable claims."""

    def __init__(self, claims=None, start_error=None, exchange_error=None):
        self.claims = claims or {
            "sub": "ocid1.user.test.sub",
            "email": "javi@legido.com",
            "user_name": ALLOWED_USER,
            "preferred_username": ALLOWED_USER,
            "nonce": "",
        }
        self.start_error = start_error
        self.exchange_error = exchange_error
        self.last_state = None
        self.last_nonce = None
        self.last_challenge = None
        self.last_code = None
        self.last_verifier = None

    def authorization_url(self, state, nonce, code_challenge):
        if self.start_error:
            raise self.start_error
        self.last_state = state
        self.last_nonce = nonce
        self.last_challenge = code_challenge
        return (
            "https://idcs.example.test/oauth2/v1/authorize?"
            f"state={state}&nonce={nonce}&code_challenge={code_challenge}"
        )

    def exchange_code(self, code, code_verifier, nonce):
        if self.exchange_error:
            raise self.exchange_error
        self.last_code = code
        self.last_verifier = code_verifier
        claims = dict(self.claims)
        claims["nonce"] = nonce
        if code != "good-code":
            raise OidcError("TokenExchangeFailed")
        return claims


def base_env(tmpdir: Path) -> Dict[str, str]:
    key_file = tmpdir / "oci_key.pem"
    key_file.write_text("-----BEGIN PRIVATE KEY-----\ntest-only\n-----END PRIVATE KEY-----\n")
    return {
        "SESSION_SECRET": "s" * 48,
        "SESSION_TTL_SECONDS": "43200",
        "COOKIE_SECURE": "false",
        "BIND_ADDRESS": "127.0.0.1",
        "OIDC_ISSUER": "https://idcs.example.test",
        "OIDC_CLIENT_ID": "secrets-test-client",
        "OIDC_REDIRECT_URI": "https://secrets.private.emfa.si/auth/callback",
        "OIDC_ALLOWED_USERS": f"{ALLOWED_USER},javi@legido.com",
        "PORT": "8080",
        "MAX_UPLOAD_BYTES": "4096",
        "SECRET_NAME_PATTERN": r"^[A-Za-z0-9][A-Za-z0-9._-]{0,199}$",
        "OCI_REGION": "eu-frankfurt-1",
        "OCI_TENANCY_OCID": "ocid1.tenancy.test",
        "OCI_USER_OCID": "ocid1.user.test",
        "OCI_FINGERPRINT": "aa:bb:cc",
        "OCI_KEY_FILE": str(key_file),
        "OCI_VAULT_OCID": "ocid1.vault.test",
        "OCI_COMPARTMENT_OCID": "ocid1.compartment.test",
        "OCI_KEY_OCID": "ocid1.key.test",
        "K8S_SYNC_INTERVAL_SECONDS": "300",
        "K8S_API_URL": "http://127.0.0.1:1",
        "K8S_TOKEN_FILE": str(tmpdir / "token"),
    }


def make_config(tmpdir: Path, **overrides: str) -> Config:
    env = base_env(tmpdir)
    env.update(overrides)
    return load_config(env)


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")

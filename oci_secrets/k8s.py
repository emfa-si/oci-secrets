"""Minimal in-cluster Kubernetes client: read and upsert one Secret.

Uses only the standard library against the mounted ServiceAccount token and CA.
It refuses to overwrite or delete a Secret that it did not create, identified
by the label `emfa.si/managed-by: secrets`.
"""

from __future__ import annotations

import base64
import json
import os
import ssl
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, Optional, Tuple

MANAGED_LABEL = "emfa.si/managed-by"
MANAGED_VALUE = "secrets"
SOURCE_ANNOTATION = "emfa.si/vault-secret"
ROTATED_ANNOTATION = "emfa.si/rotated-at"


class KubeError(Exception):
    def __init__(self, status: Optional[int], code: str) -> None:
        self.status = status
        self.code = code
        label = f"HTTP {status} " if status is not None else ""
        super().__init__(f"Kubernetes API error: {label}{code}")


class KubeConflict(KubeError):
    def __init__(self, message: str = "UnmanagedSecret") -> None:
        super().__init__(409, message)


class KubeClient:
    def __init__(
        self,
        *,
        api_url: str,
        token_file: str,
        ca_file: str,
        timeout_seconds: int = 10,
    ) -> None:
        self.api_url = api_url.rstrip("/")
        self.token_file = token_file
        self.ca_file = ca_file
        self.timeout_seconds = timeout_seconds

    def _token(self) -> str:
        try:
            with open(self.token_file, "r", encoding="utf-8") as handle:
                token = handle.read().strip()
        except OSError:
            raise KubeError(None, "TokenUnavailable") from None
        if not token:
            raise KubeError(None, "TokenUnavailable")
        return token

    def _context(self) -> Optional[ssl.SSLContext]:
        if not self.api_url.startswith("https://"):
            return None
        if os.path.isfile(self.ca_file):
            return ssl.create_default_context(cafile=self.ca_file)
        return ssl.create_default_context()

    def _request(
        self, method: str, path: str, payload: Optional[Dict[str, Any]] = None
    ) -> Tuple[int, Optional[Dict[str, Any]]]:
        body = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers = {
            "Authorization": f"Bearer {self._token()}",
            "Accept": "application/json",
        }
        if body is not None:
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(
            self.api_url + path, data=body, method=method, headers=headers
        )
        try:
            with urllib.request.urlopen(
                request, timeout=self.timeout_seconds, context=self._context()
            ) as response:
                raw = response.read()
                parsed = json.loads(raw.decode("utf-8")) if raw else None
                return response.status, parsed
        except urllib.error.HTTPError as exc:
            raw = exc.read()
            parsed = None
            try:
                parsed = json.loads(raw.decode("utf-8")) if raw else None
            except (ValueError, UnicodeDecodeError):
                parsed = None
            return exc.code, parsed
        except urllib.error.URLError:
            raise KubeError(None, "ApiUnreachable") from None
        except TimeoutError:
            raise KubeError(None, "ApiTimeout") from None

    def _error_code(self, status: int, parsed: Optional[Dict[str, Any]]) -> str:
        if isinstance(parsed, dict):
            reason = parsed.get("reason")
            if isinstance(reason, str) and reason:
                return reason[:64]
        return f"Status{status}"

    def get_secret(self, namespace: str, name: str) -> Optional[Dict[str, Any]]:
        path = "/api/v1/namespaces/%s/secrets/%s" % (
            urllib.parse.quote(namespace, safe=""),
            urllib.parse.quote(name, safe=""),
        )
        status, parsed = self._request("GET", path)
        if status == 200:
            return parsed
        if status == 404:
            return None
        raise KubeError(status, self._error_code(status, parsed))

    def create_secret(
        self,
        namespace: str,
        name: str,
        data: Dict[str, bytes],
        labels: Dict[str, str],
        annotations: Dict[str, str],
    ) -> None:
        payload = {
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": {
                "name": name,
                "namespace": namespace,
                "labels": labels,
                "annotations": annotations,
            },
            "type": "Opaque",
            "data": {key: base64.b64encode(value).decode("ascii") for key, value in data.items()},
        }
        path = "/api/v1/namespaces/%s/secrets" % urllib.parse.quote(namespace, safe="")
        status, parsed = self._request("POST", path, payload)
        if status not in (200, 201):
            if status == 409:
                raise KubeConflict("AlreadyExists")
            raise KubeError(status, self._error_code(status, parsed))

    def update_secret(
        self,
        namespace: str,
        name: str,
        data: Dict[str, bytes],
        labels: Dict[str, str],
        annotations: Dict[str, str],
    ) -> None:
        existing = self.get_secret(namespace, name)
        if existing is None:
            raise KubeError(404, "NotFound")
        metadata = existing.get("metadata") or {}
        existing_labels = metadata.get("labels") or {}
        if existing_labels.get(MANAGED_LABEL) != MANAGED_VALUE:
            raise KubeConflict("UnmanagedSecret")
        merged_labels = dict(existing_labels)
        merged_labels.update(labels)
        merged_annotations = dict(metadata.get("annotations") or {})
        merged_annotations.update(annotations)
        merged_data = dict(existing.get("data") or {})
        merged_data.update(
            {key: base64.b64encode(value).decode("ascii") for key, value in data.items()}
        )
        payload = {
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": {
                "name": name,
                "namespace": namespace,
                "resourceVersion": metadata.get("resourceVersion"),
                "labels": merged_labels,
                "annotations": merged_annotations,
            },
            "type": existing.get("type") or "Opaque",
            "data": merged_data,
        }
        path = "/api/v1/namespaces/%s/secrets/%s" % (
            urllib.parse.quote(namespace, safe=""),
            urllib.parse.quote(name, safe=""),
        )
        status, parsed = self._request("PUT", path, payload)
        if status not in (200, 201):
            if status == 409:
                raise KubeConflict("ResourceVersionConflict")
            raise KubeError(status, self._error_code(status, parsed))

    def delete_secret(self, namespace: str, name: str) -> bool:
        existing = self.get_secret(namespace, name)
        if existing is None:
            return False
        metadata = existing.get("metadata") or {}
        labels = metadata.get("labels") or {}
        if labels.get(MANAGED_LABEL) != MANAGED_VALUE:
            raise KubeConflict("UnmanagedSecret")
        path = "/api/v1/namespaces/%s/secrets/%s" % (
            urllib.parse.quote(namespace, safe=""),
            urllib.parse.quote(name, safe=""),
        )
        status, parsed = self._request("DELETE", path)
        if status in (200, 202):
            return True
        if status == 404:
            return False
        if status == 409:
            raise KubeConflict("ResourceVersionConflict")
        raise KubeError(status, self._error_code(status, parsed))

    def upsert_secret(
        self,
        namespace: str,
        name: str,
        data: Dict[str, bytes],
        labels: Dict[str, str],
        annotations: Dict[str, str],
    ) -> None:
        """Create or update a managed Secret; retry once on a 409 race."""
        for attempt in range(2):
            existing = self.get_secret(namespace, name)
            try:
                if existing is None:
                    self.create_secret(namespace, name, data, labels, annotations)
                else:
                    self.update_secret(namespace, name, data, labels, annotations)
                return
            except KubeConflict as exc:
                if exc.code == "UnmanagedSecret":
                    raise
                if exc.code == "AlreadyExists" and attempt == 0:
                    continue
                if exc.code == "ResourceVersionConflict" and attempt == 0:
                    continue
                raise

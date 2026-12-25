"""Environment configuration for the OCI secrets console.

Every setting is validated before the server binds. Error messages name the
variable, never its value, so a malformed secret cannot leak into logs.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from typing import Dict, List, Mapping, Optional

DEFAULT_NAME_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9._-]{0,199}$"
DNS_LABEL = re.compile(r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$")
SECRET_KEY = re.compile(r"^[A-Za-z0-9._-]+$")


class ConfigError(Exception):
    """A required setting is missing or malformed."""


@dataclass(frozen=True)
class SyncTarget:
    secret: str
    namespace: str
    name: str
    key: str = "value"
    labels: Dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class Config:
    session_secret: str
    session_ttl_seconds: int
    cookie_secure: bool
    bind_address: str
    port: int
    max_upload_bytes: int
    secret_name_pattern: str
    allowed_secret_prefix: str

    oidc_issuer: str
    oidc_client_id: str
    oidc_redirect_uri: str
    oidc_allowed_users: List[str]
    oidc_client_secret: Optional[str]
    oidc_scopes: str
    oidc_authorization_url: Optional[str]
    oidc_token_url: Optional[str]
    oidc_jwks_url: Optional[str]
    oidc_discovery_url: Optional[str]
    oidc_token_auth_method: str
    oidc_algorithms: str
    oidc_prompt: str
    oidc_max_age: Optional[int]

    oci_region: str
    oci_tenancy_ocid: str
    oci_user_ocid: str
    oci_fingerprint: str
    oci_key_file: str
    oci_vault_ocid: str
    oci_compartment_ocid: str
    oci_key_ocid: str

    k8s_mirror_namespace: Optional[str]
    k8s_sync_targets: List[SyncTarget]
    k8s_sync_interval_seconds: int
    k8s_api_url: str
    k8s_token_file: str
    k8s_ca_file: str
    k8s_timeout_seconds: int

    def name_allowed(self, name: str) -> bool:
        if not re.match(self.secret_name_pattern, name):
            return False
        if self.allowed_secret_prefix and not name.startswith(self.allowed_secret_prefix):
            return False
        return True

    def value_allowed(self, data: bytes) -> bool:
        return 0 < len(data) <= self.max_upload_bytes


def _required(env: Mapping[str, str], key: str) -> str:
    value = env.get(key, "").strip()
    if not value:
        raise ConfigError(f"{key} is required")
    return value


def _positive_int(env: Mapping[str, str], key: str, default: int, minimum: int = 1) -> int:
    raw = env.get(key)
    if raw is None or raw.strip() == "":
        return default
    try:
        value = int(raw)
    except ValueError:
        raise ConfigError(f"{key} must be an integer") from None
    if value < minimum:
        raise ConfigError(f"{key} must be >= {minimum}")
    return value


def _bool(env: Mapping[str, str], key: str, default: bool) -> bool:
    raw = env.get(key)
    if raw is None or raw.strip() == "":
        return default
    value = raw.strip().lower()
    if value in ("1", "true", "yes", "on"):
        return True
    if value in ("0", "false", "no", "off"):
        return False
    raise ConfigError(f"{key} must be true or false")


def parse_targets(raw: str) -> List[SyncTarget]:
    if not raw.strip():
        return []
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        raise ConfigError("K8S_SYNC_TARGETS must be valid JSON") from None
    if not isinstance(parsed, list):
        raise ConfigError("K8S_SYNC_TARGETS must be a JSON list")
    targets: List[SyncTarget] = []
    seen = set()
    for item in parsed:
        if not isinstance(item, dict):
            raise ConfigError("each K8S_SYNC_TARGETS item must be an object")
        for required in ("secret", "namespace", "name"):
            if not isinstance(item.get(required), str) or not item[required].strip():
                raise ConfigError(f"K8S_SYNC_TARGETS item needs a non-empty '{required}'")
        secret_name = item["secret"].strip()
        namespace = item["namespace"].strip()
        name = item["name"].strip()
        key = str(item.get("key", "value")).strip() or "value"
        if not DNS_LABEL.match(namespace):
            raise ConfigError("K8S_SYNC_TARGETS namespace must be a DNS-1123 label")
        if not DNS_LABEL.match(name) and not re.match(r"^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$", name):
            raise ConfigError("K8S_SYNC_TARGETS name must be a valid Secret name")
        if not SECRET_KEY.match(key):
            raise ConfigError("K8S_SYNC_TARGETS key is invalid")
        labels_raw = item.get("labels", {})
        if labels_raw is None:
            labels_raw = {}
        if not isinstance(labels_raw, dict) or not all(
            isinstance(k, str) and isinstance(v, str) for k, v in labels_raw.items()
        ):
            raise ConfigError("K8S_SYNC_TARGETS labels must be a string map")
        marker = (namespace, name)
        if marker in seen:
            raise ConfigError("K8S_SYNC_TARGETS declares the same namespace/name twice")
        seen.add(marker)
        targets.append(
            SyncTarget(
                secret=secret_name,
                namespace=namespace,
                name=name,
                key=key,
                labels=dict(labels_raw),
            )
        )
    return targets


def load_config(env: Optional[Mapping[str, str]] = None) -> Config:
    env = os.environ if env is None else env

    session_secret = _required(env, "SESSION_SECRET")
    if len(session_secret) < 32:
        raise ConfigError("SESSION_SECRET must be at least 32 characters")

    oidc_allowed_raw = _required(env, "OIDC_ALLOWED_USERS")
    oidc_allowed_users = [item.strip() for item in oidc_allowed_raw.split(",") if item.strip()]
    if not oidc_allowed_users:
        raise ConfigError("OIDC_ALLOWED_USERS must list at least one Oracle user")
    oidc_token_auth_method = env.get("OIDC_TOKEN_AUTH_METHOD", "auto").strip().lower() or "auto"
    if oidc_token_auth_method not in ("auto", "basic", "post", "none"):
        raise ConfigError("OIDC_TOKEN_AUTH_METHOD must be auto, basic, post or none")
    oidc_algorithms = env.get("OIDC_ALGORITHMS", "RS256").strip() or "RS256"
    for algorithm in (item.strip() for item in oidc_algorithms.split(",")):
        if algorithm not in ("RS256", "RS384", "RS512", "ES256", "ES384", "ES512"):
            raise ConfigError("OIDC_ALGORITHMS lists an unsupported signing algorithm")
    oidc_prompt = env.get("OIDC_PROMPT", "login").strip()
    allowed_prompt = {"", "none", "login", "consent", "select_account"}
    for item in oidc_prompt.split():
        if item not in allowed_prompt or item == "":
            raise ConfigError("OIDC_PROMPT must be login, none, consent, select_account or empty")
    oidc_max_age_raw = env.get("OIDC_MAX_AGE", "").strip()
    oidc_max_age = None
    if oidc_max_age_raw:
        try:
            oidc_max_age = int(oidc_max_age_raw)
        except ValueError:
            raise ConfigError("OIDC_MAX_AGE must be an integer") from None
        if oidc_max_age < 0:
            raise ConfigError("OIDC_MAX_AGE must be >= 0")

    pattern = env.get("SECRET_NAME_PATTERN", DEFAULT_NAME_PATTERN).strip() or DEFAULT_NAME_PATTERN
    try:
        re.compile(pattern)
    except re.error:
        raise ConfigError("SECRET_NAME_PATTERN is not a valid regular expression") from None

    oci_key_file = _required(env, "OCI_KEY_FILE")
    if not os.path.isfile(oci_key_file) or not os.access(oci_key_file, os.R_OK):
        raise ConfigError("OCI_KEY_FILE is not a readable file")

    mirror_namespace_raw = env.get("K8S_MIRROR_NAMESPACE", "").strip()
    mirror_namespace = mirror_namespace_raw or None
    if mirror_namespace and not DNS_LABEL.match(mirror_namespace):
        raise ConfigError("K8S_MIRROR_NAMESPACE must be a DNS-1123 label")

    targets = parse_targets(env.get("K8S_SYNC_TARGETS", ""))

    api_url = env.get("K8S_API_URL", "").strip()
    if not api_url:
        host = env.get("KUBERNETES_SERVICE_HOST", "").strip()
        port = env.get("KUBERNETES_SERVICE_PORT", "").strip()
        api_url = f"https://{host}:{port}" if host and port else "https://kubernetes.default.svc"

    return Config(
        session_secret=session_secret,
        session_ttl_seconds=_positive_int(env, "SESSION_TTL_SECONDS", 43200, minimum=60),
        cookie_secure=_bool(env, "COOKIE_SECURE", True),
        bind_address=env.get("BIND_ADDRESS", "0.0.0.0").strip() or "0.0.0.0",
        port=_positive_int(env, "PORT", 8080, minimum=1),
        max_upload_bytes=_positive_int(env, "MAX_UPLOAD_BYTES", 1048576, minimum=1),
        secret_name_pattern=pattern,
        allowed_secret_prefix=env.get("ALLOWED_SECRET_PREFIX", "").strip(),
        oidc_issuer=_required(env, "OIDC_ISSUER"),
        oidc_client_id=_required(env, "OIDC_CLIENT_ID"),
        oidc_redirect_uri=_required(env, "OIDC_REDIRECT_URI"),
        oidc_allowed_users=oidc_allowed_users,
        oidc_client_secret=env.get("OIDC_CLIENT_SECRET", "").strip() or None,
        oidc_scopes=env.get("OIDC_SCOPES", "openid profile email").strip() or "openid profile email",
        oidc_authorization_url=env.get("OIDC_AUTHORIZATION_URL", "").strip() or None,
        oidc_token_url=env.get("OIDC_TOKEN_URL", "").strip() or None,
        oidc_jwks_url=env.get("OIDC_JWKS_URL", "").strip() or None,
        oidc_discovery_url=env.get("OIDC_DISCOVERY_URL", "").strip() or None,
        oidc_token_auth_method=oidc_token_auth_method,
        oidc_algorithms=oidc_algorithms,
        oidc_prompt=oidc_prompt,
        oidc_max_age=oidc_max_age,
        oci_region=env.get("OCI_REGION", "eu-frankfurt-1").strip() or "eu-frankfurt-1",
        oci_tenancy_ocid=_required(env, "OCI_TENANCY_OCID"),
        oci_user_ocid=_required(env, "OCI_USER_OCID"),
        oci_fingerprint=_required(env, "OCI_FINGERPRINT"),
        oci_key_file=oci_key_file,
        oci_vault_ocid=_required(env, "OCI_VAULT_OCID"),
        oci_compartment_ocid=_required(env, "OCI_COMPARTMENT_OCID"),
        oci_key_ocid=_required(env, "OCI_KEY_OCID"),
        k8s_mirror_namespace=mirror_namespace,
        k8s_sync_targets=targets,
        k8s_sync_interval_seconds=_positive_int(env, "K8S_SYNC_INTERVAL_SECONDS", 300, minimum=30),
        k8s_api_url=api_url.rstrip("/"),
        k8s_token_file=env.get(
            "K8S_TOKEN_FILE", "/var/run/secrets/kubernetes.io/serviceaccount/token"
        ).strip(),
        k8s_ca_file=env.get(
            "K8S_CA_FILE", "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
        ).strip(),
        k8s_timeout_seconds=_positive_int(env, "K8S_TIMEOUT_SECONDS", 10, minimum=1),
    )

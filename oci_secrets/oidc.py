"""Oracle Identity Domain OIDC authorization-code flow with PKCE.

The application keeps no user database and no password hashes. It redirects
the browser to the Oracle Identity Provider, exchanges the authorization code
server-side (PKCE, optional client secret), validates the ID token signature
against the provider JWKS, then issues only a signed session cookie.
"""

from __future__ import annotations

import base64
import hmac
import json
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional

DEFAULT_SCOPES = "openid profile email"
DEFAULT_ALGORITHMS = "RS256"
IDENTITY_CLAIMS = ("email", "preferred_username", "user_name", "upn", "sub")


class OidcError(Exception):
    def __init__(
        self,
        code: str,
        *,
        status: Optional[int] = None,
        provider_error: Optional[str] = None,
    ) -> None:
        self.code = code
        self.status = status
        safe = ""
        if isinstance(provider_error, str):
            safe = "".join(ch for ch in provider_error if ch.isalnum() or ch in "._-")[:64]
        self.provider_error = safe or None
        detail = code + (f":{self.provider_error}" if self.provider_error else "")
        super().__init__(f"OIDC error: {detail}")

    def safe_detail(self) -> str:
        return self.code + (f":{self.provider_error}" if self.provider_error else "")


class OidcIdentityNotAllowed(OidcError):
    pass


def identity_from_claims(claims: Dict[str, Any], allowed_users: List[str]) -> str:
    """Return a display identity only if a claim matches the configured allowlist."""
    allowed = {item.strip().casefold() for item in allowed_users if item.strip()}
    if not allowed:
        raise OidcIdentityNotAllowed("EmptyAllowlist")
    display: Optional[str] = None
    for key in ("email", "preferred_username", "user_name", "upn", "sub"):
        value = claims.get(key)
        if not isinstance(value, str) or not value.strip():
            continue
        if display is None:
            display = value
        if value.strip().casefold() in allowed:
            return display or value.strip()
    raise OidcIdentityNotAllowed("IdentityNotAllowed")


class OidcClient:
    def __init__(
        self,
        *,
        issuer: str,
        client_id: str,
        redirect_uri: str,
        client_secret: Optional[str] = None,
        scopes: str = DEFAULT_SCOPES,
        authorization_url: Optional[str] = None,
        token_url: Optional[str] = None,
        jwks_url: Optional[str] = None,
        discovery_url: Optional[str] = None,
        token_auth_method: str = "auto",
        algorithms: str = DEFAULT_ALGORITHMS,
        prompt: str = "login",
        max_age: Optional[int] = None,
        timeout_seconds: int = 10,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> None:
        self.issuer = issuer.rstrip("/")
        self.client_id = client_id
        self.redirect_uri = redirect_uri
        self.client_secret = client_secret or None
        self.scopes = scopes
        self._authorization_url = authorization_url or None
        self._token_url = token_url or None
        self._jwks_url = jwks_url or None
        self._discovery_url = discovery_url or f"{self.issuer}/.well-known/openid-configuration"
        self._token_auth_method = token_auth_method or "auto"
        self._algorithms = [item.strip() for item in algorithms.split(",") if item.strip()]
        self._prompt = prompt or ""
        self._max_age = max_age
        if not self._algorithms:
            self._algorithms = [DEFAULT_ALGORITHMS]
        self._timeout = timeout_seconds
        self._metadata_lock = threading.Lock()
        self._metadata_cache: Optional[Dict[str, str]] = (
            dict(metadata) if metadata is not None else None
        )
        self._jwks_lock = threading.Lock()
        self._jwks_cache: Optional[Dict[str, Any]] = None
        self._jwks_fetched_at = 0.0

    @classmethod
    def from_config(cls, cfg: Any) -> "OidcClient":
        return cls(
            issuer=cfg.oidc_issuer,
            client_id=cfg.oidc_client_id,
            redirect_uri=cfg.oidc_redirect_uri,
            client_secret=cfg.oidc_client_secret,
            scopes=cfg.oidc_scopes,
            authorization_url=cfg.oidc_authorization_url,
            token_url=cfg.oidc_token_url,
            jwks_url=cfg.oidc_jwks_url,
            discovery_url=cfg.oidc_discovery_url,
            token_auth_method=cfg.oidc_token_auth_method,
            algorithms=cfg.oidc_algorithms,
            prompt=cfg.oidc_prompt,
            max_age=cfg.oidc_max_age,
        )

    # ---------- HTTP helpers ----------

    def _fetch_json(self, url: str, *, timeout: Optional[int] = None) -> Any:
        request = urllib.request.Request(
            url, headers={"Accept": "application/json", "User-Agent": "secrets"}
        )
        try:
            with urllib.request.urlopen(request, timeout=timeout or self._timeout) as response:
                raw = response.read(1024 * 1024 + 1)
        except (urllib.error.URLError, TimeoutError, OSError):
            raise OidcError("ProviderUnreachable") from None
        if len(raw) > 1024 * 1024:
            raise OidcError("ProviderResponseTooLarge")
        try:
            return json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            raise OidcError("ProviderBadResponse") from None

    def _post_form(self, url: str, form: Dict[str, str], headers: Dict[str, str]) -> Any:
        body = urllib.parse.urlencode(form).encode("utf-8")
        request = urllib.request.Request(
            url,
            data=body,
            method="POST",
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Accept": "application/json",
                "User-Agent": "secrets",
                **headers,
            },
        )
        try:
            with urllib.request.urlopen(request, timeout=self._timeout) as response:
                raw = response.read(1024 * 1024 + 1)
        except urllib.error.HTTPError as exc:
            provider_error = None
            try:
                parsed = json.loads(exc.read(8192).decode("utf-8"))
                if isinstance(parsed, dict) and isinstance(parsed.get("error"), str):
                    provider_error = parsed["error"]
            except Exception:  # noqa: BLE001 - optional diagnostic only
                provider_error = None
            raise OidcError(
                "TokenExchangeFailed", status=exc.code, provider_error=provider_error
            ) from None
        except (urllib.error.URLError, TimeoutError, OSError):
            raise OidcError("ProviderUnreachable") from None
        if len(raw) > 1024 * 1024:
            raise OidcError("ProviderResponseTooLarge")
        try:
            return json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            raise OidcError("ProviderBadResponse") from None

    # ---------- metadata / JWKS ----------

    def _metadata(self) -> Dict[str, str]:
        with self._metadata_lock:
            if self._metadata_cache is not None:
                return self._metadata_cache
            discovered: Dict[str, Any] = {}
            if not (self._authorization_url and self._token_url and self._jwks_url):
                try:
                    fetched = self._fetch_json(self._discovery_url, timeout=min(self._timeout, 5))
                    if isinstance(fetched, dict):
                        discovered = fetched
                except OidcError:
                    discovered = {}
            auth = (
                self._authorization_url
                or _string(discovered.get("authorization_endpoint"))
                or f"{self.issuer}/oauth2/v1/authorize"
            )
            token = (
                self._token_url
                or _string(discovered.get("token_endpoint"))
                or f"{self.issuer}/oauth2/v1/token"
            )
            jwks = (
                self._jwks_url
                or _string(discovered.get("jwks_uri"))
                or f"{self.issuer}/admin/v1/SigningCert/jwk"
            )
            issuer = _string(discovered.get("issuer")) or self.issuer
            metadata = {
                "authorization_endpoint": auth,
                "token_endpoint": token,
                "jwks_uri": jwks,
                "issuer": issuer,
            }
            self._metadata_cache = metadata
            return metadata

    def _get_jwks(self, force_refresh: bool = False) -> Dict[str, Any]:
        now = time.time()
        with self._jwks_lock:
            if (
                not force_refresh
                and self._jwks_cache is not None
                and now - self._jwks_fetched_at < 3600
            ):
                return self._jwks_cache
        jwks = self._fetch_json(self._metadata()["jwks_uri"])
        if not isinstance(jwks, dict) or not isinstance(jwks.get("keys"), list):
            raise OidcError("InvalidJwks")
        with self._jwks_lock:
            self._jwks_cache = jwks
            self._jwks_fetched_at = now
        return jwks

    # ---------- OAuth / OIDC ----------

    def authorization_url(self, state: str, nonce: str, code_challenge: str) -> str:
        metadata = self._metadata()
        params = {
            "response_type": "code",
            "client_id": self.client_id,
            "redirect_uri": self.redirect_uri,
            "scope": self.scopes,
            "state": state,
            "nonce": nonce,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
        }
        if self._prompt:
            params["prompt"] = self._prompt
        if self._max_age is not None:
            params["max_age"] = str(self._max_age)
        return _with_query(metadata["authorization_endpoint"], params)

    def _token_methods(self) -> List[str]:
        method = self._token_auth_method
        if method == "auto":
            methods = ["basic", "post"] if self.client_secret else ["none"]
        elif method in ("basic", "post", "none"):
            methods = [method]
        else:
            raise OidcError("InvalidTokenAuthMethod")
        if "basic" in methods and not self.client_secret:
            raise OidcError("InvalidTokenAuthMethod")
        if "post" in methods and not self.client_secret:
            raise OidcError("InvalidTokenAuthMethod")
        return methods

    def exchange_code(self, code: str, code_verifier: str, nonce: str) -> Dict[str, Any]:
        metadata = self._metadata()
        methods = self._token_methods()
        response = None
        last_error: Optional[OidcError] = None
        for index, method in enumerate(methods):
            form = {
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": self.redirect_uri,
                "client_id": self.client_id,
                "code_verifier": code_verifier,
            }
            headers: Dict[str, str] = {}
            if method == "basic":
                raw = f"{self.client_id}:{self.client_secret}".encode("utf-8")
                headers["Authorization"] = "Basic " + base64.b64encode(raw).decode("ascii")
            elif method == "post":
                form["client_secret"] = self.client_secret or ""
            try:
                response = self._post_form(metadata["token_endpoint"], form, headers)
                break
            except OidcError as exc:
                last_error = exc
                can_retry = (
                    index + 1 < len(methods)
                    and exc.code == "TokenExchangeFailed"
                    and (
                        exc.status in (400, 401, 403)
                        or exc.provider_error
                        in ("invalid_client", "unauthorized_client", "invalid_request")
                    )
                )
                if can_retry:
                    continue
                raise
        if response is None:
            raise last_error or OidcError("TokenExchangeFailed")
        if not isinstance(response, dict):
            raise OidcError("TokenExchangeFailed")
        id_token = response.get("id_token")
        if not isinstance(id_token, str) or not id_token:
            raise OidcError("MissingIdToken")
        return self.validate_id_token(id_token, nonce)

    def validate_id_token(self, token: str, expected_nonce: str) -> Dict[str, Any]:
        try:
            import jwt
        except ImportError:
            raise OidcError("JwtLibraryMissing") from None
        metadata = self._metadata()
        try:
            header = jwt.get_unverified_header(token)
        except Exception:  # noqa: BLE001 - malformed token
            raise OidcError("InvalidIdToken") from None
        kid = header.get("kid")
        jwks = self._get_jwks()
        key = _select_key(jwt, jwks, kid)
        if key is None:
            jwks = self._get_jwks(force_refresh=True)
            key = _select_key(jwt, jwks, kid)
        if key is None:
            raise OidcError("UnknownSigningKey")
        try:
            claims = jwt.decode(
                token,
                key,
                algorithms=self._algorithms,
                options={
                    "require": ["exp", "sub"],
                    "verify_signature": True,
                    "verify_iss": False,
                    "verify_aud": False,
                },
                leeway=60,
            )
        except Exception:  # noqa: BLE001 - any JWT failure is an auth failure
            raise OidcError("InvalidIdToken") from None
        if not isinstance(claims, dict):
            raise OidcError("InvalidIdToken")
        token_issuer = claims.get("iss")
        if not isinstance(token_issuer, str) or token_issuer.rstrip("/") != metadata[
            "issuer"
        ].rstrip("/"):
            raise OidcError("InvalidIssuer")
        token_aud = claims.get("aud")
        audiences = [token_aud] if isinstance(token_aud, str) else token_aud
        if not isinstance(audiences, list) or self.client_id not in audiences:
            raise OidcError("InvalidAudience")
        token_nonce = claims.get("nonce")
        if not isinstance(token_nonce, str) or not hmac.compare_digest(
            token_nonce, expected_nonce
        ):
            raise OidcError("InvalidNonce")
        return claims


def _select_key(jwt_module: Any, jwks: Dict[str, Any], kid: Optional[str]) -> Optional[Any]:
    try:
        key_set = jwt_module.PyJWKSet.from_dict(jwks)
    except Exception:  # noqa: BLE001
        raise OidcError("InvalidJwks") from None
    for jwk in key_set.keys:
        if kid is not None and jwk.key_id != kid:
            continue
        if kid is None and jwk.key_type != "RSA":
            continue
        try:
            return jwk.key
        except Exception:  # noqa: BLE001
            continue
    return None


def _string(value: Any) -> Optional[str]:
    return value if isinstance(value, str) and value else None


def _with_query(url: str, params: Dict[str, str]) -> str:
    parts = urllib.parse.urlsplit(url)
    query = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
    query.extend(params.items())
    return urllib.parse.urlunsplit(
        (parts.scheme, parts.netloc, parts.path, urllib.parse.urlencode(query), parts.fragment)
    )

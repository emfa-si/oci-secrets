import json
import logging
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from unittest import mock

from oci_secrets.auth import csrf_token, parse_oauth_state, parse_session, pkce_challenge
from oci_secrets.k8s import KubeError
from oci_secrets.mirror import Mirror
from oci_secrets.oidc import OidcError
from oci_secrets.vault import SecretInfo, VaultError
from oci_secrets.web import (
    App,
    COOKIE_NAME,
    OAUTH_COOKIE_NAME,
    Request,
    make_server,
    parse_multipart_for_tests,
)
from tests.fakes import ALLOWED_USER, FakeOidc, FakeVault, RecordingKube, make_config


def build_request(
    method,
    url,
    *,
    fields=None,
    files=None,
    cookie=None,
    cookies=None,
    csrf=None,
    ip="1.2.3.4",
    now=1_000_000.0,
    raw_body=None,
    content_type=None,
):
    parts = urllib.parse.urlsplit(url)
    query = urllib.parse.parse_qs(parts.query, keep_blank_values=True)
    headers = {}
    body = b""
    if files is not None:
        data = dict(fields or {})
        if csrf is not None:
            data["csrf"] = csrf
        content_type, body = parse_multipart_for_tests(data, files)
        headers["content-type"] = content_type
    elif fields is not None:
        data = dict(fields)
        if csrf is not None:
            data["csrf"] = csrf
        content_type = "application/x-www-form-urlencoded"
        headers["content-type"] = content_type
        body = urllib.parse.urlencode(data).encode("utf-8")
    elif raw_body is not None:
        body = raw_body
        if content_type:
            headers["content-type"] = content_type
    if cookie:
        headers["cookie"] = f"{COOKIE_NAME}={cookie}"
    if cookies:
        headers["cookie"] = "; ".join(f"{key}={value}" for key, value in cookies.items())
    return Request(
        method=method,
        path=parts.path or "/",
        query=query,
        headers=headers,
        body=body,
        client_ip=ip,
        now=now,
    )


class WebTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.tmpdir = Path(self.tmp.name)
        self.vault = FakeVault()
        self.kube = RecordingKube()
        self.config = make_config(
            self.tmpdir,
            K8S_MIRROR_NAMESPACE="corp-secrets",
        )
        self.mirror = Mirror(
            self.vault, self.kube, mirror_namespace="corp-secrets", clock=lambda: 1_700_000_000
        )
        self.oidc = FakeOidc()
        self.app = App(self.config, self.vault, self.mirror, oidc=self.oidc)

    def tearDown(self):
        self.tmp.cleanup()

    # helpers
    def start_login(self, app=None, oidc=None, now=1_000_000.0, ip="1.2.3.4"):
        app = app or self.app
        oidc = oidc or app.oidc
        response = app.handle(build_request("GET", "/auth/login", now=now, ip=ip))
        self.assertEqual(response.status, 302, response.body[:200])
        parsed_yarl = urllib.parse.urlsplit(response.headers["Location"])
        query = urllib.parse.parse_qs(parsed_yarl.query)
        state = query["state"][0]
        cookie = response.headers["Set-Cookie"]
        oauth_token = cookie.split(";", 1)[0].split("=", 1)[1]
        parsed_state = parse_oauth_state(
            app.config.session_secret, oauth_token, now=now
        )
        self.assertIsNotNone(parsed_state)
        self.assertEqual(parsed_state.state, state)
        return state, oauth_token, query

    def callback(self, app, state, oauth_token, *, code="good-code", now=1_000_001.0, ip="1.2.3.4"):
        return app.handle(
            build_request(
                "GET",
                f"/auth/callback?code={urllib.parse.quote(code)}&state={urllib.parse.quote(state)}",
                cookies={OAUTH_COOKIE_NAME: oauth_token},
                now=now,
                ip=ip,
            )
        )

    def login(self, now=1_000_000.0, ip="1.2.3.4", app=None):
        app = app or self.app
        state, oauth_token, _ = self.start_login(app=app, now=now, ip=ip)
        response = self.callback(app, state, oauth_token, now=now + 1, ip=ip)
        self.assertEqual(response.status, 303, response.body[:300])
        set_cookie = response.headers["Set-Cookie"]
        if isinstance(set_cookie, (list, tuple)):
            session_cookie = next(c for c in set_cookie if c.startswith(COOKIE_NAME + "="))
        else:
            session_cookie = set_cookie
        token = session_cookie.split(";", 1)[0].split("=", 1)[1]
        parsed = parse_session(app.config.session_secret, token, now=now + 1)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed.identity, "javi@legido.com")
        csrf = csrf_token(app.config.session_secret, parsed.nonce)
        return token, csrf

    def seed(self, name, data, description=""):
        return self.vault.create_secret(name, description, data)

    def get(self, url, cookie=None, now=1_000_000.0):
        return self.app.handle(build_request("GET", url, cookie=cookie, now=now))

    def post(self, url, cookie, csrf, *, fields=None, files=None, now=1_000_000.0):
        return self.app.handle(
            build_request(
                "POST", url, fields=fields, files=files, cookie=cookie, csrf=csrf, now=now
            )
        )

    # tests
    def test_healthz_unauthenticated_with_security_headers(self):
        response = self.get("/healthz")
        self.assertEqual(response.status, 200)
        self.assertEqual(response.body, b"ok\n")
        self.assertEqual(response.headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(response.headers["X-Frame-Options"], "DENY")
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        self.assertIn("default-src 'none'", response.headers["Content-Security-Policy"])

    def test_icons_and_manifest_are_public_and_linked(self):
        for path, ctype in [
            ("/apple-touch-icon.png", "image/png"),
            ("/apple-touch-icon-precomposed.png", "image/png"),
            ("/favicon.ico", "image/x-icon"),
            ("/favicon-32x32.png", "image/png"),
            ("/favicon-16x16.png", "image/png"),
            ("/icon-192.png", "image/png"),
            ("/icon-512.png", "image/png"),
            ("/icon.svg", "image/svg+xml"),
            ("/site.webmanifest", "application/manifest+json"),
        ]:
            response = self.get(path)
            self.assertEqual(response.status, 200, path)
            self.assertEqual(response.headers["Content-Type"], ctype, path)
            self.assertEqual(response.headers["Cache-Control"], "public, max-age=86400", path)
            if path.endswith(".png"):
                self.assertTrue(response.body.startswith(b"\x89PNG\r\n\x1a\n"), path)
            if path == "/favicon.ico":
                self.assertTrue(response.body.startswith(b"\x00\x00\x01\x00"), path)
            if path == "/site.webmanifest":
                manifest = json.loads(response.body)
                self.assertEqual(manifest["short_name"], "secrets")
                self.assertEqual(len(manifest["icons"]), 2)

        login = self.get("/")
        self.assertEqual(login.status, 303)
        token, _ = self.login()
        page = self.get("/", cookie=token)
        self.assertEqual(page.status, 200)
        self.assertIn(b'<link rel="apple-touch-icon" sizes="180x180" href="/apple-touch-icon.png">', page.body)
        self.assertIn(b'<link rel="manifest" href="/site.webmanifest">', page.body)
        self.assertIn(b'<meta name="theme-color" content="#0b1020">', page.body)
        self.assertIn(b'<link rel="icon" href="/favicon.ico" sizes="any">', page.body)

    def test_unauthenticated_requests_are_refused(self):
        response = self.get("/")
        self.assertEqual(response.status, 303)
        self.assertEqual(response.headers["Location"], "/auth/login")
        response = self.post("/secrets", None, "", fields={"name": "pr-sec-x", "value": "v"})
        self.assertEqual(response.status, 401)
        self.assertEqual(self.vault.items, {})
        response = self.get("/secrets/pr-sec-x")
        self.assertEqual(response.status, 303)
        self.assertEqual(response.headers["Location"], "/auth/login")

    def test_login_redirects_to_default_oracle_sso_and_starts_oidc(self):
        page = self.get("/login")
        self.assertEqual(page.status, 303)
        self.assertEqual(page.headers["Location"], "/auth/login")
        state, oauth_token, query = self.start_login()
        parsed_state = parse_oauth_state(
            self.config.session_secret, oauth_token, now=1_000_000.0
        )
        self.assertIsNotNone(parsed_state)
        self.assertEqual(self.oidc.last_state, state)
        self.assertEqual(self.oidc.last_nonce, parsed_state.nonce)
        self.assertEqual(self.oidc.last_challenge, pkce_challenge(parsed_state.code_verifier))
        cookie_header = self.app.handle(
            build_request("GET", "/auth/login", now=1_000_001.0)
        ).headers["Set-Cookie"]
        self.assertIn("HttpOnly", cookie_header)
        self.assertIn("SameSite=Lax", cookie_header)
        self.assertIn("Path=/auth", cookie_header)

    def test_oidc_callback_errors_are_refused(self):
        # Missing state cookie
        response = self.app.handle(build_request("GET", "/auth/callback?code=x&state=y"))
        self.assertEqual(response.status, 400)
        state, oauth_token, _ = self.start_login()
        # State mismatch
        response = self.callback(self.app, state + "x", oauth_token)
        self.assertEqual(response.status, 400)
        # Provider error
        response = self.app.handle(
            build_request(
                "GET",
                "/auth/callback?error=access_denied&state=" + state,
                cookies={OAUTH_COOKIE_NAME: oauth_token},
            )
        )
        self.assertEqual(response.status, 401)
        # Bad code / token exchange failure
        response = self.callback(self.app, state, oauth_token, code="bad-code")
        self.assertEqual(response.status, 502)
        # Identity not in allowlist
        denied = FakeOidc(
            claims={
                "sub": "other",
                "email": "someone@example.com",
                "user_name": "not-allowed",
            }
        )
        denied_app = App(self.config, self.vault, self.mirror, oidc=denied)
        state2, oauth2, _ = self.start_login(app=denied_app, oidc=denied)
        response = self.callback(denied_app, state2, oauth2)
        self.assertEqual(response.status, 403)
        # Provider network/start failure
        broken = FakeOidc(start_error=OidcError("ProviderUnreachable"))
        broken_app = App(self.config, self.vault, self.mirror, oidc=broken)
        response = broken_app.handle(build_request("GET", "/auth/login"))
        self.assertEqual(response.status, 502)

    def test_session_cookie_attributes_and_secure_flag(self):
        state, oauth_token, _ = self.start_login()
        response = self.callback(self.app, state, oauth_token)
        cookies = response.headers["Set-Cookie"]
        self.assertIsInstance(cookies, list)
        session_cookie = next(c for c in cookies if c.startswith(COOKIE_NAME + "="))
        self.assertIn("HttpOnly", session_cookie)
        self.assertIn("SameSite=Lax", session_cookie)
        self.assertNotIn("Secure", session_cookie)
        self.assertTrue(any(c.startswith(OAUTH_COOKIE_NAME + "=") and "Max-Age=0" in c for c in cookies))

        secure_cfg = make_config(self.tmpdir, COOKIE_SECURE="true")
        secure_oidc = FakeOidc()
        secure_app = App(secure_cfg, self.vault, self.mirror, oidc=secure_oidc)
        state2, oauth2, _ = self.start_login(app=secure_app, oidc=secure_oidc)
        secure = self.callback(secure_app, state2, oauth2, now=1_000_002.0)
        secure_cookies = secure.headers["Set-Cookie"]
        self.assertTrue(all("Secure" in c for c in secure_cookies))

    def test_list_hides_values_and_create_text_roundtrip(self):
        self.seed("pr-sec-a", b"DO-NOT-SHOW-LIST")
        token, csrf = self.login()
        listing = self.get("/", cookie=token)
        self.assertEqual(listing.status, 200)
        self.assertIn(b"pr-sec-a", listing.body)
        self.assertIn(b"javi@legido.com", listing.body)
        self.assertIn(b'placeholder="Filter secrets"', listing.body)
        self.assertIn(b"secretFilterCount", listing.body)
        self.assertIn(b'id="secretAdd"', listing.body)
        self.assertIn(b'href="/new"', listing.body)
        self.assertIn(b"No secrets match this filter", listing.body)
        self.assertIn(b'id="loadingOverlay"', listing.body)
        self.assertIn("Loading…".encode(), listing.body)
        self.assertNotIn(b"DO-NOT-SHOW-LIST", listing.body)

        secret_text = "line1\nline2 & <tag>"
        created = self.post(
            "/secrets",
            token,
            csrf,
            fields={"name": "pr-sec-new", "description": "test desc", "value": secret_text},
        )
        self.assertEqual(created.status, 303)
        self.assertEqual(created.headers["Location"], "/secrets/pr-sec-new?notice=created")
        self.assertEqual(self.vault.items["pr-sec-new"]["versions"][1], secret_text.encode())
        self.assertEqual(self.vault.items["pr-sec-new"]["description"], "test desc")
        self.assertEqual(
            self.kube.secrets[("corp-secrets", "pr-sec-new")]["data"]["value"],
            secret_text.encode(),
        )
        self.assertEqual(
            self.kube.secrets[("corp-secrets", "pr-sec-new")]["labels"]["emfa.si/managed-by"],
            "secrets",
        )

        detail = self.get(created.headers["Location"], cookie=token)
        self.assertEqual(detail.status, 200)
        self.assertIn(b"Secret created in the vault", detail.body)
        self.assertNotIn(b"line1", detail.body)
        self.assertNotIn(b"DO-NOT-SHOW-LIST", detail.body)
        self.assertIn(b"k3s mirror", detail.body)

        value = self.get("/secrets/pr-sec-new/value", cookie=token)
        self.assertEqual(value.status, 200)
        self.assertIn(b"line1", value.body)
        self.assertIn(b"&lt;tag&gt;", value.body)
        self.assertEqual(value.headers["Cache-Control"], "no-store")
        download = self.get("/secrets/pr-sec-new/value?download=1", cookie=token)
        self.assertEqual(download.status, 200)
        self.assertEqual(download.body, secret_text.encode())
        self.assertIn("attachment", download.headers["Content-Disposition"])

    def test_landing_shows_only_clickable_secret_names_and_controls(self):
        self.seed("pr-sec-meta", b"value", description="GitHub App PEM")
        token, _ = self.login()
        listing = self.get("/", cookie=token)
        self.assertEqual(listing.status, 200)
        self.assertIn(b'<a href="/secrets/pr-sec-meta">pr-sec-meta</a>', listing.body)
        self.assertIn(b'data-filter="pr-sec-meta"', listing.body)
        self.assertNotIn(b"GitHub App PEM", listing.body)
        self.assertNotIn(b"<th>Version</th>", listing.body)
        self.assertNotIn(b"secret-meta", listing.body)
        self.assertNotIn(b'<form method="post" action="/secrets"', listing.body)
        self.assertNotIn(b"<textarea", listing.body)
        self.assertIn(b'id="secretAdd"', listing.body)
        self.assertIn(b'href="/new"', listing.body)
        self.assertIn(b"secretFilter", listing.body)
        self.assertIn(b'id="loadingOverlay"', listing.body)
        self.assertIn("script-src 'unsafe-inline'", listing.headers["Content-Security-Policy"])

    def test_copy_buttons_and_raw_value_endpoint(self):
        self.seed("pr-sec-copy", b"copy-secret-value")
        token, _ = self.login()
        listing = self.get("/", cookie=token)
        self.assertEqual(listing.status, 200)
        self.assertIn(b'data-copy-secret="pr-sec-copy"', listing.body)
        self.assertIn(b'class="small secondary copy-secret"', listing.body)
        self.assertIn(b"navigator.clipboard", listing.body)
        self.assertIn(b"/value?raw=1", listing.body)
        self.assertIn(b"XMLHttpRequest", listing.body)
        self.assertIn(b"data-copy-secret=\"pr-sec-copy\"", listing.body)
        self.assertIn("connect-src 'self'", listing.headers["Content-Security-Policy"])
        self.assertNotIn(b"copy-secret-value", listing.body)

        detail = self.get("/secrets/pr-sec-copy", cookie=token)
        self.assertEqual(detail.status, 200)
        self.assertIn(b'class="secret-head"', detail.body)
        self.assertIn(b'data-copy-secret="pr-sec-copy"', detail.body)
        self.assertIn(b'data-copy-name="pr-sec-copy"', detail.body)
        self.assertIn(b'class="copy-name" data-copy-name="pr-sec-copy"', detail.body)
        self.assertIn(b'id="copyToast"', detail.body)
        self.assertIn(b'Secret name copied', detail.body)
        self.assertNotIn(b"copy-secret-value", detail.body)

        raw = self.get("/secrets/pr-sec-copy/value?raw=1", cookie=token)
        self.assertEqual(raw.status, 200)
        self.assertEqual(raw.body, b"copy-secret-value")
        self.assertTrue(raw.headers["Content-Type"].startswith("text/plain"))
        self.assertEqual(raw.headers["Cache-Control"], "no-store")

        anonymous = self.get("/secrets/pr-sec-copy/value?raw=1")
        self.assertEqual(anonymous.status, 303)
        self.assertEqual(anonymous.headers["Location"], "/auth/login")

    def test_new_secret_page_has_form_and_is_authenticated(self):
        response = self.get("/new")
        self.assertEqual(response.status, 303)
        self.assertEqual(response.headers["Location"], "/auth/login")
        token, csrf = self.login()
        page = self.get("/new", cookie=token)
        self.assertEqual(page.status, 200)
        self.assertIn(b'action="/secrets"', page.body)
        self.assertIn(b'name="name"', page.body)
        self.assertIn(b'Create secret', page.body)
        self.assertIn(csrf.encode(), page.body)
        self.assertIn(b'id="loadingOverlay"', page.body)

    def test_upload_pem_is_byte_identical_in_vault_mirror_and_download(self):
        token, csrf = self.login()
        pem = (
            b"-----BEGIN CERTIFICATE-----\r\n"
            b"MIIDdzCCAl+gAwIBAgIEAgAAuTANBgkqhkiG9w0BAQUFADBaMQswCQYDVQQGEwJJ\r\n"
            b"-----END CERTIFICATE-----\n"
        )
        response = self.post(
            "/secrets",
            token,
            csrf,
            fields={"name": "pr-sec-pem", "description": "cert"},
            files={"file": ("github-app.pem", pem)},
        )
        self.assertEqual(response.status, 303)
        self.assertEqual(self.vault.items["pr-sec-pem"]["versions"][1], pem)
        self.assertEqual(
            self.kube.secrets[("corp-secrets", "pr-sec-pem")]["data"]["value"], pem
        )
        download = self.get("/secrets/pr-sec-pem/value?download=1", cookie=token)
        self.assertEqual(download.body, pem)

    def test_add_version_and_read_specific_version(self):
        self.seed("pr-sec-a", b"first")
        token, csrf = self.login()
        response = self.post(
            "/secrets/pr-sec-a/versions", token, csrf, fields={"value": "value-two-unique"}
        )
        self.assertEqual(response.status, 303)
        self.assertEqual(response.headers["Location"], "/secrets/pr-sec-a?notice=version&n=2")
        self.assertEqual(self.vault.items["pr-sec-a"]["versions"][2], b"value-two-unique")
        self.assertEqual(self.vault.items["pr-sec-a"]["versions"][1], b"first")
        self.assertEqual(
            self.kube.secrets[("corp-secrets", "pr-sec-a")]["data"]["value"],
            b"value-two-unique",
        )
        v1 = self.get("/secrets/pr-sec-a/value?version=1", cookie=token)
        self.assertIn(b"first", v1.body)
        self.assertNotIn(b"value-two-unique", v1.body)
        latest = self.get("/secrets/pr-sec-a/value", cookie=token)
        self.assertIn(b"value-two-unique", latest.body)
        self.assertIn(b"Version 2", latest.body)

    def test_binary_value_downloads_but_is_not_inlined(self):
        token, csrf = self.login()
        blob = b"\x00\x01\x02\xff\xfe"
        response = self.post(
            "/secrets",
            token,
            csrf,
            fields={"name": "pr-sec-bin"},
            files={"file": ("blob.bin", blob)},
        )
        self.assertEqual(response.status, 303)
        page = self.get("/secrets/pr-sec-bin/value", cookie=token)
        self.assertEqual(page.status, 200)
        self.assertIn(b"Binary content", page.body)
        download = self.get("/secrets/pr-sec-bin/value?download=1", cookie=token)
        self.assertEqual(download.body, blob)

    def test_input_validation_and_limits(self):
        token, csrf = self.login()
        # both text and file
        response = self.post(
            "/secrets",
            token,
            csrf,
            fields={"name": "pr-sec-x", "value": "text"},
            files={"file": ("x.pem", b"file")},
        )
        self.assertEqual(response.status, 400)
        # neither
        response = self.post("/secrets", token, csrf, fields={"name": "pr-sec-x"})
        self.assertEqual(response.status, 400)
        # empty file
        response = self.post(
            "/secrets", token, csrf, fields={"name": "pr-sec-x"}, files={"file": ("x.pem", b"")}
        )
        self.assertEqual(response.status, 400)
        # too large
        response = self.post(
            "/secrets", token, csrf, fields={"name": "pr-sec-x", "value": "x" * 5000}
        )
        self.assertEqual(response.status, 413)
        # invalid name
        response = self.post(
            "/secrets", token, csrf, fields={"name": "bad/name", "value": "v"}
        )
        self.assertEqual(response.status, 400)
        # long description
        response = self.post(
            "/secrets",
            token,
            csrf,
            fields={"name": "pr-sec-x", "description": "d" * 401, "value": "v"},
        )
        self.assertEqual(response.status, 400)
        # duplicate
        self.seed("pr-sec-dup", b"v")
        response = self.post(
            "/secrets", token, csrf, fields={"name": "pr-sec-dup", "value": "v"}
        )
        self.assertEqual(response.status, 409)
        # invalid version on reveal
        response = self.get("/secrets/pr-sec-dup/value?version=abc", cookie=token)
        self.assertEqual(response.status, 400)
        # missing secret
        response = self.get("/secrets/pr-sec-missing", cookie=token)
        self.assertEqual(response.status, 404)

    def test_delete_secret_schedules_vault_deletion_and_removes_managed_mirror(self):
        self.seed("pr-sec-del", b"to-delete")
        token, csrf = self.login()
        self.mirror.reconcile_once()
        self.assertIn(("corp-secrets", "pr-sec-del"), self.kube.secrets)
        detail = self.get("/secrets/pr-sec-del", cookie=token)
        self.assertIn(b'id="deleteSecretBtn"', detail.body)
        self.assertIn(b'class="danger"', detail.body)
        self.assertIn(b'id="deleteDialog"', detail.body)
        response = self.post("/secrets/pr-sec-del/delete", token, csrf, fields={})
        self.assertEqual(response.status, 303)
        self.assertEqual(response.headers["Location"], "/?notice=deleted")
        self.assertNotIn("pr-sec-del", self.vault.items)
        self.assertNotIn(("corp-secrets", "pr-sec-del"), self.kube.secrets)
        listing = self.get(response.headers["Location"], cookie=token)
        self.assertIn(b"Secret deletion scheduled.", listing.body)
        self.assertEqual(self.get("/secrets/pr-sec-del", cookie=token).status, 404)

    def test_delete_keeps_unmanaged_kubernetes_secret(self):
        self.seed("pr-sec-unmanaged", b"x")
        token, csrf = self.login()
        self.kube.preload_unmanaged("corp-secrets", "pr-sec-unmanaged", "value", b"foreign")
        response = self.post("/secrets/pr-sec-unmanaged/delete", token, csrf, fields={})
        self.assertEqual(response.status, 303)
        self.assertNotIn("pr-sec-unmanaged", self.vault.items)
        self.assertIn(("corp-secrets", "pr-sec-unmanaged"), self.kube.secrets)

    def test_landing_has_delete_dialog_and_longpress_metadata(self):
        self.seed("pr-sec-row", b"x")
        token, _ = self.login()
        listing = self.get("/", cookie=token)
        self.assertIn(b'data-secret-name="pr-sec-row"', listing.body)
        self.assertIn(b'id="deleteDialog"', listing.body)
        self.assertIn(b'id="deleteOk"', listing.body)
        self.assertIn(b'id="deleteCancel"', listing.body)
        self.assertIn(b'dlg.hidden=true;', listing.body)
        self.assertIn(b'setTimeout(function(){form.submit();},120)', listing.body)
        self.assertIn(b'getElementById("loadingOverlay");if(lo)lo.hidden=false;setTimeout', listing.body)
        self.assertIn(b'z-index:10001', listing.body)
        self.assertIn(b'id="copyToast"', listing.body)
        self.assertIn(b'Secret name copied', listing.body)
        self.assertIn(b'x-sx<-60', listing.body)
        self.assertIn(b'copyLong()', listing.body)

    def test_creating_secret_marked_and_swipe_up_refresh_present(self):
        self.vault.list_secrets = lambda: [
            SecretInfo(
                id="ocid1.vaultsecret.test.creating",
                name="pr-sec-creating",
                description="",
                lifecycle_state="CREATING",
                current_version_number=None,
                time_created="2026-12-25T00:00:00Z",
            )
        ]
        token, _ = self.login()
        listing = self.get("/", cookie=token)
        self.assertEqual(listing.status, 200)
        self.assertIn(b'class="secret-item creating"', listing.body)
        self.assertIn(b'data-state="CREATING"', listing.body)
        self.assertIn(b"window.location.reload()", listing.body)
        self.assertIn(b"Wait until it is active to delete", listing.body)
        self.vault.get_secret = lambda name: SecretInfo(
            id="ocid1.vaultsecret.test.creating",
            name="pr-sec-creating",
            description="",
            lifecycle_state="CREATING",
            current_version_number=None,
            time_created="2026-12-25T00:00:00Z",
        )
        self.vault.list_versions = lambda secret_id: []
        detail = self.get("/secrets/pr-sec-creating", cookie=token)
        self.assertEqual(detail.status, 200)
        self.assertIn(b'data-secret-state="CREATING"', detail.body)

    def test_delete_requires_csrf(self):
        self.seed("pr-sec-csrf", b"x")
        token, _ = self.login()
        response = self.post("/secrets/pr-sec-csrf/delete", token, None, fields={})
        self.assertEqual(response.status, 403)
        self.assertIn("pr-sec-csrf", self.vault.items)

    def test_csrf_required_for_all_mutations(self):
        token, _ = self.login()
        response = self.post(
            "/secrets", token, None, fields={"name": "pr-sec-x", "value": "v"}
        )
        self.assertEqual(response.status, 403)
        response = self.post(
            "/secrets", token, "wrong", fields={"name": "pr-sec-x", "value": "v"}
        )
        self.assertEqual(response.status, 403)
        self.assertEqual(self.vault.items, {})

    def test_vault_error_mapping_and_no_value_in_error(self):
        token, csrf = self.login()
        self.vault.fail = VaultError(500, "ServiceUnavailable")
        response = self.get("/", cookie=token)
        self.assertEqual(response.status, 502)
        response = self.post(
            "/secrets", token, csrf, fields={"name": "pr-sec-x", "value": "SUPER-SECRET-VALUE"}
        )
        self.assertEqual(response.status, 502)
        self.assertNotIn(b"SUPER-SECRET-VALUE", response.body)
        self.assertNotIn("SUPER-SECRET-VALUE", str(response.body))
        self.vault.fail = VaultError(409, "Conflict")
        response = self.get("/", cookie=token)
        self.assertEqual(response.status, 409)
        self.vault.fail = VaultError(403, "NotAuthorizedOrNotFound")
        response = self.get("/", cookie=token)
        self.assertEqual(response.status, 502)
        self.assertIn(b"refused", response.body)

    def test_mirror_failure_does_not_fail_vault_write(self):
        token, csrf = self.login()
        self.kube.fail = KubeError(500, "ApiDown")
        response = self.post(
            "/secrets", token, csrf, fields={"name": "pr-sec-mirror", "value": "safe"}
        )
        self.assertEqual(response.status, 303)
        self.assertIn("pr-sec-mirror", self.vault.items)
        detail = self.get("/secrets/pr-sec-mirror", cookie=token)
        self.assertIn(b"k3s mirror", detail.body)
        self.assertIn(b"error", detail.body)
        self.assertIn(b"ApiDown", detail.body)
        self.kube.fail = None
        self.mirror.reconcile_once()
        detail = self.get("/secrets/pr-sec-mirror", cookie=token)
        self.assertIn(b"ok", detail.body)

    def test_values_never_logged_and_unknown_notice_not_reflected(self):
        token, csrf = self.login()
        secret = "UNIQUE-SECRET-NEVER-IN-LOGS"
        with self.assertLogs(level="DEBUG") as captured:
            self.post("/secrets", token, csrf, fields={"name": "pr-sec-log", "value": secret})
            self.get("/secrets/pr-sec-log/value", cookie=token)
            self.get("/secrets/pr-sec-log", cookie=token)
        for record in captured.records:
            self.assertNotIn(secret, record.getMessage())
        response = self.get(
            "/secrets/pr-sec-log?notice=%3Cscript%3Ealert(1)%3C/script%3E", cookie=token
        )
        self.assertNotIn(b"<script>alert", response.body)
        self.assertNotIn(b"alert(1)", response.body)

    def test_logout_clears_cookie(self):
        token, csrf = self.login()
        response = self.post("/logout", token, csrf, fields={})
        self.assertEqual(response.status, 303)
        self.assertEqual(response.headers["Location"], "/auth/login")
        self.assertIn("Max-Age=0", response.headers["Set-Cookie"])

    def test_http_server_smoke(self):
        server = make_server("127.0.0.1", 0, self.app)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            base = f"http://127.0.0.1:{server.server_address[1]}"
            with urllib.request.urlopen(base + "/healthz", timeout=5) as response:
                self.assertEqual(response.status, 200)
                self.assertEqual(response.read(), b"ok\n")
                self.assertEqual(response.headers["X-Frame-Options"], "DENY")

            class NoRedirect(urllib.request.HTTPRedirectHandler):
                def redirect_request(self, *args, **kwargs):
                    return None

            opener = urllib.request.build_opener(NoRedirect)
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                opener.open(base + "/", timeout=5)
            self.assertEqual(ctx.exception.code, 303)
            self.assertEqual(ctx.exception.headers["Location"], "/auth/login")
            with self.assertLogs("oci_secrets.web", level="INFO") as captured:
                with self.assertRaises(urllib.error.HTTPError) as callback_ctx:
                    opener.open(base + "/auth/callback?code=TOPSECRET-CODE&state=x", timeout=5)
            self.assertEqual(callback_ctx.exception.code, 400)
            for record in captured.records:
                self.assertNotIn("TOPSECRET-CODE", record.getMessage())
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()

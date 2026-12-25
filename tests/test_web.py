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

from oci_secrets.auth import csrf_token, parse_session
from oci_secrets.k8s import KubeError
from oci_secrets.mirror import Mirror
from oci_secrets.vault import SecretInfo, VaultError
from oci_secrets.web import App, COOKIE_NAME, Request, make_server, parse_multipart_for_tests
from tests.fakes import PASSWORD, FakeVault, RecordingKube, make_config


def build_request(
    method,
    url,
    *,
    fields=None,
    files=None,
    cookie=None,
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
            K8S_MIRROR_NAMESPACE="corp-oci-secrets",
        )
        self.mirror = Mirror(
            self.vault, self.kube, mirror_namespace="corp-oci-secrets", clock=lambda: 1_700_000_000
        )
        self.app = App(self.config, self.vault, self.mirror)

    def tearDown(self):
        self.tmp.cleanup()

    # helpers
    def login(self, now=1_000_000.0, ip="1.2.3.4"):
        response = self.app.handle(
            build_request(
                "POST",
                "/login",
                fields={"username": "javier", "password": PASSWORD},
                now=now,
                ip=ip,
            )
        )
        self.assertEqual(response.status, 303, response.body[:200])
        set_cookie = response.headers["Set-Cookie"]
        token = set_cookie.split(";", 1)[0].split("=", 1)[1]
        parsed = parse_session(self.config.session_secret, token, now=now)
        self.assertIsNotNone(parsed)
        csrf = csrf_token(self.config.session_secret, parsed[1])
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

    def test_unauthenticated_requests_are_refused(self):
        response = self.get("/")
        self.assertEqual(response.status, 303)
        self.assertEqual(response.headers["Location"], "/login")
        response = self.post("/secrets", None, "", fields={"name": "pr-sec-x", "value": "v"})
        self.assertEqual(response.status, 401)
        self.assertEqual(self.vault.items, {})
        response = self.get("/secrets/pr-sec-x")
        self.assertEqual(response.status, 303)

    def test_login_page_and_wrong_password_rate_limit(self):
        page = self.get("/login")
        self.assertEqual(page.status, 200)
        self.assertIn(b"viewport", page.body)
        response = self.app.handle(
            build_request(
                "POST",
                "/login",
                fields={"username": "javier", "password": "wrong"},
                now=1_000_000.0,
                ip="9.9.9.9",
            )
        )
        self.assertEqual(response.status, 401)
        self.assertNotIn("Set-Cookie", response.headers)
        self.assertIn(b"Incorrect username or password", response.body)
        for _ in range(2):
            self.app.handle(
                build_request(
                    "POST",
                    "/login",
                    fields={"username": "javier", "password": "wrong"},
                    now=1_000_000.0,
                    ip="9.9.9.9",
                )
            )
        blocked = self.app.handle(
            build_request(
                "POST",
                "/login",
                fields={"username": "javier", "password": PASSWORD},
                now=1_000_000.0,
                ip="9.9.9.9",
            )
        )
        self.assertEqual(blocked.status, 429)
        # Window passes
        ok = self.app.handle(
            build_request(
                "POST",
                "/login",
                fields={"username": "javier", "password": PASSWORD},
                now=1_000_400.0,
                ip="9.9.9.9",
            )
        )
        self.assertEqual(ok.status, 303)

    def test_login_cookie_attributes_and_secure_flag(self):
        token, _ = self.login()
        response = self.app.handle(
            build_request(
                "POST",
                "/login",
                fields={"username": "javier", "password": PASSWORD},
                now=1_000_000.0,
                ip="2.2.2.2",
            )
        )
        cookie = response.headers["Set-Cookie"]
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Lax", cookie)
        self.assertNotIn("Secure", cookie)
        self.assertIsNotNone(token)
        secure_cfg = make_config(self.tmpdir, COOKIE_SECURE="true")
        secure_app = App(secure_cfg, self.vault, self.mirror)
        secure = secure_app.handle(
            build_request(
                "POST",
                "/login",
                fields={"username": "javier", "password": PASSWORD},
                now=1_000_000.0,
                ip="3.3.3.3",
            )
        )
        self.assertIn("Secure", secure.headers["Set-Cookie"])

    def test_list_hides_values_and_create_text_roundtrip(self):
        self.seed("pr-sec-a", b"DO-NOT-SHOW-LIST")
        token, csrf = self.login()
        listing = self.get("/", cookie=token)
        self.assertEqual(listing.status, 200)
        self.assertIn(b"pr-sec-a", listing.body)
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
            self.kube.secrets[("corp-oci-secrets", "pr-sec-new")]["data"]["value"],
            secret_text.encode(),
        )
        self.assertEqual(
            self.kube.secrets[("corp-oci-secrets", "pr-sec-new")]["labels"]["emfa.si/managed-by"],
            "oci-secrets",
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
            self.kube.secrets[("corp-oci-secrets", "pr-sec-pem")]["data"]["value"], pem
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
            self.kube.secrets[("corp-oci-secrets", "pr-sec-a")]["data"]["value"],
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
        self.assertNotIn(b"<script>", response.body)
        self.assertNotIn(b"alert(1)", response.body)

    def test_logout_clears_cookie(self):
        token, csrf = self.login()
        response = self.post("/logout", token, csrf, fields={})
        self.assertEqual(response.status, 303)
        self.assertEqual(response.headers["Location"], "/login")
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
            self.assertEqual(ctx.exception.headers["Location"], "/login")
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()

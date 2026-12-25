import base64
import importlib.util
import json
import threading
import time
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from oci_secrets.oidc import (
    OidcClient,
    OidcError,
    OidcIdentityNotAllowed,
    identity_from_claims,
)

HAVE_JWT = (
    importlib.util.find_spec("jwt") is not None
    and importlib.util.find_spec("cryptography") is not None
)


def start_stub(routes):
    state = {"requests": []}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _send(self, status, payload, content_type="application/json"):
            raw = payload.encode() if isinstance(payload, str) else payload
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self):
            state["requests"].append(("GET", self.path, dict(self.headers), None))
            route = routes.get(self.path)
            if route is None:
                return self._send(404, "{}")
            status, payload = route(self)
            return self._send(status, json.dumps(payload))

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length).decode() if length else ""
            state["requests"].append(("POST", self.path, dict(self.headers), body))
            route = routes.get(self.path)
            if route is None:
                return self._send(404, "{}")
            status, payload = route(self, body)
            return self._send(status, json.dumps(payload))

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    return server, base, state


class OidcUnitTests(unittest.TestCase):
    def test_identity_allowlist_matches_claims_case_insensitively(self):
        claims = {
            "sub": "ocid1.user.test",
            "email": "Javi@Legido.com",
            "user_name": "pr-fra-usr-dionis",
        }
        self.assertEqual(identity_from_claims(claims, ["javi@legido.com"]), "Javi@Legido.com")
        self.assertEqual(
            identity_from_claims(claims, ["PR-FRA-USR-DIONIS"]), "Javi@Legido.com"
        )
        with self.assertRaises(OidcIdentityNotAllowed):
            identity_from_claims(claims, ["someone@example.com"])
        with self.assertRaises(OidcIdentityNotAllowed):
            identity_from_claims({"sub": "x"}, [])

    def test_authorization_url_builds_pkce_query_with_explicit_metadata(self):
        client = OidcClient(
            issuer="https://idcs.example.test",
            client_id="client-1",
            redirect_uri="https://secrets.private.emfa.si/auth/callback",
            metadata={
                "authorization_endpoint": "https://idcs.example.test/oauth2/v1/authorize?tenant=t1",
                "token_endpoint": "https://idcs.example.test/oauth2/v1/token",
                "jwks_uri": "https://idcs.example.test/admin/v1/SigningCert/jwk",
                "issuer": "https://idcs.example.test",
            },
        )
        url = client.authorization_url("state-1", "nonce-1", "challenge-1")
        parsed = urllib.parse.urlsplit(url)
        query = urllib.parse.parse_qs(parsed.query)
        self.assertEqual(parsed.netloc, "idcs.example.test")
        self.assertEqual(query["tenant"], ["t1"])
        self.assertEqual(query["response_type"], ["code"])
        self.assertEqual(query["client_id"], ["client-1"])
        self.assertEqual(
            query["redirect_uri"], ["https://secrets.private.emfa.si/auth/callback"]
        )
        self.assertEqual(query["state"], ["state-1"])
        self.assertEqual(query["nonce"], ["nonce-1"])
        self.assertEqual(query["code_challenge"], ["challenge-1"])
        self.assertEqual(query["code_challenge_method"], ["S256"])
        self.assertEqual(query["scope"], ["openid profile email"])
        self.assertEqual(query["prompt"], ["login"])
        self.assertNotIn("max_age", query)

    def test_authorization_prompt_and_max_age_configurable(self):
        base_metadata = {
            "authorization_endpoint": "https://idp.example.test/auth",
            "token_endpoint": "https://idp.example.test/token",
            "jwks_uri": "https://idp.example.test/jwks",
            "issuer": "https://idp.example.test",
        }
        client = OidcClient(
            issuer="https://idp.example.test",
            client_id="cid",
            redirect_uri="https://app.example.test/auth/callback",
            metadata=base_metadata,
            prompt="login consent",
            max_age=0,
        )
        query = urllib.parse.parse_qs(
            urllib.parse.urlsplit(client.authorization_url("s", "n", "c")).query
        )
        self.assertEqual(query["prompt"], ["login consent"])
        self.assertEqual(query["max_age"], ["0"])
        no_prompt = OidcClient(
            issuer="https://idp.example.test",
            client_id="cid",
            redirect_uri="https://app.example.test/auth/callback",
            metadata=base_metadata,
            prompt="",
        )
        query2 = urllib.parse.parse_qs(
            urllib.parse.urlsplit(no_prompt.authorization_url("s", "n", "c")).query
        )
        self.assertNotIn("prompt", query2)

    def test_discovery_populates_endpoints(self):
        def discovery(_handler):
            return 200, {
                "issuer": "https://issuer.example.test",
                "authorization_endpoint": "https://idp.example.test/auth",
                "token_endpoint": "https://idp.example.test/token",
                "jwks_uri": "https://idp.example.test/jwks",
            }

        server, base, state = start_stub({"/.well-known/openid-configuration": discovery})
        try:
            client = OidcClient(
                issuer=base,
                client_id="cid",
                redirect_uri="https://app.example.test/auth/callback",
            )
            url = client.authorization_url("s", "n", "c")
            self.assertTrue(url.startswith("https://idp.example.test/auth?"))
            self.assertEqual(len(state["requests"]), 1)
            # Cached after first call
            client.authorization_url("s2", "n2", "c2")
            self.assertEqual(len(state["requests"]), 1)
        finally:
            server.shutdown()
            server.server_close()

    def test_exchange_code_public_basic_and_post(self):
        def token_stub(_handler, _body):
            return 200, {"id_token": "fake-id-token", "access_token": "a"}

        server, base, state = start_stub({"/token": token_stub})
        try:
            metadata = {
                "authorization_endpoint": base + "/auth",
                "token_endpoint": base + "/token",
                "jwks_uri": base + "/jwks",
                "issuer": base,
            }
            captured = {}

            def make_client(**kwargs):
                client = OidcClient(
                    issuer=base,
                    client_id="client-1",
                    redirect_uri="https://app.example.test/auth/callback",
                    metadata=metadata,
                    **kwargs,
                )
                client.validate_id_token = lambda token, nonce: captured.setdefault(
                    "validate", (token, nonce)
                ) and {"sub": "s"}
                return client

            public = make_client()
            claims = public.exchange_code("code-1", "verifier-1", "nonce-1")
            self.assertEqual(claims["sub"], "s")
            self.assertEqual(captured["validate"], ("fake-id-token", "nonce-1"))
            req = state["requests"][-1]
            self.assertEqual(req[0], "POST")
            self.assertNotIn("Authorization", req[2])
            form = urllib.parse.parse_qs(req[3])
            self.assertEqual(form["grant_type"], ["authorization_code"])
            self.assertEqual(form["code"], ["code-1"])
            self.assertEqual(form["code_verifier"], ["verifier-1"])
            self.assertEqual(form["client_id"], ["client-1"])
            self.assertNotIn("client_secret", form)

            basic = make_client(client_secret="shh-secret")
            basic.exchange_code("code-2", "verifier-2", "nonce-2")
            req = state["requests"][-1]
            self.assertIn("Authorization", req[2])
            expected = "Basic " + base64.b64encode(b"client-1:shh-secret").decode()
            self.assertEqual(req[2]["Authorization"], expected)
            form = urllib.parse.parse_qs(req[3])
            self.assertNotIn("client_secret", form)

            post = make_client(client_secret="shh-secret", token_auth_method="post")
            post.exchange_code("code-3", "verifier-3", "nonce-3")
            req = state["requests"][-1]
            self.assertNotIn("Authorization", req[2])
            form = urllib.parse.parse_qs(req[3])
            self.assertEqual(form["client_secret"], ["shh-secret"])
        finally:
            server.shutdown()
            server.server_close()

    def test_exchange_code_auto_falls_back_from_basic_to_post(self):
        def token_stub(handler, body):
            if "Authorization" in handler.headers:
                return 401, {"error": "invalid_client"}
            return 200, {"id_token": "fake-id-token"}

        server, base, state = start_stub({"/token": token_stub})
        try:
            client = OidcClient(
                issuer=base,
                client_id="cid",
                client_secret="shh-secret",
                redirect_uri="https://app.example.test/auth/callback",
                metadata={
                    "authorization_endpoint": base + "/auth",
                    "token_endpoint": base + "/token",
                    "jwks_uri": base + "/jwks",
                    "issuer": base,
                },
            )
            client.validate_id_token = lambda token, nonce: {"sub": "s"}
            claims = client.exchange_code("code-1", "verifier", "nonce")
            self.assertEqual(claims["sub"], "s")
            posts = [req for req in state["requests"] if req[0] == "POST"]
            self.assertEqual(len(posts), 2)
            self.assertIn("Authorization", posts[0][2])
            self.assertIn("client_secret=shh-secret", posts[1][3])
        finally:
            server.shutdown()
            server.server_close()

    def test_exchange_code_http_error_is_mapped_without_body_leak(self):
        def token_stub(_handler, _body):
            return 401, {"error": "invalid_grant", "detail": "SECRET-CODE-VALUE"}

        server, base, _ = start_stub({"/token": token_stub})
        try:
            client = OidcClient(
                issuer=base,
                client_id="cid",
                redirect_uri="https://app.example.test/auth/callback",
                metadata={
                    "authorization_endpoint": base + "/auth",
                    "token_endpoint": base + "/token",
                    "jwks_uri": base + "/jwks",
                    "issuer": base,
                },
            )
            with self.assertRaises(OidcError) as ctx:
                client.exchange_code("code-1", "verifier", "nonce")
            self.assertEqual(ctx.exception.code, "TokenExchangeFailed")
            self.assertEqual(ctx.exception.provider_error, "invalid_grant")
            self.assertEqual(ctx.exception.safe_detail(), "TokenExchangeFailed:invalid_grant")
            self.assertNotIn("SECRET-CODE-VALUE", str(ctx.exception))
        finally:
            server.shutdown()
            server.server_close()

    @unittest.skipUnless(HAVE_JWT, "PyJWT/cryptography not installed")
    def test_validate_id_token_signature_audience_issuer_nonce_and_expiry(self):
        import jwt
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import rsa

        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        numbers = key.public_key().public_numbers()

        def b64u(value):
            raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
            return base64.urlsafe_b64encode(raw).decode().rstrip("=")

        jwks = {
            "keys": [
                {
                    "kty": "RSA",
                    "kid": "key-1",
                    "use": "sig",
                    "alg": "RS256",
                    "n": b64u(numbers.n),
                    "e": b64u(numbers.e),
                }
            ]
        }
        issuer = "https://idcs.example.test"
        client = OidcClient(
            issuer=issuer,
            client_id="client-1",
            redirect_uri="https://app.example.test/auth/callback",
            metadata={
                "authorization_endpoint": issuer + "/auth",
                "token_endpoint": issuer + "/token",
                "jwks_uri": issuer + "/jwks",
                "issuer": issuer,
            },
        )
        client._get_jwks = lambda force_refresh=False: jwks
        pem = key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        now = int(time.time())
        base_claims = {
            "iss": issuer,
            "aud": "client-1",
            "sub": "ocid1.user.test",
            "iat": now,
            "exp": now + 300,
            "nonce": "nonce-1",
            "email": "javi@legido.com",
        }
        token = jwt.encode(base_claims, pem, algorithm="RS256", headers={"kid": "key-1"})
        claims = client.validate_id_token(token, "nonce-1")
        self.assertEqual(claims["sub"], "ocid1.user.test")
        self.assertEqual(claims["email"], "javi@legido.com")

        with self.assertRaises(OidcError) as ctx:
            client.validate_id_token(token, "wrong-nonce")
        self.assertEqual(ctx.exception.code, "InvalidNonce")

        wrong_aud = dict(base_claims, aud="other-client")
        with self.assertRaises(OidcError):
            client.validate_id_token(
                jwt.encode(wrong_aud, pem, algorithm="RS256", headers={"kid": "key-1"}),
                "nonce-1",
            )
        expired = dict(base_claims, exp=now - 3600, iat=now - 7200)
        with self.assertRaises(OidcError):
            client.validate_id_token(
                jwt.encode(expired, pem, algorithm="RS256", headers={"kid": "key-1"}),
                "nonce-1",
            )
        wrong_iss = dict(base_claims, iss="https://other.example.test")
        with self.assertRaises(OidcError) as ctx:
            client.validate_id_token(
                jwt.encode(wrong_iss, pem, algorithm="RS256", headers={"kid": "key-1"}),
                "nonce-1",
            )
        self.assertEqual(ctx.exception.code, "InvalidIssuer")
        slash_iss = dict(base_claims, iss=issuer + "/")
        self.assertEqual(
            client.validate_id_token(
                jwt.encode(slash_iss, pem, algorithm="RS256", headers={"kid": "key-1"}),
                "nonce-1",
            )["sub"],
            "ocid1.user.test",
        )
        with self.assertRaises(OidcError) as ctx:
            client.validate_id_token(
                jwt.encode(base_claims, pem, algorithm="RS256", headers={"kid": "unknown"}),
                "nonce-1",
            )
        self.assertEqual(ctx.exception.code, "UnknownSigningKey")


if __name__ == "__main__":
    unittest.main()

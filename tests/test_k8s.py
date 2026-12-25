import json
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from oci_secrets.k8s import KubeClient, KubeConflict, KubeError


class StubState:
    def __init__(self):
        self.secrets = {}
        self.requests = []
        self.fail_get = None


def make_handler(state):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _auth(self):
            return self.headers.get("Authorization") == "Bearer test-token"

        def _send(self, status, body=None):
            raw = json.dumps(body).encode() if body is not None else b""
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _read_json(self):
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length else b"{}"
            return json.loads(raw.decode())

        def do_GET(self):
            state.requests.append(("GET", self.path, dict(self.headers), None))
            if not self._auth():
                return self._send(401, {"reason": "Unauthorized"})
            if state.fail_get:
                return self._send(state.fail_get, {"reason": "Injected"})
            parts = self.path.strip("/").split("/")
            name = parts[-1]
            item = state.secrets.get(name)
            if item is None:
                return self._send(404, {"reason": "NotFound"})
            return self._send(200, item)

        def do_POST(self):
            body = self._read_json()
            state.requests.append(("POST", self.path, dict(self.headers), body))
            if not self._auth():
                return self._send(401, {"reason": "Unauthorized"})
            name = body["metadata"]["name"]
            if name in state.secrets:
                return self._send(409, {"reason": "AlreadyExists"})
            body["metadata"]["resourceVersion"] = "1"
            state.secrets[name] = body
            return self._send(201, body)

        def do_DELETE(self):
            state.requests.append(("DELETE", self.path, dict(self.headers), None))
            if not self._auth():
                return self._send(401, {"reason": "Unauthorized"})
            parts = self.path.strip("/").split("/")
            name = parts[-1]
            if name not in state.secrets:
                return self._send(404, {"reason": "NotFound"})
            del state.secrets[name]
            return self._send(200, {"status": "Success"})

        def do_PATCH(self):
            body = self._read_json()
            state.requests.append(("PATCH", self.path, dict(self.headers), body))
            if not self._auth():
                return self._send(401, {"reason": "Unauthorized"})
            parts = self.path.strip("/").split("/")
            name = parts[-1]
            existing = state.secrets.get(name)
            if existing is None:
                return self._send(404, {"reason": "NotFound"})
            meta = body.get("metadata") or {}
            labels = dict(existing.get("metadata", {}).get("labels") or {})
            labels.update(meta.get("labels") or {})
            annotations = dict(existing.get("metadata", {}).get("annotations") or {})
            annotations.update(meta.get("annotations") or {})
            data = dict(existing.get("data") or {})
            data.update(body.get("data") or {})
            existing.setdefault("metadata", {})["labels"] = labels
            existing["metadata"]["annotations"] = annotations
            existing["metadata"]["resourceVersion"] = "2"
            existing["data"] = data
            return self._send(200, existing)

    return Handler


class KubeClientTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.token = Path(self.tmp.name) / "token"
        self.token.write_text("test-token")
        self.state = StubState()
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(self.state))
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.client = KubeClient(
            api_url=self.url,
            token_file=str(self.token),
            ca_file="",
            timeout_seconds=5,
        )

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.tmp.cleanup()

    def test_create_new_secret_sends_b64_and_labels(self):
        self.client.upsert_secret(
            "corp-secrets",
            "pr-sec-a",
            {"value": b"PEM\r\nbytes"},
            {"emfa.si/managed-by": "secrets", "emfa.si/tier": "t1p"},
            {"emfa.si/vault-secret": "pr-sec-a", "emfa.si/rotated-at": "2026-12-25"},
        )
        self.assertIn("pr-sec-a", self.state.secrets)
        stored = self.state.secrets["pr-sec-a"]
        self.assertEqual(stored["data"]["value"], "UEVNDQpieXRlcw==")
        self.assertEqual(stored["metadata"]["labels"]["emfa.si/managed-by"], "secrets")
        self.assertEqual(stored["metadata"]["labels"]["emfa.si/tier"], "t1p")
        self.assertEqual(stored["metadata"]["annotations"]["emfa.si/rotated-at"], "2026-12-25")
        self.assertEqual(self.state.requests[0][0], "GET")
        self.assertEqual(self.state.requests[1][0], "POST")
        self.assertEqual(self.state.requests[1][2]["Authorization"], "Bearer test-token")

    def test_update_keeps_other_keys_and_labels(self):
        self.state.secrets["pr-sec-a"] = {
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": {
                "name": "pr-sec-a",
                "namespace": "corp-secrets",
                "resourceVersion": "1",
                "labels": {"emfa.si/managed-by": "secrets", "keep": "yes"},
                "annotations": {"old": "kept"},
            },
            "type": "Opaque",
            "data": {"other": "b2xk", "value": "b2xk"},
        }
        self.client.upsert_secret(
            "corp-secrets",
            "pr-sec-a",
            {"value": b"new"},
            {"emfa.si/managed-by": "secrets", "emfa.si/tier": "t1p"},
            {"emfa.si/rotated-at": "2026-12-25"},
        )
        stored = self.state.secrets["pr-sec-a"]
        self.assertEqual(stored["data"]["value"], "bmV3")
        self.assertEqual(stored["data"]["other"], "b2xk")
        self.assertEqual(stored["metadata"]["labels"]["keep"], "yes")
        self.assertEqual(stored["metadata"]["labels"]["emfa.si/tier"], "t1p")
        self.assertEqual(stored["metadata"]["annotations"]["old"], "kept")
        self.assertEqual([req[0] for req in self.state.requests], ["GET", "GET", "PATCH"])
        self.assertEqual(self.state.requests[-1][2]["Content-Type"], "application/merge-patch+json")

    def test_unmanaged_secret_is_never_overwritten(self):
        self.state.secrets["cert-manager-tls"] = {
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": {
                "name": "cert-manager-tls",
                "namespace": "corp-secrets",
                "resourceVersion": "1",
                "labels": {"not-ours": "1"},
            },
            "type": "kubernetes.io/tls",
            "data": {"tls.key": "c2VjcmV0"},
        }
        with self.assertRaises(KubeConflict) as ctx:
            self.client.upsert_secret(
                "corp-secrets",
                "cert-manager-tls",
                {"value": b"replace"},
                {"emfa.si/managed-by": "secrets"},
                {},
            )
        self.assertEqual(ctx.exception.code, "UnmanagedSecret")
        self.assertEqual(self.state.secrets["cert-manager-tls"]["data"]["tls.key"], "c2VjcmV0")
        self.assertNotIn("PATCH", [req[0] for req in self.state.requests])
        self.assertNotIn("POST", [req[0] for req in self.state.requests])

    def test_delete_requires_managed_label(self):
        self.state.secrets["managed"] = {
            "apiVersion": "v1", "kind": "Secret",
            "metadata": {
                "name": "managed", "namespace": "corp-secrets", "resourceVersion": "1",
                "labels": {"emfa.si/managed-by": "secrets"},
            },
            "type": "Opaque",
            "data": {"value": "eA=="},
        }
        self.state.secrets["foreign"] = {
            "apiVersion": "v1", "kind": "Secret",
            "metadata": {
                "name": "foreign", "namespace": "corp-secrets", "resourceVersion": "1",
                "labels": {"other": "1"},
            },
            "type": "Opaque",
            "data": {"value": "eA=="},
        }
        self.assertTrue(self.client.delete_secret("corp-secrets", "managed"))
        self.assertNotIn("managed", self.state.secrets)
        self.assertIn("DELETE", [req[0] for req in self.state.requests])
        with self.assertRaises(KubeConflict) as ctx:
            self.client.delete_secret("corp-secrets", "foreign")
        self.assertEqual(ctx.exception.code, "UnmanagedSecret")
        self.assertIn("foreign", self.state.secrets)
        self.assertFalse(self.client.delete_secret("corp-secrets", "absent"))

    def test_http_error_maps_to_kube_error(self):
        self.state.fail_get = 500
        with self.assertRaises(KubeError) as ctx:
            self.client.get_secret("corp-secrets", "anything")
        self.assertEqual(ctx.exception.status, 500)

    def test_missing_token_refuses(self):
        client = KubeClient(
            api_url=self.url,
            token_file=str(Path(self.tmp.name) / "missing"),
            ca_file="",
            timeout_seconds=5,
        )
        with self.assertRaises(KubeError) as ctx:
            client.get_secret("ns", "name")
        self.assertEqual(ctx.exception.code, "TokenUnavailable")


if __name__ == "__main__":
    unittest.main()

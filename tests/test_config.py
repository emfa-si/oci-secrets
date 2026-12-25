import tempfile
import unittest
from pathlib import Path

from oci_secrets.config import ConfigError, load_config, parse_targets
from tests.fakes import base_env, make_config


class ConfigTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.tmpdir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_minimal_environment_loads(self):
        cfg = make_config(self.tmpdir)
        self.assertEqual(cfg.oci_region, "eu-frankfurt-1")
        self.assertEqual(cfg.port, 8080)
        self.assertEqual(cfg.oidc_issuer, "https://idcs.example.test")
        self.assertEqual(cfg.oidc_client_id, "secrets-test-client")
        self.assertEqual(
            cfg.oidc_allowed_users, ["pr-fra-usr-dionis", "javi@legido.com"]
        )
        self.assertIsNone(cfg.oidc_client_secret)
        self.assertEqual(cfg.oidc_scopes, "openid profile email")
        self.assertEqual(cfg.oidc_token_auth_method, "auto")
        self.assertEqual(cfg.oidc_prompt, "login")
        self.assertIsNone(cfg.oidc_max_age)
        self.assertEqual(cfg.max_upload_bytes, 4096)
        self.assertFalse(cfg.cookie_secure)
        self.assertIsNone(cfg.k8s_mirror_namespace)
        self.assertEqual(cfg.k8s_sync_targets, [])

    def test_each_required_variable_is_reported_by_name_only(self):
        required = [
            "SESSION_SECRET",
            "OIDC_ISSUER",
            "OIDC_CLIENT_ID",
            "OIDC_REDIRECT_URI",
            "OIDC_ALLOWED_USERS",
            "OCI_KEY_FILE",
            "OCI_TENANCY_OCID",
            "OCI_USER_OCID",
            "OCI_FINGERPRINT",
            "OCI_VAULT_OCID",
            "OCI_COMPARTMENT_OCID",
            "OCI_KEY_OCID",
        ]
        for key in required:
            env = base_env(self.tmpdir)
            env.pop(key)
            with self.subTest(key=key):
                with self.assertRaises(ConfigError) as ctx:
                    load_config(env)
                self.assertIn(key, str(ctx.exception))
                self.assertNotIn("BEGIN PRIVATE KEY", str(ctx.exception))

    def test_bad_oidc_allowed_users_and_token_method_rejected(self):
        env = base_env(self.tmpdir)
        env["OIDC_ALLOWED_USERS"] = " , "
        with self.assertRaises(ConfigError) as ctx:
            load_config(env)
        self.assertIn("OIDC_ALLOWED_USERS", str(ctx.exception))
        env = base_env(self.tmpdir)
        env["OIDC_TOKEN_AUTH_METHOD"] = "weird"
        with self.assertRaises(ConfigError):
            load_config(env)
        env = base_env(self.tmpdir)
        env["OIDC_ALGORITHMS"] = "none"
        with self.assertRaises(ConfigError):
            load_config(env)
        env = base_env(self.tmpdir)
        env["OIDC_PROMPT"] = "whatever"
        with self.assertRaises(ConfigError):
            load_config(env)
        env = base_env(self.tmpdir)
        env["OIDC_MAX_AGE"] = "-1"
        with self.assertRaises(ConfigError):
            load_config(env)

    def test_short_session_secret_rejected(self):
        env = base_env(self.tmpdir)
        env["SESSION_SECRET"] = "short"
        with self.assertRaises(ConfigError):
            load_config(env)

    def test_unreadable_key_file_rejected(self):
        env = base_env(self.tmpdir)
        env["OCI_KEY_FILE"] = str(self.tmpdir / "missing.pem")
        with self.assertRaises(ConfigError) as ctx:
            load_config(env)
        self.assertIn("OCI_KEY_FILE", str(ctx.exception))

    def test_invalid_pattern_and_integers(self):
        env = base_env(self.tmpdir)
        env["SECRET_NAME_PATTERN"] = "["
        with self.assertRaises(ConfigError):
            load_config(env)
        env = base_env(self.tmpdir)
        env["K8S_SYNC_INTERVAL_SECONDS"] = "5"
        with self.assertRaises(ConfigError):
            load_config(env)
        env = base_env(self.tmpdir)
        env["COOKIE_SECURE"] = "maybe"
        with self.assertRaises(ConfigError):
            load_config(env)

    def test_targets_parse_and_validate(self):
        targets = parse_targets(
            '[{"secret":"pr-sec-a","namespace":"corp-secrets","name":"mirror-a",'
            '"key":"value","labels":{"emfa.si/tier":"t1p"}}]'
        )
        self.assertEqual(len(targets), 1)
        self.assertEqual(targets[0].secret, "pr-sec-a")
        self.assertEqual(targets[0].key, "value")
        self.assertEqual(targets[0].labels, {"emfa.si/tier": "t1p"})
        for raw in [
            "not json",
            "{}",
            '[{"secret":"a","namespace":"BAD","name":"n"}]',
            '[{"secret":"a","namespace":"ns","name":"n"},{"secret":"b","namespace":"ns","name":"n"}]',
            '[{"secret":"a","namespace":"ns","name":"Bad_Name"}]',
        ]:
            with self.subTest(raw=raw):
                with self.assertRaises(ConfigError):
                    parse_targets(raw)

    def test_name_and_value_rules(self):
        cfg = make_config(
            self.tmpdir,
            K8S_MIRROR_NAMESPACE="corp-secrets",
            ALLOWED_SECRET_PREFIX="pr-sec-",
        )
        self.assertEqual(cfg.k8s_mirror_namespace, "corp-secrets")
        self.assertTrue(cfg.name_allowed("pr-sec-dionis-test"))
        self.assertFalse(cfg.name_allowed("other-name"))
        self.assertFalse(cfg.name_allowed("bad/name"))
        self.assertFalse(cfg.name_allowed("-leading"))
        self.assertTrue(cfg.value_allowed(b"x"))
        self.assertFalse(cfg.value_allowed(b""))
        self.assertFalse(cfg.value_allowed(b"x" * 4097))
        self.assertTrue(cfg.value_allowed(b"x" * 4096))


if __name__ == "__main__":
    unittest.main()

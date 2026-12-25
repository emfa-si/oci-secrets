import time
import unittest

from oci_secrets.config import SyncTarget
from oci_secrets.k8s import KubeError
from oci_secrets.mirror import Mirror
from tests.fakes import FakeVault, RecordingKube


class MirrorTests(unittest.TestCase):
    def setUp(self):
        self.vault = FakeVault()
        self.kube = RecordingKube()
        self.vault.create_secret("pr-sec-a", "first", b"alpha\n")
        self.vault.create_secret("pr-sec-b", "", b"beta\xff")

    def test_mirror_namespace_copies_all_secrets(self):
        mirror = Mirror(self.vault, self.kube, mirror_namespace="corp-secrets")
        statuses = mirror.reconcile_once()
        self.assertEqual(len(statuses), 2)
        self.assertTrue(all(status.state == "ok" for status in statuses))
        self.assertEqual(
            self.kube.secrets[("corp-secrets", "pr-sec-a")]["data"]["value"], b"alpha\n"
        )
        stored_b = self.kube.secrets[("corp-secrets", "pr-sec-b")]
        self.assertEqual(stored_b["data"]["value"], b"beta\xff")
        self.assertEqual(stored_b["labels"]["emfa.si/managed-by"], "secrets")
        self.assertEqual(stored_b["annotations"]["emfa.si/vault-secret"], "pr-sec-b")
        self.assertIn("emfa.si/rotated-at", stored_b["annotations"])

    def test_update_after_new_version_replaces_value(self):
        mirror = Mirror(self.vault, self.kube, mirror_namespace="corp-secrets")
        mirror.reconcile_once()
        info = self.vault.get_secret("pr-sec-a")
        self.vault.add_version(info.id, b"alpha-v2")
        mirror.sync_secret("pr-sec-a")
        self.assertEqual(
            self.kube.secrets[("corp-secrets", "pr-sec-a")]["data"]["value"], b"alpha-v2"
        )
        self.assertEqual(mirror.status_for("pr-sec-a")[0].state, "ok")

    def test_explicit_target_with_key_and_labels(self):
        target = SyncTarget(
            secret="pr-sec-a",
            namespace="corp-david-apps",
            name="copied-secret",
            key="pem",
            labels={"emfa.si/tier": "t1p"},
        )
        mirror = Mirror(self.vault, self.kube, targets=[target])
        statuses = mirror.sync_secret("pr-sec-a")
        self.assertEqual(len(statuses), 1)
        self.assertEqual(statuses[0].state, "ok")
        stored = self.kube.secrets[("corp-david-apps", "copied-secret")]
        self.assertEqual(stored["data"]["pem"], b"alpha\n")
        self.assertEqual(stored["labels"]["emfa.si/tier"], "t1p")
        self.assertEqual(stored["labels"]["emfa.si/managed-by"], "secrets")
        # Unrelated secret is not mirrored by explicit-target mode
        self.assertEqual(mirror.sync_secret("pr-sec-b"), [])

    def test_unmanaged_conflict_is_reported_and_left_alone(self):
        self.kube.preload_unmanaged("corp-secrets", "pr-sec-a", "value", b"foreign")
        mirror = Mirror(self.vault, self.kube, mirror_namespace="corp-secrets")
        statuses = mirror.sync_secret("pr-sec-a")
        self.assertEqual(statuses[0].state, "conflict")
        self.assertEqual(statuses[0].detail, "UnmanagedSecret")
        self.assertEqual(
            self.kube.secrets[("corp-secrets", "pr-sec-a")]["data"]["value"], b"foreign"
        )

    def test_delete_removes_managed_copy_and_leaves_unmanaged(self):
        mirror = Mirror(self.vault, self.kube, mirror_namespace="corp-secrets")
        mirror.reconcile_once()
        statuses = mirror.delete_secret("pr-sec-a")
        self.assertEqual(statuses[0].state, "ok")
        self.assertEqual(statuses[0].detail, "deleted")
        self.assertNotIn(("corp-secrets", "pr-sec-a"), self.kube.secrets)
        self.kube.preload_unmanaged("corp-secrets", "pr-sec-b", "value", b"foreign")
        statuses = mirror.delete_secret("pr-sec-b")
        self.assertEqual(statuses[0].state, "conflict")
        self.assertEqual(statuses[0].detail, "UnmanagedSecret")
        self.assertEqual(
            self.kube.secrets[("corp-secrets", "pr-sec-b")]["data"]["value"], b"foreign"
        )

    def test_failure_isolated_and_retried(self):
        mirror = Mirror(self.vault, self.kube, mirror_namespace="corp-secrets")
        self.kube.fail_targets.add("corp-secrets/pr-sec-a")
        statuses = mirror.reconcile_once()
        by_target = {(item.secret, item.target): item for item in statuses}
        self.assertEqual(
            by_target[("pr-sec-a", "corp-secrets/pr-sec-a[value]")].state, "error"
        )
        self.assertEqual(
            by_target[("pr-sec-b", "corp-secrets/pr-sec-b[value]")].state, "ok"
        )
        self.kube.fail_targets.clear()
        statuses = mirror.reconcile_once()
        self.assertTrue(all(item.state == "ok" for item in statuses))

    def test_missing_vault_secret_reports_error(self):
        target = SyncTarget(secret="missing", namespace="ns", name="missing", key="value")
        mirror = Mirror(self.vault, self.kube, targets=[target])
        statuses = mirror.sync_secret("missing")
        self.assertEqual(statuses[0].state, "error")
        self.assertEqual(statuses[0].detail, "SecretNotFound")

    def test_disabled_mirror_never_calls_kube(self):
        mirror = Mirror(self.vault, self.kube)
        self.assertEqual(mirror.reconcile_once(), [])
        self.assertEqual(mirror.sync_secret("pr-sec-a"), [])
        self.assertEqual(self.kube.calls, [])
        self.assertFalse(mirror.enabled)

    def test_background_thread_reconciles_and_stops(self):
        mirror = Mirror(self.vault, self.kube, mirror_namespace="corp-secrets")
        mirror.start_background(0.05)
        try:
            deadline = time.time() + 1.0
            while time.time() < deadline and ("corp-secrets", "pr-sec-a") not in self.kube.secrets:
                time.sleep(0.01)
        finally:
            mirror.stop_background()
        self.assertIn(("corp-secrets", "pr-sec-a"), self.kube.secrets)
        self.assertIsNone(mirror._thread)

    def test_background_thread_reconciles_before_first_wait(self):
        mirror = Mirror(self.vault, self.kube, mirror_namespace="corp-secrets")
        mirror.start_background(60)
        try:
            deadline = time.time() + 1.0
            while time.time() < deadline and ("corp-secrets", "pr-sec-a") not in self.kube.secrets:
                time.sleep(0.01)
        finally:
            mirror.stop_background()
        self.assertIn(("corp-secrets", "pr-sec-a"), self.kube.secrets)

    def test_vault_error_in_mirror_is_reported(self):
        from oci_secrets.vault import VaultError

        mirror = Mirror(self.vault, self.kube, mirror_namespace="corp-secrets")
        self.vault.fail = VaultError(503, "ServiceUnavailable")
        statuses = mirror.sync_secret("pr-sec-a")
        self.assertEqual(statuses[0].state, "error")
        self.assertEqual(statuses[0].detail, "ServiceUnavailable")


if __name__ == "__main__":
    unittest.main()

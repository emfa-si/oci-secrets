import base64
import unittest
from types import SimpleNamespace

from oci_secrets.vault import OciVaultClient, VaultError


class FakeModels:
    class CreateSecretDetails:
        def __init__(self, **kwargs):
            self.__dict__.update(kwargs)

    class UpdateSecretDetails:
        def __init__(self, **kwargs):
            self.__dict__.update(kwargs)

    class Base64SecretContentDetails:
        def __init__(self, **kwargs):
            self.content_type = "BASE64"
            self.__dict__.update(kwargs)

    class ScheduleSecretDeletionDetails:
        def __init__(self, **kwargs):
            self.__dict__.update(kwargs)


class FakeServiceError(Exception):
    def __init__(self, status, code):
        super().__init__(code)
        self.status = status
        self.code = code


class FakeVaultsClient:
    def __init__(self):
        self.items = {}
        self.versions = {}
        self.calls = []
        self.fail = None
        self.page_size = None

    def _maybe_fail(self):
        if self.fail is not None:
            raise self.fail

    def list_secrets(self, compartment_id, **kwargs):
        self._maybe_fail()
        self.calls.append(("list_secrets", compartment_id, kwargs))
        items = list(self.items.values())
        if kwargs.get("name"):
            items = [item for item in items if item.secret_name == kwargs["name"]]
        if self.page_size:
            page = int(kwargs.get("page", "1"))
            start = (page - 1) * self.page_size
            chunk = items[start : start + self.page_size]
            if start + self.page_size < len(items):
                return SimpleNamespace(data=chunk, headers={}, next_page=str(page + 1))
            return SimpleNamespace(data=chunk, headers={}, next_page=None)
        return SimpleNamespace(data=items, headers={})

    def list_secret_versions(self, secret_id, **kwargs):
        self._maybe_fail()
        self.calls.append(("list_secret_versions", secret_id, kwargs))
        return SimpleNamespace(data=list(self.versions.get(secret_id, [])), headers={})

    def schedule_secret_deletion(self, secret_id, details):
        self._maybe_fail()
        self.calls.append(("schedule_secret_deletion", secret_id, details))
        if getattr(self, "schedule_failures", 0) > 0:
            self.schedule_failures -= 1
            raise FakeServiceError(409, "IncorrectState")
        self.scheduled = (secret_id, details)
        item = self.items[secret_id]
        item.lifecycle_state = "SCHEDULING_DELETION"
        return SimpleNamespace(data=item)

    def create_secret(self, details):
        self._maybe_fail()
        self.calls.append(("create_secret", details))
        if any(item.secret_name == details.secret_name for item in self.items.values()):
            raise FakeServiceError(409, "Conflict")
        secret_id = f"ocid1.vaultsecret.test.{len(self.items) + 1}"
        item = SimpleNamespace(
            id=secret_id,
            secret_name=details.secret_name,
            description=details.description,
            lifecycle_state="ACTIVE",
            current_version_number=1,
            vault_id=details.vault_id,
            time_created=None,
        )
        self.items[secret_id] = item
        version = SimpleNamespace(
            version_number=1,
            stages=["CURRENT", "LATEST"],
            time_created=None,
            content_type="BASE64",
            time_of_deletion=None,
        )
        self.versions[secret_id] = [version]
        self.created = details
        return SimpleNamespace(data=item)

    def update_secret(self, secret_id, details):
        self._maybe_fail()
        self.calls.append(("update_secret", secret_id, details))
        item = self.items[secret_id]
        number = item.current_version_number + 1
        item.current_version_number = number
        self.versions[secret_id].append(
            SimpleNamespace(
                version_number=number,
                stages=["CURRENT", "LATEST"],
                time_created=None,
                content_type="BASE64",
                time_of_deletion=None,
            )
        )
        self.updated = details
        return SimpleNamespace(data=item)

    def get_secret(self, secret_id):
        self._maybe_fail()
        return SimpleNamespace(data=self.items[secret_id])


class FakeSecretsClient:
    def __init__(self, vaults):
        self.vaults = vaults
        self.fail = None
        self.contents = {}

    def get_secret_bundle(self, secret_id, version_number=None):
        if self.fail is not None:
            raise self.fail
        number = version_number or self.vaults.items[secret_id].current_version_number
        raw = self.contents[(secret_id, number)]
        return SimpleNamespace(
            data=SimpleNamespace(
                version_number=number,
                secret_bundle_content=SimpleNamespace(
                    content=base64.b64encode(raw).decode("ascii")
                ),
            )
        )


def make_client():
    vaults = FakeVaultsClient()
    secrets = FakeSecretsClient(vaults)
    client = OciVaultClient(
        region="eu-frankfurt-1",
        tenancy="t",
        user="u",
        fingerprint="f",
        key_file="/dev/null",
        vault_id="ocid1.vault.test",
        compartment_id="ocid1.compartment.test",
        key_id="ocid1.key.test",
        vaults_client=vaults,
        secrets_client=secrets,
        models=FakeModels,
    )
    return client, vaults, secrets


class OciVaultClientTests(unittest.TestCase):
    def test_create_list_get_and_pagination(self):
        client, vaults, secrets = make_client()
        pem = b"-----BEGIN PRIVATE KEY-----\r\nabc\r\n-----END PRIVATE KEY-----\n"
        info = client.create_secret("pr-sec-test", "desc", pem)
        self.assertEqual(info.name, "pr-sec-test")
        self.assertEqual(info.id, "ocid1.vaultsecret.test.1")
        details = vaults.created
        self.assertEqual(details.compartment_id, "ocid1.compartment.test")
        self.assertEqual(details.vault_id, "ocid1.vault.test")
        self.assertEqual(details.key_id, "ocid1.key.test")
        self.assertEqual(details.secret_name, "pr-sec-test")
        self.assertEqual(details.secret_content.content, base64.b64encode(pem).decode("ascii"))
        self.assertEqual(details.secret_content.content_type, "BASE64")

        vaults.page_size = 1
        client.create_secret("pr-sec-two", "", b"two")
        listed = client.list_secrets()
        self.assertEqual([item.name for item in listed], ["pr-sec-test", "pr-sec-two"])
        found = client.get_secret("pr-sec-two")
        self.assertIsNotNone(found)
        self.assertEqual(found.name, "pr-sec-two")
        self.assertIsNone(client.get_secret("pr-sec-absent"))
        # pagination followed the next page
        pages = [
            call[2].get("page")
            for call in vaults.calls
            if call[0] == "list_secrets"
        ]
        self.assertIn("2", pages)
        list_calls = [call for call in vaults.calls if call[0] == "list_secrets"]
        self.assertTrue(list_calls)
        self.assertNotIn("lifecycle_state", list_calls[0][2])

    def test_list_enriches_summary_with_get_secret_version(self):
        client, vaults, _ = make_client()
        vaults.items["s1"] = SimpleNamespace(
            id="s1", secret_name="active", description="from summary", lifecycle_state="ACTIVE",
            current_version_number=None, vault_id="ocid1.vault.test", time_created=None,
        )
        full = SimpleNamespace(
            id="s1", secret_name="active", description="from full", lifecycle_state="ACTIVE",
            current_version_number=7, vault_id="ocid1.vault.test", time_created=None,
        )
        real_get = vaults.get_secret
        vaults.get_secret = lambda secret_id: SimpleNamespace(data=full)
        try:
            listed = client.list_secrets()
            self.assertEqual(listed[0].current_version_number, 7)
            self.assertEqual(listed[0].description, "from full")
            # get_secret(name) also returns the full object
            found = client.get_secret("active")
            self.assertEqual(found.current_version_number, 7)
        finally:
            vaults.get_secret = real_get

    def test_list_filters_inactive_and_other_vault(self):
        client, vaults, _ = make_client()
        vaults.items["a"] = SimpleNamespace(
            id="a", secret_name="active", description="", lifecycle_state="ACTIVE",
            current_version_number=1, vault_id="ocid1.vault.test", time_created=None,
        )
        vaults.items["b"] = SimpleNamespace(
            id="b", secret_name="deleted", description="", lifecycle_state="DELETING",
            current_version_number=1, vault_id="ocid1.vault.test", time_created=None,
        )
        vaults.items["c"] = SimpleNamespace(
            id="c", secret_name="other", description="", lifecycle_state="ACTIVE",
            current_version_number=1, vault_id="ocid1.vault.other", time_created=None,
        )
        vaults.items["d"] = SimpleNamespace(
            id="d", secret_name="creating", description="", lifecycle_state="CREATING",
            current_version_number=None, vault_id="ocid1.vault.test", time_created=None,
        )
        self.assertEqual(
            [item.name for item in client.list_secrets()], ["active", "creating"]
        )

    def test_get_secret_accepts_creating_and_skips_deleted(self):
        client, vaults, _ = make_client()
        vaults.items["s1"] = SimpleNamespace(
            id="s1", secret_name="creating", description="", lifecycle_state="CREATING",
            current_version_number=1, vault_id="ocid1.vault.test", time_created=None,
        )
        found = client.get_secret("creating")
        self.assertIsNotNone(found)
        self.assertEqual(found.name, "creating")
        self.assertEqual(found.lifecycle_state, "CREATING")
        calls = [c for c in vaults.calls if c[0] == "list_secrets" and c[2].get("name") == "creating"]
        self.assertTrue(calls)
        self.assertNotIn("lifecycle_state", calls[-1][2])

        vaults.items["s2"] = SimpleNamespace(
            id="s2", secret_name="deleting", description="", lifecycle_state="DELETING",
            current_version_number=1, vault_id="ocid1.vault.test", time_created=None,
        )
        self.assertIsNone(client.get_secret("deleting"))

    def test_delete_schedules_secret_deletion(self):
        from datetime import datetime, timezone
        client, vaults, _ = make_client()
        info = client.create_secret("pr-sec-del", "", b"x")
        client.delete_secret(info.id)
        sid, details = vaults.scheduled
        self.assertEqual(sid, info.id)
        self.assertIsNotNone(details.time_of_deletion)
        self.assertIsNotNone(details.time_of_deletion.tzinfo)
        delta = details.time_of_deletion - datetime.now(timezone.utc)
        self.assertGreater(delta.total_seconds(), 24 * 3600)
        self.assertEqual(vaults.items[info.id].lifecycle_state, "SCHEDULING_DELETION")

    def delete_secret(self, secret_id: str) -> None:
        """Schedule secret deletion (2-day retention); retry briefly while CREATING."""
        last_error: Optional[VaultError] = None
        for attempt in range(31):
            try:
                details = self._models.ScheduleSecretDeletionDetails(
                    time_of_deletion=datetime.now(timezone.utc) + timedelta(days=2)
                )
                self._vaults.schedule_secret_deletion(secret_id, details)
                return
            except Exception as exc:  # noqa: BLE001
                wrapped = self._wrap(exc)
                last_error = wrapped
                # a just-created secret is briefly CREATING; OCI rejects deletion until ACTIVE
                if wrapped.status == 409 and wrapped.code == "IncorrectState" and attempt < 30:
                    time.sleep(1)
                    continue
                raise wrapped from None
        raise last_error or VaultError(None, "DeleteFailed")
        client, vaults, secrets = make_client()
        first = b"old value\n"
        second = b"new value with \xff binary"
        info = client.create_secret("pr-sec-test", "", first)
        secrets.contents[(info.id, 1)] = first
        secrets.contents[(info.id, 2)] = second

        self.assertEqual(client.get_value(info.id), (first, 1))
        self.assertEqual(client.get_value(info.id, 1), (first, 1))

        number = client.add_version(info.id, second)
        self.assertEqual(number, 2)
        self.assertEqual(vaults.updated.secret_content.content, base64.b64encode(second).decode())
        self.assertEqual(client.get_value(info.id), (second, 2))

        versions = client.list_versions(info.id)
        self.assertEqual([version.version_number for version in versions], [2, 1])
        self.assertIn("CURRENT", versions[0].stages)
        self.assertEqual(vaults.calls[-1][2]["sort_by"], "VERSION_NUMBER")

    def test_service_errors_map_without_echoing_content(self):
        client, vaults, _ = make_client()
        vaults.fail = FakeServiceError(403, "NotAuthorizedOrNotFound")
        with self.assertRaises(VaultError) as ctx:
            client.list_secrets()
        self.assertEqual(ctx.exception.status, 403)
        self.assertEqual(ctx.exception.code, "NotAuthorizedOrNotFound")
        self.assertNotIn("secret", str(ctx.exception).lower())

        client, vaults, _ = make_client()
        info = client.create_secret("pr-sec-test", "", b"ok")
        secrets_fail = FakeServiceError(404, "VersionNotFound")
        client._secrets.fail = secrets_fail
        with self.assertRaises(VaultError) as ctx:
            client.get_value(info.id, 99)
        self.assertEqual(ctx.exception.status, 404)

    def test_malformed_bundle_is_vault_error(self):
        client, vaults, secrets = make_client()
        info = client.create_secret("pr-sec-test", "", b"x")
        secrets.get_secret_bundle = lambda secret_id, version_number=None: SimpleNamespace(
            data=SimpleNamespace(version_number=1, secret_bundle_content=SimpleNamespace(content="a"))
        )
        with self.assertRaises(VaultError) as ctx:
            client.get_value(info.id)
        self.assertEqual(ctx.exception.code, "MalformedSecretBundle")


if __name__ == "__main__":
    unittest.main()

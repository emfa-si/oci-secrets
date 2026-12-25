# Changelog

## 0.2.0 — 2026-12-25

- Replace the host-Docker file fetcher (`sync.py`, `compose.example.yml`) with the k3s service `oci_secrets`: owner login, list/create/add-version/reveal/download, PROD OCI Vault API-key client, and Kubernetes Secret mirror with unmanaged-Secret protection.
- Add the Spec Kit artifacts in `specs/001-secrets-oci-console/`.
- Add 46 tests, `requirements.txt`, `.env.example`, `scripts/hash_password.py`, and `make run/test`. The PR workflow edit (install requirements, run `make test`) is pending because the writer App lacks `workflows` permission. Deployment proposal requires VPN plus the existing Dionis Mobile client certificate (Traefik TLSOption and public CA Secret).

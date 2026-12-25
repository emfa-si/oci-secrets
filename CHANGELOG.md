# Changelog

## 0.2.0 — 2026-12-25

- Replace the host-Docker file fetcher (`sync.py`, `compose.example.yml`) with the k3s service `oci_secrets`: list/create/add-version/reveal/download, PROD OCI Vault API-key client, and Kubernetes Secret mirror with unmanaged-Secret protection.
- Authentication is OIDC SSO against the Oracle Identity Domain (authorization code + PKCE, ID-token JWKS validation, identity allowlist). No local password, password hash or user database; the earlier local password-hash flow is removed.
- Add the Spec Kit artifacts in `specs/001-secrets-oci-console/`.
- Add 53 tests, `requirements.txt` (including `PyJWT==2.15.1`), `.env.example`, and `make run/test`. The PR workflow edit (install requirements, run `make test`) is pending because the writer App lacks `workflows` permission. Deployment proposal requires VPN plus the existing Dionis Mobile client certificate (Traefik TLSOption and public CA Secret).

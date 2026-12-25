# Changelog

## 0.2.6 — 2026-12-25

- Sync targets use `PATCH` (`application/merge-patch+json`) on managed Secrets so the console needs only the `get/list/create/patch` RBAC set on each named target (no `update` verb). The background mirror reconciles once at startup instead of waiting one full interval.

## 0.2.5 — 2026-12-25

- Add web app icon set and PWA metadata: `apple-touch-icon` 180x180, favicons, 192/512 icons, SVG, `site.webmanifest`, and page-head links/theme-color. Assets are served unauthenticated for iOS Add to Home Screen.

## 0.2.4 — 2026-12-25

- Landing gestures: swipe-left opens the delete confirmation; long-press copies the secret name and shows a "Secret name copied" toast. Detail view: long-press the secret name (card heading and page title) to copy it.

## 0.2.3 — 2026-12-25

- Copy secret value from the landing list (Copy button on the same line, right of the secret name) and from the top of the secret detail view. The value is fetched on click from `GET /secrets/<name>/value?raw=1` with a no-store response and copied via the Clipboard API with a fallback.

## 0.2.2 — 2026-12-25

- Show newly created secrets immediately (list and detail accept CREATING state).
- Landing lists only clickable secret names; filter + `+` opens `/new`; centered Loading… overlay.
- Delete secrets: long-press/swipe-left on landing or red Delete button in detail, with OK/Cancel dialog; schedules OCI Vault deletion (2-day retention) and removes the managed Kubernetes mirror.

## 0.2.0 — 2026-12-25

- Replace the host-Docker file fetcher (`sync.py`, `compose.example.yml`) with the k3s service `oci_secrets`: list/create/add-version/reveal/download, PROD OCI Vault API-key client, and Kubernetes Secret mirror with unmanaged-Secret protection.
- Authentication is OIDC SSO against the Oracle Identity Domain (authorization code + PKCE, ID-token JWKS validation, identity allowlist). No local password, password hash or user database; the earlier local password-hash flow is removed.
- Add the Spec Kit artifacts in `specs/001-secrets-oci-console/`.
- Rename the service resources and URL to `secrets` (`corp-secrets`, `secrets.private.emfa.si`) while the repository and image remain `oci-secrets`; managed Secrets carry `emfa.si/managed-by=secrets`.
- Harden the OIDC callback: automatic Basic/Post client-auth fallback when a client secret is present, trailing-slash tolerant issuer check, safe provider error codes logged and shown in the sign-in error for diagnosis, and no token material in logs.
- MFA each time: OIDC authorization requests carry `prompt=login` by default (`OIDC_PROMPT`, optional `OIDC_MAX_AGE`); the identity-domain sign-on policy must also require MFA each sign-in.
- Console list shows description, state, current version and created time; rich filter with count/no-match state and clear button; inline-JS CSP allowance. Secrets are enriched via GetSecret so `current_version_number` is populated.
- IAM: require `read secret-versions` in `fra11-cmp-k3s`; otherwise opening a secret returns NotAuthorizedOrNotFound.
- Add 57 tests, `requirements.txt` (including `PyJWT==2.15.1`), `.env.example`, and `make run/test`. The PR workflow edit (install requirements, run `make test`) is pending because the writer App lacks `workflows` permission. Deployment proposal requires VPN plus the existing Dionis Mobile client certificate (Traefik TLSOption and public CA Secret).

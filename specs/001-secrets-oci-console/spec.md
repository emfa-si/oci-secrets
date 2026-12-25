# Feature Specification: Secrets OCI console — write, read and mirror PROD OCI Vault secrets

**Feature Branch**: `david/2026-12-25-secrets-oci-console`

**Created**: 2026-12-25

**Status**: Implemented (awaiting founder validation and Dionis cloud provisioning)

**Input**: Javier, 2026-12-25: implement `oci-secrets` as a corporate VPN-only console so he can write and read secrets — including uploading a PEM or a certificate file — in the PROD OCI Vault from his phone without an OCI console MFA login; added secrets must persist in k3s; everything configurable; PROD only.

## Context

`emfa-si/oci-secrets` is the project that fetches named secrets from OCI Vault for containers.
The reviewed `main` (commit `564c45c`, 2026-11-20) only contains a host-Docker file fetcher
using the instance principal; `arch-k3s:CONSTITUTION.md` withdrew that shape (old row 28, no host
Docker, no instance principal from a pod, row 13).

The founder now wants the write and read path in the same repository: a small web console,
reachable only over the WireGuard VPN at `https://secrets.private.emfa.si`, that talks to the
PROD hand-off vault `pr-vau-dionis` (tenancy `emfasi-prod`, region `eu-frankfurt-1`, compartment
`fra11-cmp-k3s`) and mirrors saved secrets into Kubernetes Secrets in k3s.

Writing to OCI needs an OCI identity that does not exist yet. That is a cloud requirement for
Dionis, tracked as an `emfa-si/tasks` issue; this repository holds the service and the manifests
proposal, not a credential.

## User Scenarios & Testing

### User Story 1 - Write a secret from the phone over VPN (Priority: P1)

Javier is on his iPhone connected to the WireGuard mesh, opens the console, signs in through Oracle
Identity Domain SSO with a real non-root Oracle user (the app stores no password), and either creates a new vault secret or adds a new version
to an existing one by pasting text or choosing a file (for example a GitHub App `.pem`).
The service base64-encodes the bytes for OCI, writes them to the configured PROD vault, and never
shows or logs the value again after submission; it reports the version number and the k3s mirror
result.

**Why this priority**: Replacing the OCI console MFA upload flow is the request.

**Independent Test**: Start the service with a fake vault and drive login → create secret → add
version → read the stored bytes; verify the file bytes round-trip exactly.

**Acceptance Scenarios**:

1. **Given** a logged-in owner and a valid alphabet name that does not exist, **When** he submits the create form with pasted text, **Then** the vault receives that exact UTF-8 content and the page shows the secret without revealing the value.
2. **Given** a `.pem` file upload, **When** he creates or updates a secret, **Then** the stored bytes equal the file bytes exactly, including newlines and trailing newline.
3. **Given** an existing secret, **When** he submits a new version, **Then** a new version is added and the latest version number increases.
4. **Given** a write fails in OCI, **When** the page returns, **Then** the HTTP status is an error class (not 2xx), the message contains no secret value, and the form is offered again empty.

### User Story 2 - List and read secrets, including download (Priority: P1)

After login the owner sees every active secret in the configured vault with metadata (name,
description, lifecycle state, current version), opens one and reveals the latest or a selected
version, and downloads the value as a file. List and reveal responses are marked `no-store`.

**Why this priority**: The request includes reading, and verifying a rotation needs the round trip.

**Independent Test**: Pre-seed a fake vault and verify the list never includes values, reveal
returns the exact bytes, version selection works, and unauthenticated requests are refused.

**Acceptance Scenarios**:

1. **Given** a secret with two versions, **When** the detail page is requested, **Then** both versions appear and neither value appears in the HTML.
2. **Given** a reveal request for version 1, **Then** the response body is exactly that version's bytes and is sent with `Cache-Control: no-store`.
3. **Given** `?download=1`, **Then** the response has `Content-Disposition: attachment` and the same bytes.
4. **Given** no session cookie, **When** any page other than `/healthz` and `/login` is requested, **Then** it redirects to login (GET) or answers 401 (POST) and touches no vault data.

### User Story 3 - Persist added secrets in k3s (Priority: P2)

When a secret is so written, the service mirrors its current version into a Kubernetes Secret in
the configured mirror namespace (`corp-secrets` in the deployment) under the same name with
key `value`; optional explicit targets can name another namespace, Secret name and key.
A periodic reconcile repeats the mirror so drift or an earlier failure converges. A pre-existing
Secret that is not labelled `emfa.si/managed-by: secrets` is never overwritten.

**Why this priority**: The founder asked that added secrets persist in k3s.

**Independent Test**: With a fake vault and a fake Kubernetes API, verify create/update upsert,
managed-label protection, and reconcile of a target whose Secret is missing.

**Acceptance Scenarios**:

1. **Given** a successful vault create with a mirror namespace configured, **When** the response returns, **Then** the Kubernetes Secret exists with the decoded value under `value`, the managed label and a `rotated-at` annotation.
2. **Given** an existing Secret in the mirror namespace without the managed label, **When** mirroring, **Then** it is left byte-identical and the mirror status reports a conflict.
3. **Given** the mirror fails, **When** the vault write succeeded, **Then** the vault write stands, the page shows a warning and the next reconcile retries.
4. **Given** no mirror namespace and no targets, **Then** no Kubernetes call is made.

### User Story 4 - Safe SSO access from the VPN (Priority: P2)

The route is private (`secrets.private.emfa.si`), carries the `vpn-only` middleware, requires
the existing Dionis Mobile client certificate, and uses a DNS-01 certificate. Login is OIDC
authorization-code + PKCE against the **Oracle Identity Domain**: no user password, hash or user
database is stored in the application. The ID token is verified against the provider JWKS
(signature, issuer, audience, expiry, nonce), the signed `state` cookie is single-use, and the
identity claim must match `OIDC_ALLOWED_USERS`. Mutating posts require a CSRF token; every required
setting is validated at startup and a missing one stops the process.

**Why this priority**: A write console for PROD secrets must fail closed and use the company's
Oracle identity as the single source of authentication.

**Independent Test**: Unit tests for OIDC state/PKCE/ID-token validation, allowlist, session
tampering/expiry, CSRF rejection and startup config validation; manifest review for the VPN+mTLS
route.

**Acceptance Scenarios**:

1. **Given** a missing `OIDC_ISSUER`, `OIDC_CLIENT_ID`, `OIDC_REDIRECT_URI`, `OIDC_ALLOWED_USERS` or `SESSION_SECRET`, **When** the process starts, **Then** it exits non-zero and prints only the variable name.
2. **Given** an authorization callback with a missing/expired/mismatched `state`, **Then** it is refused with 400 and no session is issued.
3. **Given** a returned ID token with a wrong signature, issuer, audience, expired `exp` or wrong `nonce`, **Then** the callback is refused and no session is issued.
4. **Given** an ID token for an identity not in `OIDC_ALLOWED_USERS`, **Then** the callback answers 403.
5. **Given** a valid login, **Then** the session cookie is `HttpOnly`, `SameSite=Lax` and `Secure` unless `COOKIE_SECURE=false` explicitly.
6. **Given** a POST without the CSRF field, **Then** it is refused with 403 and the vault is not called.

### Edge Cases

- Secret name not matching the configured pattern, or already existing on create: 400 or 409 with a static message.
- Both text and file supplied, or neither: 400.
- Upload or text larger than `MAX_UPLOAD_BYTES`: 413.
- Secret has no current version yet (CREATING): detail page renders and reveal returns readable error.
- OCI returns not found, conflict, unauthorized or unavailable: mapped to 404, 409, 502/403 as appropriate; content never enters the message or log.
- Mirror target names a vault secret that does not exist: mirror status shows an error; other targets still reconcile.
- Kubernetes API returns 401/403/409/500: reported in mirror status, no retry loop tighter than the configured interval.
- Unicode text, CRLF, binary files and empty content (rejected) are all defined.
- OIDC discovery unavailable or token exchange fails: 502 sign-in error, nothing leaked in the message or logs; the authorization `code` and `state` query string are never logged.
- OAuth provider returns `error=access_denied`: 401 with a static message.
- `OIDC_ALLOWED_USERS` is empty or whitespace: startup config error naming the variable only.

## Requirements

### Functional Requirements

- **FR-001**: The service MUST read its OCI connection from environment: `OCI_REGION` (default `eu-frankfurt-1`), `OCI_TENANCY_OCID`, `OCI_USER_OCID`, `OCI_FINGERPRINT`, `OCI_KEY_FILE`, `OCI_VAULT_OCID`, `OCI_COMPARTMENT_OCID`, `OCI_KEY_OCID`; missing or unreadable required values MUST stop startup with exit 2.
- **FR-002**: It MUST list only secrets in the configured vault and compartment, sorted by name.
- **FR-003**: It MUST create a vault secret with a validated name, optional description, and base64-encoded content; new bookkeeping uses the configured key OCID.
- **FR-004**: It MUST add a new version to an existing vault secret by the same encoding path.
- **FR-005**: It MUST fetch the current version or a named version's bytes, decoding base64, and return the version number.
- **FR-006**: It MUST accept either pasted text (UTF-8) or one uploaded file for the value; reject both or neither; reject values over `MAX_UPLOAD_BYTES` (default 1048576).
- **FR-007**: It MUST NOT log, echo back after submission, or include secret values in list or error responses; only the explicit reveal/download responses return the bytes.
- **FR-008**: The list and create forms MUST be usable on a phone with no JavaScript; HTML carries a viewport meta tag and the form controls are single-column.
- **FR-009**: Authentication MUST be OIDC SSO against the Oracle Identity Domain using Authorization Code + PKCE (S256): `GET /login` and unauthenticated pages redirect straight to `GET /auth/login` (no custom login form); `GET /auth/login` sets a signed short-lived state/nonce/verifier cookie and redirects to the configured Oracle authorization endpoint with `state`, `nonce`, `code_challenge` and `prompt=login` by default (forcing Oracle re-authentication/MFA each authorization); `GET /auth/callback` verifies the state cookie, exchanges the code at the token endpoint (public client PKCE by default; optional confidential client secret via `OIDC_TOKEN_AUTH_METHOD`), validates the ID token RFC 7636/7519 (JWKS signature, `iss`, `aud`, `exp`, `nonce`) and enforces `OIDC_ALLOWED_USERS` across `email`, `preferred_username`, `user_name`, `upn` or `sub`. No password, password hash or user database may exist in the application.
- **FR-010**: On successful SSO the service MUST issue a signed session cookie (`SESSION_SECRET`, minimum 32 characters) containing the Oracle identity, with `SESSION_TTL_SECONDS` (default 43200), `HttpOnly`, `SameSite=Lax`, and `Secure` unless `COOKIE_SECURE=false`. OAuth state cookies MUST expire after 600 seconds and the callback query (`code`, `state`) MUST NOT be written to logs.
- **FR-011**: All authenticated POSTs MUST require a CSRF token derived from the session; missing or mismatched token returns 403 and makes no vault or Kubernetes call.
- **FR-012**: `GET /healthz` MUST answer 200 `ok` without authentication; every other route requires a session.
- **FR-013**: Responses MUST include `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, a restrictive `Content-Security-Policy`, and `Cache-Control: no-store` on authenticated pages.
- **FR-014**: If `K8S_MIRROR_NAMESPACE` is set, every vault secret is mirrored there under the same name, key `value`, label `emfa.si/managed-by: secrets`, annotation `emfa.si/rotated-at` (UTC date), and optional target labels; `K8S_SYNC_TARGETS` JSON may add explicit `{secret, namespace, name, key}` targets.
- **FR-015**: Mirroring MUST create the Secret if absent, update it if it already carries the managed label, refuse (and report) if it exists without that label, and never delete a Secret.
- **FR-016**: A successful vault write MUST trigger a mirror of that secret immediately; a background loop MUST reconcile all configured mirror targets every `K8S_SYNC_INTERVAL_SECONDS` (default 300, minimum 30).
- **FR-017**: A mirror failure MUST NOT undo or mask a successful vault write; the UI reports the warning and the mirror status for the secret.
- **FR-018**: All configuration MUST come from environment variables, documented in `.env.example`, with no secret values committed; `SECRET_NAME_PATTERN` (default `^[A-Za-z0-9][A-Za-z0-9._-]{0,199}$`) and `ALLOWED_SECRET_PREFIX` (default empty) are configurable.
- **FR-019**: The repository MUST ship a test suite run by `make test`, a `make run` target, and a Dockerfile buildable for `linux/arm64`; CI MUST run the same `make test`.
- **FR-020**: The deployment MUST be proposed for namespace `corp-secrets` at `secrets.private.emfa.si` with the `vpn-only` middleware, DNS-01 certificate, Pod Security restricted and a default-deny network policy; deployment requires the Dionis task for the PROD OCI identity and the two T1-P Secrets.
- **FR-021**: The IngressRoute MUST also require a TLS client certificate verified against the existing Dionis Mobile CA (`TLSOption` with `RequireAndVerifyClientCert`, CA certificate in Secret `corp-secrets-client-ca` under `ca.crt`), so the iPhone's existing `dionis-mobile-client-iphone` identity is accepted and a client without it fails the TLS handshake while the VPN restriction remains. The CA private key and the phone's client private key MUST NOT be copied into the cluster, Git or a transcript.

### Key Entities

- **Vault secret**: name, OCID, description, lifecycle state, current version number, time created/updated.
- **Secret version**: version number, stages (`CURRENT`, `LATEST`), created time, content bytes.
- **Mirror target**: vault secret name, Kubernetes namespace, Secret name, key (default `value`), optional labels.
- **Mirror status**: target, state (`ok`, `conflict`, `error`), timestamp, short error class (never a value).

## Success Criteria

- **SC-001**: A text secret, a PEM file secret and a new version all round-trip through tests with exact byte equality.
- **SC-002**: No test finds a secret value in list HTML, form-failure HTML, error messages or log records.
- **SC-003**: `make test` passes from a clean checkout with the declared requirements installed.
- **SC-004**: Unauthenticated GET/POST, bad CSRF, tampered OIDC state/nonce/ID tokens and non-allowlisted identities are refused by automated tests.
- **SC-005**: Mirror tests prove managed create/update, unmanaged refusal, and reconcile retry.
- **SC-006**: Starting with the minimum environment fails before binding a port; starting with a complete test environment answers `/healthz` 200.
- **SC-007**: Deployment verification shows a mesh request without a client certificate is refused at TLS and the same request with the registered phone identity succeeds; no CA or client private key is stored in the repository.

## Assumptions

- OCI identity: the service uses an OCI IAM user API key stored in a T1-P Kubernetes Secret, mounted as a file; this requires the arch-k3s Constitution review trigger for row 13 and a founder/CTO decision recorded before deployment. The Dionis task carries the exact IAM objects and Secret shape.
- PROD only: the deployment pins region `eu-frankfurt-1`, vault `pr-vau-dionis` and compartment `fra11-cmp-k3s`; the code itself has no environment switch.
- Single owner account; no multi-user roles or audit database in v1. The Oracle user signs in through the OCI Identity Domain (OIDC); the recorded PROD non-root identity is `pr-fra-usr-dionis` (`docs/oci-identities.md`), and the task tells Dionis to confirm the exact claim value for `OIDC_ALLOWED_USERS`. OCI Vault holds the values of record; Kubernetes Secrets are the cluster copy.
- The app stores no credentials for the user; it holds only a signed session cookie. An OIDC client secret is stored only in a Kubernetes Secret if Oracle requires a confidential client; a public PKCE client is preferred so no client secret exists.
- The client certificate is the existing `dionis-mobile-client-iphone` identity from `Dionis Mobile CA`, already installed on Javier's iPhone for the Dionis mobile gateway (`docker-dionis:docs/mobile-gateway.md`, CA SHA-256 `e427b8c4b6d45ec19ff38a27df80ea2f2f58fcb190a7d9580a985d7f248ff2de`). Reuse only needs the public CA certificate on the Traefik side; the client key stays on the phone.
- The console is behind Traefik TLS; the app itself listens on plain HTTP inside the pod.
- Existing `sync.py` host-Docker file fetch is superseded by the mirror; no live consumer exists for it (measured: no `oci-secrets`/`secrets-sync` reference in arch-k3s apps).

## Out of Scope

- Deleting secrets or versions, rotation scheduling, generating values.
- User management, local passwords, passkeys/WebAuthn, role-based access inside the app (one Oracle user allowlist gates the whole console).
- Editing secret descriptions without changing content.
- Reading the OCI API key or any Kubernetes Secret into the UI.
- Any DEV/PRE tenancy.

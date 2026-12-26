# oci-secrets — PROD OCI Vault console and k3s secret mirror

> **Retired 2026-12-25.** This service has no deployment target. The founder retired the k3s
> `corp-secrets` console, its OCI vault path and the `secrets.private.emfa.si` route; a secret
> now goes from the phone to the Mini intake on the Dionis Mobile gateway
> (`emfa-si/arch-k3s:docs/discussions/2026-12-25-secrets-mini-intake-only.md`). This repository
> is kept as an archived record; nothing in the estate builds or deploys it.

Classification: Public

A small web console to list, write and read secrets in the PROD OCI Vault (`pr-vau-dionis`, tenancy `emfasi-prod`, `eu-frankfurt-1`) from a phone on the WireGuard VPN, authenticated by Oracle Identity Domain SSO (OIDC, no password stored by the app), and to mirror saved secrets into Kubernetes Secrets in k3s. It holds no secret values in Git; the vault is the store and the cluster Secrets are copies.

## Map

| Path | What it is |
|:---|:---|
| [oci_secrets/](oci_secrets/) | Service package: config, auth, OCI Vault client, Kubernetes client, mirror, web UI. |
| [tests/](tests/) | Unit and HTTP tests, run by `make test`. |
| [specs/001-secrets-oci-console/](specs/001-secrets-oci-console/) | Spec, plan and task list for this feature. |
| [.env.example](.env.example) | Every environment variable with placeholder values. |
| [Dockerfile](Dockerfile) | `linux/arm64` image entrypoint (`python -m oci_secrets`). |
| [Makefile](Makefile) | `run`, `test`, `build` and `docker` targets. |
| [CHANGELOG.md](CHANGELOG.md) | Change record. |

## What does not live here

- OCI API keys, OIDC client secrets or secret values; they are T1-P live objects in the cluster (`corp-secrets-protected-oci`, `corp-secrets-protected-oidc`) and are listed by name in `arch-k3s:docs/secrets-inventory.md`. The IdP OAuth app and IAM identity live in `emfasi-prod` and are created by Dionis per `emfa-si/tasks#60`.
- The deployed Kubernetes manifests and hostname registry row; they belong in `arch-k3s:apps/corp-secrets/` and `arch-k3s:docs/hostnames.md` and are proposed in the task linked from this repository.
- The PROD OCI IAM user, group, policy and Terraform declaration; those live in `iac-oci-estate` and are created by the Dionis task.
- The human password manager; [Vaultwarden](https://github.com/emfa-si/arch-k3s/blob/main/docs/vaultwarden.md) holds the founder's copy of record.

## Changing this repository

Any agent whose GitHub App installation holds write permission commits and merges to `main`; no pull request by default. A branch `<agent>/<YYYY-MM-DD>-<slug>` (STD-01) is for trying or testing something, merged to `main` once a human has validated it. Founder-only decisions stay with the founder.

## What it does

- `GET /healthz` — unauthenticated 200 `ok` for probes.
- Public static assets (unauthenticated, `Cache-Control: public, max-age=86400`): `/apple-touch-icon.png` (180x180), `/apple-touch-icon-precomposed.png`, `/favicon.ico`, `/favicon-32x32.png`, `/favicon-16x16.png`, `/icon.svg`, `/icon-192.png`, `/icon-512.png`, `/site.webmanifest`. Every page head links the icon, `apple-touch-icon`, manifest and `theme-color` so iOS **Add to Home Screen** uses the lock icon/name `secrets`.
- `GET /login` and unauthenticated pages redirect straight to the Oracle Identity Domain default SSO page via `GET /auth/login` (authorization code + PKCE with `prompt=login`, signed state/nonce cookie); there is no custom login form. `GET /auth/callback` exchanges the code, verifies the ID token signature/issuer/audience/nonce against the provider JWKS, checks the identity allowlist (`OIDC_ALLOWED_USERS`) and sets a signed `HttpOnly` session cookie. No local password, user database or password hash exists. Oracle keeps its own SSO session, so an active sign-in returns without re-entering credentials.
- `GET /` — list secret names (clickable) with a **Copy** button on the same line (value fetched on click); long-press a row to copy the secret name (toast), swipe left to open the delete confirmation; free-text filter and a + button leading to `GET /new`; values never appear in the list HTML.
- `GET /new` — create-secret form.
- `POST /secrets` — create a secret from pasted text or one uploaded file (for example a GitHub App `.pem`).
- `GET /secrets/<name>` — metadata, version list, mirror status, add-version form; long-press the secret name to copy it.
- `POST /secrets/<name>/versions` — add a new version from text or file upload.
- `GET /secrets/<name>/value?version=N` — reveal or download (`download=1`) a version.
- `GET /secrets/<name>/value?raw=1` — authenticated plain-text current value used by the **Copy** buttons on the list and detail pages.
- `POST /secrets/<name>/delete` — schedule the vault secret for deletion (OCI retention, 2 days) and delete its managed Kubernetes mirror Secret; landing exposes this by long-press or swipe-left with an OK/Cancel dialog and the detail page has a red **Delete secret** button.

OCI Vault content is always `BASE64` on the wire; the service encodes submitted bytes and decodes on read so a PEM round-trips byte-identically. Values are never logged, never echoed after a failed write and never included in an error page.

When `K8S_MIRROR_NAMESPACE` is set, every saved secret is also upserted into a Kubernetes Secret in that namespace (same name, key `value`, labels `emfa.si/managed-by=secrets`, annotations `emfa.si/vault-secret` and `emfa.si/rotated-at`). `K8S_SYNC_TARGETS` adds explicit mappings to other namespaces/keys. The mirror refuses to overwrite or delete any Secret that does not carry the managed label; deleting a vault secret removes its managed mirror Secret. A mirror failure leaves the vault write in place and is shown on the secret page.

## Prerequisites

- Python 3.11+ (the image uses 3.12).
- Network access to the PROD OCI Vault API (`oci.*.oraclecloud.com` on 443).
- An OCI IAM user with an API key and a policy granting the Vault and secret-bundle rights in compartment `fra11-cmp-k3s`.
- In k3s: namespace `corp-secrets`, the two T1-P Secrets described below, and RBAC for the mirror namespace.

## Quickstart

```sh
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
# fill .env with the OIDC issuer/client id/allowlist and OCI identifiers; then:
make run
make test
```

Open `http://127.0.0.1:8080/` locally; in the cluster it is served at
`https://secrets.private.emfa.si` (WireGuard only) through Traefik.

## Environment

| Variable | Required | Default | Meaning |
|:---|:---|:---|:---|
| `OIDC_ISSUER` | yes | — | Oracle Identity Domain issuer URL. |
| `OIDC_CLIENT_ID` | yes | — | OAuth client id registered in the Oracle Identity Domain. |
| `OIDC_CLIENT_SECRET` | no | — | Set only for a confidential client; prefer a public PKCE client (no secret stored). |
| `OIDC_REDIRECT_URI` | yes | — | `https://secrets.private.emfa.si/auth/callback`. |
| `OIDC_ALLOWED_USERS` | yes | — | Comma-separated allowlist matched against `email`, `preferred_username`, `user_name`, `upn` or `sub`. |
| `OIDC_SCOPES` | no | `openid profile email` | Authorization request scopes. |
| `OIDC_TOKEN_AUTH_METHOD` | no | `auto` | `auto`, `basic`, `post` or `none`. |
| `OIDC_ALGORITHMS` | no | `RS256` | Allowed ID-token signing algorithms. |
| `OIDC_PROMPT` | no | `login` | OIDC `prompt` value; `login` forces the Oracle login/MFA page on every authorization. Empty disables. |
| `OIDC_MAX_AGE` | no | — | Optional `max_age` in seconds (`0` forces fresh authentication). |
| `OIDC_DISCOVERY_URL` | no | issuer + `/.well-known/openid-configuration` | Discovery document override. |
| `OIDC_AUTHORIZATION_URL` | no | discovered / Oracle default | Authorization endpoint override. |
| `OIDC_TOKEN_URL` | no | discovered / Oracle default | Token endpoint override. |
| `OIDC_JWKS_URL` | no | discovered / Oracle default | JWKS endpoint override. |
| `SESSION_SECRET` | yes | — | HMAC key for session and OAuth-state cookies; at least 32 characters. |
| `SESSION_TTL_SECONDS` | no | `43200` | Session lifetime; minimum 60. |
| `COOKIE_SECURE` | no | `true` | Add `Secure` to the cookies; set only for local HTTP tests. |
| `BIND_ADDRESS` | no | `0.0.0.0` | Listener address inside the pod. |
| `PORT` | no | `8080` | Listener port. |
| `MAX_UPLOAD_BYTES` | no | `1048576` | Maximum value size for text or file. |
| `SECRET_NAME_PATTERN` | no | `^[A-Za-z0-9][A-Za-z0-9._-]{0,199}$` | Allowed secret names. |
| `ALLOWED_SECRET_PREFIX` | no | empty | Optional required name prefix. |
| `OCI_REGION` | no | `eu-frankfurt-1` | PROD region. |
| `OCI_TENANCY_OCID` | yes | — | OCI tenancy OCID. |
| `OCI_USER_OCID` | yes | — | IAM service user OCID. |
| `OCI_FINGERPRINT` | yes | — | API key fingerprint. |
| `OCI_KEY_FILE` | yes | — | Path to the API private key (mounted Secret file). |
| `OCI_VAULT_OCID` | yes | — | Vault OCID (`pr-vau-dionis`). |
| `OCI_COMPARTMENT_OCID` | yes | — | Compartment OCID (`fra11-cmp-k3s`). |
| `OCI_KEY_OCID` | yes | — | KMS key OCID used for new secrets (`pr-key-dionis`). |
| `K8S_MIRROR_NAMESPACE` | no | empty | Mirror every vault secret here under the same name and key `value`. |
| `K8S_SYNC_TARGETS` | no | `[]` | JSON list of `{secret, namespace, name, key, labels}` extra targets. |
| `K8S_SYNC_INTERVAL_SECONDS` | no | `300` | Background reconcile interval; minimum 30. |
| `K8S_API_URL` | no | in-cluster service | Override the Kubernetes API base URL. |
| `K8S_TOKEN_FILE` | no | serviceaccount token | ServiceAccount token path. |
| `K8S_CA_FILE` | no | serviceaccount CA | API CA bundle path. |
| `K8S_TIMEOUT_SECONDS` | no | `10` | Kubernetes API request timeout. |

## Deployment shape (proposed)

- Namespace `corp-secrets` (domain `corp`), Pod Security restricted, default-deny network policy with DNS, internet egress excluding private ranges (OCI API), API-server egress 443/6443, and ingress only from Traefik.
- Name `secrets.private.emfa.si` in `arch-k3s:docs/hostnames.md`, `IngressRoute` carrying the `vpn-only` middleware and `TLSOption` `secrets-mtls` (`RequireAndVerifyClientCert`), `Certificate` issued by `letsencrypt-dns`.
- **Double control:** WireGuard (`vpn-only`) plus an mTLS client certificate verified against the existing Dionis Mobile CA. The CA certificate is public and lives in Secret `corp-secrets-client-ca` (key `ca.crt`); the CA private key and the phone's `dionis-mobile-client-iphone` private key never enter the cluster or Git. The phone already holds that client identity for the Dionis mobile gateway.
- Live T1-P Secrets, created by the operator, never committed:
  - `corp-secrets-protected-oidc`: `OIDC_ISSUER`, `OIDC_CLIENT_ID`, `OIDC_ALLOWED_USERS`, `SESSION_SECRET`, optional `OIDC_CLIENT_SECRET` and endpoint overrides. The OAuth app is an Oracle Identity Domain application owned by Dionis.
  - `corp-secrets-protected-oci`: `OCI_TENANCY_OCID`, `OCI_USER_OCID`, `OCI_FINGERPRINT`, `OCI_VAULT_OCID`, `OCI_COMPARTMENT_OCID`, `OCI_KEY_OCID`, and `key.pem` mounted at `/run/oci/key.pem` (the API private key).
- Mirror RBAC: `ServiceAccount/secrets` needs `get/list/create/update/patch` on `secrets` in `corp-secrets` only for the mirror namespace; broader targets require an explicit RoleBinding per namespace.

The exact `arch-k3s` patch (including `tlsoption.yaml`, the `vpn-only` middleware and the `secrets.private.emfa.si` hostnames row) and the OCI IAM + CA Secret + T1-P Secrets task are tracked in `emfa-si/tasks`.

## What is verified and what is not

Verified with the canonical command (`python3 -m unittest discover -s tests -t . -v`, `make test` target): 57 tests cover config validation, OIDC state/PKCE/ID-token verification/allowlist, session/CSRF, OCI SDK wrapper against fake clients, Kubernetes client against a local HTTP stub, mirror behaviour, and the web app end to end over a real local HTTP server including exact PEM/binary round-trips and log redaction.

Not verified in this container: a live OCI Vault call (no OCI session), an image build (no Docker), and the cluster deployment (no cluster credentials at implementation time). Those are proved by the Dionis task and after the image is built and pinned by digest.

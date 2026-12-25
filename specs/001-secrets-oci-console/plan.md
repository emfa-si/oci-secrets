# Implementation Plan: Secrets OCI console

**Branch**: `david/2026-12-25-secrets-oci-console` | **Date**: 2026-12-25 | **Spec**: [spec.md](spec.md)

## Summary

Replace the rejected host-Docker file fetcher with a single Python service that serves a
server-rendered web console for the PROD OCI Vault (`pr-vau-dionis`), authenticates the owner
through Oracle Identity Domain OIDC SSO (authorization code + PKCE, ID-token JWKS validation,
allowlist, signed session cookie), writes text or uploaded file bytes as new secrets and
new versions, reveals and downloads values on demand, and mirrors every saved secret into
Kubernetes Secrets in k3s (configured namespace plus optional explicit targets).
Deployment is proposed as `apps/corp-oci-secrets` in `arch-k3s` at
`https://oci-secrets.private.emfa.si` (WireGuard only); the OCI IAM identity and the two T1-P
Secrets are a task for Dionis.

## Technical Context

**Language/Version**: Python 3.12 (image `python:3.12-slim`); tests compatible with Python 3.11+.

**Primary Dependencies**: `oci==2.192.0` for OCI Vault SDK and `PyJWT==2.15.1` for ID-token
signature verification (transitive dependency of the OCI SDK, pinned explicitly); everything else is
the Python standard library (`http.server`, `urllib`, `hashlib`, `hmac`, `email` multipart parser).
No web framework, no database, no Kubernetes client library.

**Storage**: OCI Vault is the source of truth. Optional Kubernetes Secrets mirror in k3s (etcd,
encrypted at rest). No PVC and no local state beyond in-memory mirror status.

**Testing**: `python3 -m unittest discover -s tests -v` (`make test`), real HTTP server on an
ephemeral local port with fake vault/Kubernetes clients; OCI SDK wrapper tested with injected fake
clients; Kubernetes HTTP client tested against a local stub server.

**Target Platform**: Linux arm64 container in k3s (`corp-oci-secrets`), behind Traefik TLS.

**Project Type**: Web service (single project).

**Constraints**: zero cost; no Docker build locally; no secret values in Git, logs, error pages or
tests; Pod Security restricted; VPN-only ingress; one owner; must fail closed on missing config.

**Scale/Scope**: single user, tens of secrets, a handful of periodic mirror targets.

## Constitution Check

The repository constitution (`.specify/memory/constitution.md`) requires:

- SDD cycle: spec (this feature), plan, tasks, implementation, tests. **Pass.**
- TDD: tests under `tests/`, `make test` canonical. **Pass** (tests committed with implementation).
- Security-first secrets: no secret in code/config; `.env.example` lists every variable with
  placeholders; `.env` ignored; startup validates required environment. **Pass.**
- Workflow: `make run` and `make test` in the root Makefile; README has prerequisites, quickstart
  and architecture. **Pass.**

Note: `arch-k3s:CONSTITUTION.md` row 13 ("no workload holds an OCI identity") has the review
trigger "when a workload needs an OCI API". This feature does exactly that, so the arch-k3s patch
and the Dionis task must record the new decision before deployment; no OCI API key is created by
this repository. The 2026-11-20 host-Docker/instance-principal design is retired, not extended.

## Project Structure

```text
oci_secrets/
├── __init__.py
├── __main__.py          # entrypoint: config, clients, mirror thread, HTTP server
├── config.py            # env parsing and validation (no secret values in errors)
├── auth.py              # signed session/OAuth-state cookies, PKCE challenge, CSRF
├── oidc.py              # OIDC discovery, authorization URL, token exchange, JWKS/ID-token validation
├── vault.py             # SecretInfo/VersionInfo, VaultClient protocol, OciVaultClient
├── k8s.py               # in-cluster Kubernetes Secret upsert client (stdlib urllib)
├── mirror.py            # configured mirror namespace/targets, reconcile, background loop
└── web.py               # Request/Response, App routing, HTML pages, BaseHTTPRequestHandler
tests/
├── test_auth.py
├── test_config.py
├── test_oidc.py
├── test_k8s.py
├── test_mirror.py
├── test_vault.py
└── test_web.py
specs/001-secrets-oci-console/
├── spec.md
├── plan.md
└── tasks.md
Dockerfile
Makefile
requirements.txt
.env.example
README.md
CHANGELOG.md
```

**Structure Decision**: Single Python package at the repository root, matching the existing flat
layout (`sync.py` was one file), but split by responsibility so each part is testable without a
cluster or OCI session. Legacy `sync.py` and `compose.example.yml` are removed; their safe
behaviour (atomic writes, keep last good on failure, never log contents) carries into `k8s.py`
and `mirror.py`.

## Design Decisions

- **Auth**: Oracle Identity Domain OIDC authorization code + PKCE; the app stores no password,
  password hash or user database. It redirects to the Oracle IdP (which owns MFA), verifies the
  ID token via JWKS/issuer/audience/expiry/nonce, enforces `OIDC_ALLOWED_USERS`, and issues only a
  HMAC-signed session cookie (identity, expiry, nonce) with CSRF derived from the nonce. A public
  PKCE client is preferred (no client secret); if Oracle requires a confidential client the secret
  lives only in a Kubernetes Secret. The authorization code and state are never logged.
- **Base64**: OCI Vault content is always `BASE64`. The UI accepts raw text/file bytes and handles
  encoding/decoding so a PEM arrives byte-identical.
- **Image**: `requirements.txt` pins `oci==2.192.0` and `PyJWT==2.15.1`; existing arm64 workflow keeps building on
  push to `main`. `Dockerfile` runs as uid 10001 with read-only root compatible layout (no writes
  except none needed; Python needs no writable path).
- **k3s mirror**: optional `K8S_MIRROR_NAMESPACE` mirrors all vault secrets under the same name;
  `K8S_SYNC_TARGETS` adds explicit mappings. Safety: only update Secrets labelled
  `emfa.si/managed-by: oci-secrets`; never delete. Mirror failures are reported, never fatal to the
  vault write.
- **Errors**: map OCI 404/409/401/403/5xx and Kubernetes errors to static messages; log only
  method, route, status and exception class; no content or token in logs.
- **Deployment**: arch-k3s patch adds `apps/corp-oci-secrets` (namespace, SA, RBAC for its own
  mirror namespace, deployment, service, TLSOption for mTLS, certificate, ingressroute with
  `vpn-only` middleware, netpol), `apps/kustomization.yaml` and the `docs/hostnames.md` row.
  Live T1-P objects created by Dionis: `corp-oci-secrets-protected-oidc` (Oracle Identity Domain
  OIDC issuer/client id/allowlist, `SESSION_SECRET`, optional client secret),
  `corp-oci-secrets-protected-oci` (OCI API key + identifiers) and
  `corp-oci-secrets-client-ca` (public Dionis Mobile CA certificate for mTLS).

## Complexity Tracking

No constitution violations inside this repository. The OCI identity requirement is an
arch-k3s-level decision tracked in the proposal and Dionis task, not a silent exception.

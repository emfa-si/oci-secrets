# Tasks: Secrets OCI console

**Input**: [spec.md](spec.md), [plan.md](plan.md)

## Phase 1: Setup

- [x] T001 Add `requirements.txt` (`oci==2.192.0`), update `Dockerfile` to `python:3.12-slim` with the package entrypoint and uid 10001.
- [x] T002 Add `.env.example` listing every environment variable with placeholder values and no real secrets.
- [x] T003 Update `Makefile` with `run`, `test`, `build`, `docker` targets; keep `test` the canonical full suite.
- [ ] T004 Fix `.github/workflows/pr-tests.yml` to install `requirements.txt` and run `make test` — blocked: the writer App cannot push workflow file edits (needs GitHub `workflows` permission).

## Phase 2: Foundation

- [x] T005 Implement `oci_secrets/config.py`: env parsing, validation, fail-closed messages that name variables only.
- [x] T006 Implement `oci_secrets/auth.py` and `oci_secrets/oidc.py`: signed session/OAuth-state cookies, PKCE, CSRF derivation, OIDC discovery/authorization/token exchange/JWKS ID-token validation and identity allowlist.
- [x] T007 Implement `oci_secrets/vault.py`: `SecretInfo`, `VersionInfo`, `VaultError`, `VaultClient` protocol and `OciVaultClient` with base64 encode/decode and pagination.
- [x] T008 Implement `oci_secrets/k8s.py`: in-cluster API GET/create/update Secret, managed-label guard, CA/token loading.
- [x] T009 Implement `oci_secrets/mirror.py`: mirror namespace and explicit targets, reconcile one/all, status map, background thread.
- [x] T010 Implement `oci_secrets/web.py`: App request routing, OIDC login/callback/logout, list, create, detail, add version, reveal/download, error mapping, security headers, mobile HTML.
- [x] T011 Implement `oci_secrets/__main__.py`.

## Phase 3: Tests (written with the implementation, TDD order per task)

- [x] T012 `tests/test_config.py`: minimal good env, each missing required variable, unreadable key file, bad JSON targets, invalid OIDC settings, no values echoed.
- [x] T013 `tests/test_auth.py` and `tests/test_oidc.py`: session/OAuth-state round-trip/expiry/tamper, PKCE, OIDC discovery, token exchange auth methods, real JWKS ID-token validation (skip if PyJWT absent), CSRF, allowlist.
- [x] T014 `tests/test_vault.py`: list/get/create/add version/get value with injected fake SDK clients and fake models; base64 round-trip; error mapping.
- [x] T015 `tests/test_k8s.py`: local HTTP stub verifies base64 payload, labels, annotations, conflict refusal, token header.
- [x] T016 `tests/test_mirror.py`: mirror namespace all secrets, explicit targets, unmanaged conflict, failure isolation, reconcile retry.
- [x] T017 `tests/test_web.py`: live HTTP server with fakes: OIDC start/callback/error cases, session cookie attributes, list without values, create text, file upload exact bytes, add version, reveal/download, CSRF, size limits, name rules, error mapping, log redaction of callback code.

## Phase 4: Documentation and proposal

- [x] T018 Rewrite `README.md` per STD-04 with map, quickstart, architecture, environment table, deployment link and what does not live here.
- [x] T019 Add `CHANGELOG.md` entry for the feature.
- [x] T020 Create `/workspace/proposals/2026-12-25-oci-secrets/` with `arch-k3s` patch (`apps/corp-oci-secrets/`, hostnames row, kustomization), proposal README, and the exact Dionis cloud task text.
- [x] T021 Create the `emfa-si/tasks` issue assigned to Dionis (then updated to `#60`) for the PROD OCI IAM identity, Oracle Identity Domain OIDC app, T1-P Secrets, CA Secret and arch-k3s patch.
- [x] T024 Replace local password authentication with Oracle Identity Domain OIDC SSO (public PKCE client preferred, allowlist, ID-token verification) and update task `#60` accordingly; no user password/hash is stored by the service.
- [x] T022 Run `make test`, verify all green; record verification and what could not be verified locally in the task/PR.
- [x] T023 Add the mTLS double control to the arch-k3s proposal: TLSOption `oci-secrets-mtls` with `RequireAndVerifyClientCert` and CA Secret `corp-oci-secrets-client-ca` (`ca.crt`), wired to the IngressRoute. The phone identity is reused; operator extracts only the public CA certificate from the mini `dionis-home`.

## Dependencies

- OCI API key identity, Secrets and Terraform declaration: Dionis task (external, `emfa-si/tasks`).
- Image build and digest pin: after merge to `main` (GitHub Actions arm64 workflow).
- Founder validation: Oracle SSO login on the phone, apply approval.

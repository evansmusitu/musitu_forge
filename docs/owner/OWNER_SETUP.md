# Owner setup: credentials and business inputs

Everything here is added in GitHub, in **evansmusitu/musitu_forge → Settings**. Secret values are
never committed, printed or copied to another repository. Workflows check that a secret is present
and then use it; they never echo it. The workflow `forge-owner-input-presence.yml` reports only
`true`/`false` for each expected repository secret.

## 1. Environments (they already exist)

These five environments were created by `forge-credential-environments.yml`. Settings read back on
2026-12-03:

| Environment | Used for | Required reviewers | Deployment branches |
|---|---|---|---|
| `forge-store` | Store admission and release signing | none yet | `main` only |
| `forge-payments-test` | Paynow test mode | none | `main` only |
| `forge-deployment` | provider deployment credentials | `evansmusitu` | `main` only |
| `forge-recovery` | D12 recovery inputs | none | any branch |
| `forge-testing` | test-only credentials | none | any branch |

Two consequences:

- Secrets stored in `forge-store`, `forge-payments-test` or `forge-deployment` can only be used by a
  workflow running on `main`. Those lanes therefore start only after the integration pull requests
  are reviewed and merged, unless you add the integration branch to that environment's
  deployment-branch policy.
- Before storing signing keys, add yourself as a required reviewer on `forge-store`, so every signing
  run waits for your **Approve**. "Prevent self-review" only makes sense once a second person can
  approve, because runs started by your own token count as yours.

While the repository is public, anyone with write access could write a workflow that reads a plain
repository secret. Keep signing material in `forge-store` only.

## 2. Signing (environment `forge-store` → Environment secrets)

| Name | Type | Format |
|---|---|---|
| `MUSITU_STORE_CATALOG_SIGNING_KEY_PEM` | secret | ECDSA P-256 private key, PKCS#8 PEM (`-----BEGIN PRIVATE KEY-----`) |
| `MUSITU_RELEASE_PUBLISHER_ED25519_KEY_PEM` | secret | Ed25519 private key, PKCS#8 PEM |
| `MUSITU_RELEASE_PUBLISHER_KEY_ID` | variable | short key ID, for example `musitu-publisher-2026-01` |
| `MUSITU_RELEASE_PUBLISHER_PUBLIC_KEY_B64` | variable | base64 of the raw 32-byte Ed25519 public key |

The Store catalog key must be the existing one whose public key fingerprint is recorded as
`4cf17f70dbab900237d8b82b4e989978c667e6ec841de6df79469aa6c5ebd5c0`. The signing workflow refuses to
sign if the key you provide does not match that fingerprint. The publisher public key is a
**variable** (not a secret) so verifiers can check signatures against a value the build cannot change.

The Store admission variables (`FORGE_STORE_*`) are described in
`handoff/store/FORGE_STORE_ADMISSION_RUNBOOK.md`. Set them only from verified sources.

Optional, for installable signed Android builds (repository secrets):
`ANDROID_KEYSTORE_B64` (base64 of the .jks/.keystore), `ANDROID_KEYSTORE_PASSWORD`,
`ANDROID_KEY_ALIAS`, `ANDROID_KEY_PASSWORD`.

## 3. Paynow (environment `forge-payments-test` → Environment secrets)

1. Register or sign in to your Paynow merchant account at https://www.paynow.co.zw and add your
   settlement bank account.
2. Create an integration for MUSITU FORGE. Paynow issues an **Integration ID** and an **Integration Key**.
3. Add:

| Name | Value |
|---|---|
| `PAYNOW_INTEGRATION_ID` | the Integration ID |
| `PAYNOW_INTEGRATION_KEY` | the Integration Key |
| `PAYNOW_MERCHANT_EMAIL` | the email address of the Paynow merchant account (test mode uses it) |

Test-mode values may instead be added as repository secrets if you want test runs from the
integration branch before anything is merged. Live values must never be repository secrets: when
live settlement is approved, create a separate `forge-payments-live` environment with the live
values, `main` only, and a required reviewer.

## 4. D12 recovery (repository secrets, or environment `forge-recovery`)

`KAGGLE_USERNAME` and `KAGGLE_KEY` for the account that owns the private
`tallyvans/mft-d11-qwen3-5-4b-training-stage-4` outputs. Used read-only to download the exact
D11 Stage-4 output and trace its descendants by hash.

## 5. Business inputs

Fill in `commercial/OWNER_INPUTS.yml` (edit it on GitHub, or send the answers in chat). Nothing in
that file is secret, so do not put keys or passwords in it.

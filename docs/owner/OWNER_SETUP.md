# Owner setup: credentials and business inputs

Everything here is added in GitHub, in **evansmusitu/musitu_forge → Settings**. Secret values are
never committed, printed or copied to another repository. Workflows check that a secret is present
and then use it; they never echo it.

## 1. Create two protected environments

Settings → Environments → New environment:

| Environment | Required reviewers | Deployment branches |
|---|---|---|
| `musitu-store-signing` | you | `integration/forge-continuation-20261130` and `main` only |
| `paynow-test` | none needed | `integration/forge-continuation-20261130` and `main` only |

A required reviewer means any signing job pauses until you click **Approve** on the run. While the
repository is public, anyone with write access could otherwise write a workflow that reads a plain
repository secret, so keep signing material in the protected environment only.

## 2. Signing (environment `musitu-store-signing` → Environment secrets)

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

Optional, for installable signed Android builds (repository secrets):
`ANDROID_KEYSTORE_B64` (base64 of the .jks/.keystore), `ANDROID_KEYSTORE_PASSWORD`,
`ANDROID_KEY_ALIAS`, `ANDROID_KEY_PASSWORD`.

## 3. Paynow (environment `paynow-test` → Environment secrets)

1. Register or sign in to your Paynow merchant account at https://www.paynow.co.zw and add your
   settlement bank account.
2. Create an integration for MUSITU FORGE. Paynow issues an **Integration ID** and an **Integration Key**.
3. Add:

| Name | Value |
|---|---|
| `PAYNOW_INTEGRATION_ID` | the Integration ID |
| `PAYNOW_INTEGRATION_KEY` | the Integration Key |
| `PAYNOW_MERCHANT_EMAIL` | the email address of the Paynow merchant account (test mode uses it) |

Start in test mode. When live settlement is approved, create a separate `paynow-live` environment
with the live values and a required reviewer.

## 4. D12 recovery (repository secrets)

`KAGGLE_USERNAME` and `KAGGLE_KEY` for the account that owns the private
`tallyvans/mft-d11-qwen3-5-4b-training-stage-4` outputs. Used read-only to download the exact
D11 Stage-4 output and trace its descendants by hash.

## 5. Business inputs

Fill in `commercial/OWNER_INPUTS.yml` (edit it on GitHub, or send the answers in chat). Nothing in
that file is secret, so do not put keys or passwords in it.

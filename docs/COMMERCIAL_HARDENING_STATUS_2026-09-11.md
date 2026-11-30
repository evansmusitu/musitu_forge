# MUSITU Foundry + FORGE commercial hardening status — 2026-09-11

## Baseline

Immutable historical baseline:

`MFT_UNIFIED_SOVEREIGN_FOUNDRY_FORGE_CONTINUAL_CALIBRATION_D10_2026-08-29.zip`

SHA-256:

`34405cb7209b9f13f67b36d041e4206f85e2f1c787a243cb3b3ec5da3b37ffb4`

The historical D10 artifact is not rewritten. Commercial hardening is a descendant patch.

## Implemented hardening

- F-02: undeclared Python module command surfaces removed and no-hidden-surface audit strengthened.
- F-03: control-room audit export no longer truncates at the 1000-record interactive limit; export operates from one verified snapshot.
- F-04: production Bearer JSON transport rejects unsafe origins/targets and redirects and caps response bodies.
- F-06: production state/outbox uses owner-only permissions, atomic private writes and symlink rejection.
- R14 research allocator integrated as bounded research intelligence; it does not gain production authority.
- F-05 gate: detached Ed25519 release publisher-signature verification added. The verifier binds the immutable archive SHA-256 and size plus optional manifest/SBOM bindings and requires the publisher public key from an external trust store. Candidate self-signing cannot create authority and the verifier accepts no production private key.

Focused regression after the F-05 implementation: **87/87 PASS** across release-signature, trust-ledger, external-certification, control-room, FORGE production-hardening and sequential-research suites.

Patch identity:

`MFT_D10_COMMERCIAL_HARDENING.patch`

SHA-256:

`1d8bb9d9858017c0e3c4c736af438315f1f7b44c4e4becfa08492dbf8ec418ab`

Persistent patch copies are stored in ChatGPT Library and Google Drive under `MUSITU_FOUNDRY_FORGE/commercial_hardening/`.

## Open gates

### F-01 — patched cryptographic dependency

Target replacement is pinned to `cryptography 50.0.1` wheel SHA-256:

`9dde0a357190eb3b1da1bb9ab750e9c85cba82ca5977aa0836cbb94e92611239`

The qualification workflow has been reduced to a single native shell step with no third-party Actions dependencies. GitHub nevertheless creates the job with zero executed steps and runner id 0, so the failure is outside the qualification script. The patched wheel has therefore **not** been claimed as target-runtime qualified or vendored yet.

Local `uv python install 3.12` also fails before download because the current execution container cannot resolve the upstream download host. That is environmental evidence, not a dependency qualification result.

### F-05 — external publisher act of signing

The verification gate is implemented and tested, but no production MUSITU private key is generated, requested, stored or committed by this work. Production release authorization remains blocked until an externally controlled MUSITU publisher key signs the exact final archive signing payload and its public key is admitted through the external trust store.

### Exact clean-room release qualification

A complete clean CPython 3.12 commercial-descendant run, regenerated dependency lock/SBOM/manifests, deterministic release packaging, detached publisher signature and independent validation are still required before production authorization.

## Truth boundary

`production_authorized = false`

`superiority_certified = false`

`D12_identity_resolved = false`

No internal hardening test or research seal is treated as customer-field evidence, production authority or a superiority claim.

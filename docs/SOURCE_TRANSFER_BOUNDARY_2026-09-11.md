# Source-transfer boundary

The integration branch intentionally does not pretend that the entire modified D10 source tree has already been committed to GitHub. The authoritative hardening delta currently exists as the hash-pinned descendant patch:

`MFT_D10_COMMERCIAL_HARDENING.patch`

SHA-256:

`1d8bb9d9858017c0e3c4c736af438315f1f7b44c4e4becfa08492dbf8ec418ab`

Durable copies exist in ChatGPT Library and Google Drive under `MUSITU_FOUNDRY_FORGE/commercial_hardening/`.

The historical D10 ZIP remains immutable. Before a commercial source branch is called canonical, the exact D10 baseline plus this patch must be materialized into a new descendant source tree, dependency F-01 must be completed, manifests/SBOM must be regenerated, and clean-room qualification must pass. This document prevents repository metadata from being mistaken for a complete source migration.

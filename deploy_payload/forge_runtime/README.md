# Encrypted FORGE runtime transport

This directory is intentionally a contract placeholder until the exact qualified runtime payload is generated from the authoritative whole-product handoff.

The deploy workflow expects these files and fails closed if any are absent:

- `FORGE_RUNTIME_TRANSPORT_MANIFEST.json`
- contiguous numbered base64 transport parts declared by that manifest

The manifest must bind schema `musitu.forge.runtime_transport.v1`, the exact application commit, qualified product/core identity, ordered part filenames/sizes/SHA-256, ciphertext SHA-256/HMAC, decrypted archive SHA-256, the exact FORGE protocol digest, and `private_signing_material_included=false`.

Encryption/authentication uses the dedicated GitHub secret `FORGE_RUNTIME_TRANSPORT_SECRET`; it must never be committed. The deployment verifies every transport part, ciphertext, decrypted archive and inner runtime manifest before executing payload code.

Do not substitute chat memory, an older checkpoint, or the adapter-only GitHub tree for the missing qualified runtime bytes.

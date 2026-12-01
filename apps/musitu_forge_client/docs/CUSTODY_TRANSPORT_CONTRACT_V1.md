# MUSITU FORGE universal-client custody transport contract v1

Status: **client/server integration contract — not production deployment evidence**.

This contract defines the wire behavior implemented by the universal Flutter client. A conforming server must fail closed on authentication, signature, protocol, hash, privacy-review, video-derivation, manifest, cursor, and custody-binding mismatches.

## Authority inputs

The client is built with these non-secret authority values:

- `FORGE_API_BASE_URL`
- `FORGE_ASSIGNMENT_KEY_ID`
- `FORGE_ASSIGNMENT_PUBLIC_KEY_B64`
- `FORGE_RECEIPT_KEY_ID`
- `FORGE_RECEIPT_PUBLIC_KEY_B64`

The base URL must use HTTPS, except explicit localhost development. Assignment and receipt keys are Ed25519 public keys, exactly 32 bytes after base64 decoding. Production private keys are never part of the client source tree or build defines.

Every authenticated request sends the exact V9 protocol digest in `X-MUSITU-Client-Protocol`:

`c9fe2c0dcbc51ed7329aeea8b8d9985c0ccfc70123ac181c755285f1a0fbf3de`

## Canonical signing and manifest representation

Signed payloads use UTF-8 JSON with object keys recursively sorted lexicographically, arrays retaining order, and no whitespace outside JSON string content. The signature covers the canonical payload object only, not its outer envelope.

The encrypted local transfer manifest is canonicalized with the same recursive key ordering. `manifest_sha256` is SHA-256 of the canonical manifest before the `manifest_sha256` field itself is added. The privacy-review object and, for videos, the video-sequence derivation plan are therefore inside the manifest digest and the final signed custody boundary.

Signature envelope:

```json
{
  "algorithm": "Ed25519",
  "key_id": "authority-key-id",
  "value_base64": "...64-byte-signature..."
}
```

The client rejects any other algorithm, key ID, signature length, or invalid signature.

## 1. Device activation

`POST /v1/device/session`

This route exchanges a short-lived one-time activation code for a scoped device session. It requires HTTPS and the V9 protocol header.

Request:

```json
{
  "schema": "musitu.forge.device_activation_request.v1",
  "activation_code": "one-time-secret",
  "device_label": "FORGE android",
  "protocol_digest": "c9fe2c0dcbc51ed7329aeea8b8d9985c0ccfc70123ac181c755285f1a0fbf3de"
}
```

Successful response: HTTP `201`.

```json
{
  "schema": "musitu.forge.device_session.v1",
  "access_token": "short-lived-scoped-token",
  "technician_id": "tech-001",
  "expires_at": "2026-09-12T09:00:00Z"
}
```

The activation code is never persisted. The access token and bound technician identity are stored only in platform secure storage and are rejected when the session is expired or too close to expiry.

## 2. Signed assignment retrieval

`GET /v1/field/assignments?technician_id=<id>`

Requires `Authorization: Bearer <device-session-token>`.

Successful response: HTTP `200` with `musitu.forge.assignment_batch.v1`. Every assignment is an Ed25519-signed payload containing the V9 assignment identity, organization, technician, site, equipment, make/model, protocol digest and assignment timestamp.

The client verifies the Ed25519 signature first, then independently validates required fields and exact V9 protocol binding. Unsigned pasted assignment JSON is not an activation path in the live runtime.

## 3. Cryptographically verified authority status and revocation

`GET /v1/field/authority-status?technician_id=<id>&assignment_id=<id>`

Requires the V9 protocol header and `Authorization: Bearer <device-session-token>`.

This endpoint is deliberately narrower than ordinary authenticated operations. A still-valid session may prove its already-bound technician identity for authority-status lookup even after that technician or its partner has been revoked. This exception exists only so the server can return a cryptographically signed negative authority state. Assignment retrieval, upload initiation, resume, chunk transfer and commit continue to require active authority and remain blocked after revocation.

Successful response: HTTP `200` with `musitu.forge.signed_authority_status.v1`:

```json
{
  "schema": "musitu.forge.signed_authority_status.v1",
  "payload": {
    "schema": "musitu.forge.authority_status.v1",
    "protocol_digest": "c9fe2c0dcbc51ed7329aeea8b8d9985c0ccfc70123ac181c755285f1a0fbf3de",
    "organization_id": "org-001",
    "technician_id": "tech-001",
    "assignment_id": "assignment-001",
    "partner_active": true,
    "technician_active": true,
    "assignment_active": true,
    "custody_snapshot_sha256": "64-lowercase-hex",
    "custody_ledger_event_count": 42,
    "checked_at": "2026-09-12T09:05:00Z",
    "status_sha256": "64-lowercase-hex"
  },
  "signature": {
    "algorithm": "Ed25519",
    "key_id": "assignment-authority-key-id",
    "value_base64": "...64-byte-signature..."
  }
}
```

The assignment-authority signature covers the entire payload including `status_sha256`. `status_sha256` itself is SHA-256 of the same canonical payload with only the `status_sha256` field removed.

The client must verify, in this order or equivalently fail closed on all of them:

- outer schema `musitu.forge.signed_authority_status.v1`;
- pinned Ed25519 algorithm/key/signature;
- inner schema `musitu.forge.authority_status.v1`;
- exact technician ID, assignment ID and V9 protocol digest binding;
- valid lowercase SHA-256 values for custody snapshot and status digest;
- timezone-aware `checked_at`, with bounded future clock skew;
- non-negative custody ledger event count;
- exact `status_sha256` self-binding.

A fresh signed status with all three active flags true is current online authority. A stale or unavailable status is **not** current online authority; a previously signed assignment may still support encrypted `LOCAL_UNSEALED` offline capture under all other safety/privacy gates.

A cryptographically verified status with any of `partner_active`, `technician_active`, or `assignment_active` false is explicit revocation/inactivation. The client immediately clears and locks the selected assignment, blocks new capture and client transfer under it, and retains already encrypted local evidence. The server independently revalidates authority during every custody transport stage, so client state is never the sole sealing authority.

## 4. Privacy review before encrypted admission

No captured or imported media reaches the persistent encrypted queue until the live privacy-review flow returns an approved `musitu.forge.client_privacy_review.v1` object.

For still images:

- a human reviews the image;
- optional manual redaction rectangles are burned into fresh pixel bytes;
- the image is re-encoded rather than metadata-only masked;
- `metadata_reencoded=true` is required;
- `sanitized_sha256` must exactly equal the SHA-256 of the bytes entering encrypted custody.

For videos:

- the client currently makes **no automatic video-redaction claim**;
- a human must explicitly assert full-clip review and that no unrelated sensitive/private content remains;
- otherwise the clip is not admitted.

The privacy object is included in the deterministic evidence envelope and transfer manifest.

## 5. Protocol-bound video source and frame derivation

V9 protocol requirements describe `video_frame` evidence, but a phone camera records a source video. The client does not count that raw video as four frame assets.

For a V9 requirement with `minimumAssets` and `minimumSeconds`, the client creates a deterministic `musitu.forge.video_sequence_plan.v1` containing:

- exact V9 protocol digest;
- phase and view;
- source media kind `video`;
- derived media kind `video_frame`;
- `SERVER_DERIVATION_REQUIRED`;
- required frame count;
- minimum source duration;
- deterministic sample offsets;
- a canonical `plan_sha256`.

For the V9 fault sequence this is four derived frames from a source video of at least 10 seconds. For post-repair verification it is four derived frames from a source video of at least 30 seconds.

The plan is part of the evidence envelope and manifest. The server must validate actual source duration, derive/hash the frames, create a derived-frame manifest, and bind the derivation result into the signed receipt before the client will mark video evidence sealed.

The current qualified runtime does **not** contain an admitted video-frame derivation implementation. Raw video remains source evidence only. Commit therefore fails closed with HTTP `425 Too Early` / `video_derivation_runtime_not_qualified`, which the client classifies as retryable. `video_frame` sealing must remain disabled until an exact derivation runtime is separately admitted and qualified.

## 6. Upload initiation

`POST /v1/custody/uploads`

Requires bearer authentication and active authority.

Request:

```json
{
  "schema": "musitu.forge.custody_upload_intent.v1",
  "manifest": {
    "schema": "musitu.forge.client.local_evidence_candidate.v1",
    "privacy_review": {"status": "APPROVED"},
    "video_sequence_plan": "present only for source video",
    "manifest_sha256": "64-lowercase-hex"
  },
  "manifest_sha256": "same-64-lowercase-hex",
  "chunk_size": 524288,
  "chunk_count": 12
}
```

Before upload the client decrypts and revalidates the local manifest SHA. It also refuses upload when the approved privacy-review object is absent, or when video lacks a server-derivation plan.

The client additionally requires a fresh cryptographically verified online authority status for the selected assignment before starting synchronization. This client gate is defense in depth only.

The server must independently recompute and verify the manifest digest, assignment authority, enrollment/rights state, evidence fields, protocol binding, privacy policy, sequence plan, and upload authorization. Client checks are not a substitute for server admission.

Successful response: HTTP `201` with `musitu.forge.custody_upload_session.v1`, including `session_id`, `evidence_id`, server-authoritative `next_chunk_index`, `chunk_count`, and timezone-bearing `expires_at`.

## 7. Resume and chunk transfer

`GET /v1/custody/uploads/{session_id}` returns the server-authoritative resume cursor. The client rejects a session whose evidence ID or chunk count does not match its encrypted queue record.

`PUT /v1/custody/uploads/{session_id}/chunks/{index}` sends one plaintext chunk over HTTPS after local AES-GCM decryption, with:

- `Content-Type: application/octet-stream`
- `X-MUSITU-Chunk-SHA256: <sha256-of-plaintext-chunk>`

Successful response is HTTP `204`. The local cursor advances only after acknowledgement, making transfer crash-resumable from the last server-acknowledged boundary.

The server independently rechecks the qualified partner/technician/assignment authority before resume and before every accepted chunk. A revoked or inactive authority therefore cannot continue transfer merely because an upload session already exists.

## 8. Commit and signed custody receipt

`POST /v1/custody/uploads/{session_id}/commit`

Request:

```json
{
  "schema": "musitu.forge.custody_commit_request.v1",
  "evidence_id": "evidence-id",
  "asset_sha256": "64-lowercase-hex",
  "envelope_sha256": "64-lowercase-hex",
  "manifest_sha256": "64-lowercase-hex"
}
```

Before sealing, the server independently revalidates current authority again, verifies all chunk/asset bindings and refuses currently unqualified video derivation.

Successful response is an Ed25519-signed `musitu.forge.signed_custody_receipt.v1`. The receipt must contain and exactly bind:

- `receipt_id`;
- `evidence_id`;
- `asset_sha256`;
- `envelope_sha256`;
- `manifest_sha256`;
- `custody_status=SERVER_SEALED`;
- timezone-bearing `committed_at`.

For source-video evidence the **signed receipt additionally must contain**:

```json
{
  "video_sequence_plan_sha256": "exact-client-plan-sha256",
  "video_sequence_derivation_status": "DERIVED_AND_VALIDATED",
  "derived_frame_count": 4,
  "derived_frames_manifest_sha256": "64-lowercase-hex"
}
```

`derived_frame_count` may exceed the required minimum but must never be below it. The client refuses to seal video when the sequence-plan SHA differs, derivation is not `DERIVED_AND_VALIDATED`, too few frames were derived, or the derived-frame manifest hash is malformed.

Only after signature verification plus all asset/envelope/manifest/video bindings pass does local state advance to `SERVER_SEALED`. HTTP success by itself is not custody.

## Retry classification

HTTP 408, 425, 429 and 5xx are retryable. Schema, signature, protocol, privacy, sequence, manifest and custody-binding failures are fail-closed and are not silently retried as trusted evidence.

Authentication/revocation failures never grant transfer or sealing. A status lookup failure also never creates current online authority: the client may retain an already signed assignment only as an offline snapshot for `LOCAL_UNSEALED` capture until explicit signed revocation is learned or current authority can be re-established.

## Local-at-rest boundary

Before upload, evidence is stored in the encrypted queue with:

- AES-256-GCM;
- unique nonce per encrypted manifest/chunk/receipt;
- authenticated additional data binding ciphertext to evidence identity and hashes;
- 512 KiB default plaintext chunk size;
- queue key held through platform secure storage;
- asset SHA-256 revalidation after decryption;
- canonical manifest SHA-256 revalidation after decryption;
- crash-safe upload-session and acknowledged-cursor persistence;
- signed receipts retained in the local custody ledger.

Explicit authority revocation does not delete already encrypted local evidence. It removes capture/transfer authority while preserving durable local custody for audit or later authorized handling.

This design does **not** prove that a production server, production HSM/KMS signing authority, Apple/Google production identity, or commercial release authority exists. Those remain separate external evidence gates.

# MUSITU FORGE expert-review status contract v1

Status: **read-only client/server projection contract — not evidence that real external experts, real field consensus, or a production review authority exist**.

This contract exposes only review-custody state that already exists in externally configured, provenance-pinned V9 custody stores. The mobile/desktop/web client has no route for registering credentials, submitting expert reviews, creating consensus, or recording field-evaluation receipts.

## Endpoint

`GET /v1/field/review-status`

Optional query parameter:

- `episode_id=<safe-episode-id>` — requests the existing V9 consensus projection for one episode.

The request requires the normal scoped bearer device session and exact V9 `X-MUSITU-Client-Protocol` header.

## Signed response

The server returns `musitu.forge.signed_review_authority_status.v1`, signed with the configured receipt-authority Ed25519 key:

```json
{
  "schema": "musitu.forge.signed_review_authority_status.v1",
  "payload": {
    "schema": "musitu.forge.review_authority_status.v1",
    "protocol_digest": "c9fe2c0dcbc51ed7329aeea8b8d9985c0ccfc70123ac181c755285f1a0fbf3de",
    "expert_review_authority_configured": false,
    "credential_custody_valid": false,
    "credential_custody_problem_count": 0,
    "active_credential_record_count": 0,
    "active_credential_digest": "",
    "review_custody_valid": false,
    "review_custody_problem_count": 0,
    "episode_id": "",
    "episode_consensus_accepted": false,
    "episode_consensus_reason": "expert_review_authority_not_configured",
    "episode_consensus_reference": "",
    "episode_consensus_semantic_digest": "",
    "episode_reviewer_count": 0,
    "episode_organization_count": 0,
    "checked_at": "2026-09-12T14:00:00+00:00",
    "status_sha256": "64-lowercase-hex"
  },
  "signature": {
    "algorithm": "Ed25519",
    "key_id": "receipt-authority-key-id",
    "value_base64": "..."
  }
}
```

The client verifies the Ed25519 signature first, then independently validates:

- exact V9 protocol digest;
- boolean and non-negative count fields;
- timezone-aware `checked_at`, with bounded future clock skew;
- canonical `status_sha256` self-binding;
- fail-closed unconfigured semantics: an unconfigured authority cannot claim credential records, consensus, reviewer organizations, or consensus digests;
- accepted consensus requires valid credential custody, valid review custody, at least two reviewer records, at least two organizations, an episode ID, and valid consensus/semantic SHA-256 bindings.

## Server provenance boundary

The optional review projection may activate only when the server is configured with external V9 credential and review custody roots **and** exact expected SHA-256 values for the qualified V9 `field_pilot.py` and `field_dataset.py` modules. Hash/provenance mismatch fails server bootstrap rather than falling back to an unqualified implementation.

When no review custody roots are configured, the authenticated endpoint returns a signed `expert_review_authority_configured=false` payload. Absence is represented explicitly; authority is never inferred.

## Claim boundary

The following are deliberately distinct:

- `active_credential_record_count > 0` means only that structurally valid active credential records are present in the configured custody store.
- `episode_consensus_accepted=true` means the configured V9 custody rules accepted the stored review set for that episode.
- Neither statement by itself proves that the people are real external experts, independently qualified, independent of MUSITU, or that the episode is genuine field evidence.
- The application therefore must **not** convert this endpoint into `real_external_expert_credentials_present=true`, `real_field_evidence_complete=true`, `real_field_evaluation_receipt_present=true`, `production_authorized=true`, `commercial_candidate_sealed=true`, or `superiority_certified=true`.

Synthetic fixtures may be used only for regression testing of custody mechanics and must never be admitted as real evidence.

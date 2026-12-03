# MUSITU FORGE field-dataset admission contract v1

Status: **server-side evaluation-admission implementation — not production deployment, training admission, real-field evidence completion, or fault-episode completion evidence**.

This boundary exists because transport custody and V9 field-dataset admission are different authorities. A valid `SERVER_SEALED` transport receipt proves server custody of exact bytes; it does not by itself place those bytes into the qualified V9 `FieldDatasetManifest`.

## Endpoint

`POST /v1/field/dataset/admit`

Requires the normal active scoped bearer session and exact V9 `X-MUSITU-Client-Protocol` header.

Request:

```json
{
  "schema": "musitu.forge.field_dataset_admission_request.v1",
  "evidence_id": "server-sealed-evidence-id"
}
```

The endpoint is unavailable unless `FORGE_FIELD_DATASET_ROOT` is configured and the server has verified the exact expected SHA-256 for the qualified V9 `core/forge1/field_dataset.py` source byte.

## Admission rules

Admission is deliberately narrower than transport custody. The current implementation accepts only **server-sealed still images** and always maps them to V9 split `external_probe`.

Before a dataset write, the server independently verifies all of the following:

- exactly one owner-only upload session exists for the supplied evidence ID;
- the upload session state is `SERVER_SEALED` and belongs to the authenticated technician;
- the persisted signed custody receipt exists, is bound to the same evidence/asset/envelope/manifest hashes, and its Ed25519 signature verifies against the exact configured receipt-signing authority;
- the embedded transfer manifest recomputes to the signed `manifest_sha256` rather than merely repeating that digest;
- the current partner, technician and assignment authority chain is still active;
- partner custody explicitly contains `evaluation_permission=true`;
- the assignment in the sealed manifest exactly equals the assignment in the verified V9 custody chain;
- the asset is a still image; raw source video is not admitted;
- the image phase/view is one of the exact V9 image requirements;
- permission and safe-work confirmations are true;
- fault-terminal images additionally require both qualified-technician and de-energization confirmations;
- capture time is timezone-aware;
- privacy review is approved, human-confirmed, metadata-reencoded, and bound to the exact sealed asset SHA-256;
- all owner-only chunks are present and reassemble to the exact sealed byte length and SHA-256;
- the resulting V9 `FieldDatasetManifest` validates with no duplicate ID or leakage-policy problem.

The admitted source bytes are copied to owner-only private dataset storage and are rehashed before admission.

## Rights and split boundary

Every V9 partner enrollment already requires evaluation permission. Training permission is a separate optional custody fact.

For this v1 admission path:

- `split` is always `external_probe`;
- `training_admitted` is always `false`;
- even when the partner record contains `training_permission=true`, this endpoint records that fact only and **does not** move the asset into `train`, `validation`, `test`, manufacturer holdout or site holdout;
- the asset rights reference comes from the verified partner agreement record, never from a client-supplied license string;
- partner organization, site, equipment, technician, manufacturer/model, source SHA-256, phase/view and safety tags are derived from the sealed manifest plus verified custody state.

A later training-admission program must be separately governed, split-safe, rights-aware and evidence-qualified.

## Signed response

Successful admission returns a receipt-authority-signed `musitu.forge.signed_field_dataset_admission.v1` envelope whose payload is `musitu.forge.field_dataset_admission.v1` and binds at least:

- status `ADMITTED_EXTERNAL_PROBE`;
- evidence/asset identity;
- source SHA-256;
- dataset ID/version;
- V9 field-dataset manifest digest;
- organization and partner-rights evidence references;
- evaluation permission;
- recorded training-permission state;
- `training_admitted=false`;
- originating server custody receipt ID;
- admission timestamp;
- canonical `admission_sha256`.

Admission is idempotent only when an existing asset ID has exactly the same V9 asset binding. An asset-ID collision with different metadata fails closed.

## Fault-episode boundary

This admission layer does **not** make the V9 repair-outcome/fault-episode workflow complete.

`FaultEpisodeLedger.validate_episode()` runs the complete V9 `FieldPilotCaptureAuditor`. Mandatory fault, intervention and verification requirements use `video_frame` evidence, including minimum temporal coverage. The current custody server intentionally refuses to seal raw source video and returns HTTP 425 until a separately qualified video-frame derivation runtime is admitted.

Therefore:

- raw video must not be placed into the field manifest as `video_frame`;
- an incomplete still-image-only episode must not be submitted as a valid V9 fault episode;
- a client repair-outcome form must not bypass missing derived-frame evidence;
- `real_field_evidence_complete`, `real_field_evaluation_receipt_present`, `production_authorized`, `commercial_candidate_sealed` and `superiority_certified` remain false.

## Regression boundary

Synthetic fixtures are permitted only to test custody/admission mechanics. They are not real partner, technician, equipment, expert, field, or evaluation evidence and must never be counted toward product evidence claims.

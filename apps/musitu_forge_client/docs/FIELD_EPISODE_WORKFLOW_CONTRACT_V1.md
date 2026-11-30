# MUSITU FORGE field-episode workflow contract V1

This document describes the application contract for moving already sealed field evidence into the qualified V9 field-dataset and fault-episode custody surfaces.

It is a source contract. It is **not** production authorization, real field evidence, expert consensus, an external evaluation receipt, or a superiority claim.

## Preconditions

A field-dataset admission or fault-episode write requires all of the following:

- an authenticated, unexpired technician-bound device session;
- the exact V9 protocol digest `c9fe2c0dcbc51ed7329aeea8b8d9985c0ccfc70123ac181c755285f1a0fbf3de`;
- a selected signed assignment;
- a fresh cryptographically verified positive `/v1/field/authority-status` response;
- evidence already recorded locally as `SERVER_SEALED` with an encrypted signed custody receipt;
- server-side revalidation of current partner, technician and assignment authority.

Offline signed-assignment capture does not satisfy these write preconditions.

## Dataset admission

The client calls `POST /v1/field/dataset/admit` explicitly for each selected sealed source evidence item.

The response must be wrapped in `musitu.forge.signed_field_dataset_admission.v1` and verify against the pinned receipt-authority Ed25519 public key.

Still images may produce `musitu.forge.field_dataset_admission.v1` with one `external_probe` asset.

Server-sealed source video may produce `musitu.forge.derived_field_dataset_admission.v1` only when the configured video-derivation runtime has produced and validated exact derived frames. The response must state:

- `raw_video_admitted=false`;
- `split=external_probe`;
- `training_admitted=false`;
- the exact derived `frame_asset_ids` and count;
- the exact V9 field-dataset manifest digest;
- a valid canonical `admission_sha256`.

The client rejects an admission response that promotes evidence into training, admits raw source video, lacks evaluation permission, fails the Ed25519 signature, or fails the admission self-digest.

## Video derivation boundary

Raw video remains source custody and is never itself represented as `video_frame` evidence.

When the exact server derivation configuration is absent, video commit remains fail-closed with HTTP 425 `video_derivation_runtime_not_qualified`.

When derivation is configured, server startup requires exact expected source and binary hashes. The current locally executed V2 derivation path uses pinned FFmpeg/ffprobe bytes, actual decoded frame timestamps, deterministic PNG derivation, and V9 temporal-span checks. This local execution does not by itself earn target-runtime or production-deployment qualification.

## Episode evidence selection

The live client does not automatically merge every capture for an equipment assignment into one episode. The technician explicitly selects the sealed evidence items that belong to the episode.

Before submission, the client checks the selected admitted set covers every mandatory V9 capture requirement:

- healthy full equipment;
- healthy label close-up;
- healthy display close-up;
- fault walkaround sequence;
- fault display close-up;
- intervention/repair sequence;
- post-repair display close-up;
- post-repair full equipment;
- verification sequence.

Optional terminal evidence remains subject to the existing qualified-technician and de-energization gates.

The server remains authoritative and reruns V9 dataset and capture validation independently.

## Fault-episode submission

The client calls `POST /v1/field/fault-episodes` using schema `musitu.forge.fault_episode_submission.v1`.

The client may submit only diagnosis/outcome semantics and explicit admitted phase asset IDs. It does **not** supply trusted physical identity or verification duration.

The server derives from admitted V9 evidence:

- site identity;
- equipment-instance identity;
- contributor/technician binding;
- sequence IDs;
- post-repair verification duration.

The V9 repair outcomes are exactly:

- `resolved`;
- `not_resolved`;
- `escalated`.

A `resolved` outcome is invalid when recurrence is observed and is accepted by V9 only when the admitted verification evidence proves the protocol minimum duration.

The response must be signed as `musitu.forge.signed_fault_episode_submission.v1` by the pinned receipt authority and contain a `musitu.forge.fault_episode_submission_result.v1` payload.

The client verifies the signed result and refuses any result that claims either:

- external expert consensus was attached; or
- a real external evaluation receipt was attached.

Those authorities remain separate external evidence gates.

## Append-only revisions

The client sends `expected_prior_revision` explicitly. New episodes use revision expectation `0`.

The server rejects a stale revision expectation rather than overwriting prior ground truth. Successful submissions append a new tamper-evident V9 ledger revision.

## Truth boundary

Implementation or synthetic qualification of this workflow does not change any of these project claims by itself:

- `real_field_evidence_complete=false`;
- `real_external_expert_credentials_present=false`;
- `real_field_evaluation_receipt_present=false`;
- `production_signing_authority_connected=false`;
- `production_authorized=false`;
- `commercial_candidate_sealed=false`;
- `d12_identity_resolved=false`;
- `superiority_certified=false`.

Private Flutter source compilation and device build-matrix qualification remain separate gates.
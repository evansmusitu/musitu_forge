# MUSITU FORGE universal field client

Cross-device MUSITU Foundry + FORGE field-intelligence application.

## Device targets

One Flutter codebase targets Android, iOS/iPadOS, Web/PWA, Windows, macOS and Linux.

## Current application behavior

The live entrypoint uses the persistent signed-authority runtime, mandatory privacy-reviewed capture, a read-only signed review-custody surface, and an explicit post-seal V9 field-episode workflow:

- Capture stays locked until an authenticated device session retrieves a server-issued assignment whose Ed25519 signature verifies against the pinned assignment-authority public key.
- The one-time activation code is never persisted. The resulting short-lived API token is stored only in platform secure storage and is bound to the authenticated technician identity.
- Every assignment must bind to exact V9 protocol digest `c9fe2c0dcbc51ed7329aeea8b8d9985c0ccfc70123ac181c755285f1a0fbf3de`.
- A signed assignment and current online authorization are separate states. The client never infers current authorization from network connectivity alone.
- `/v1/field/authority-status` responses must use the signed authority-status schema, verify against the pinned Ed25519 assignment-authority key, bind the exact technician ID, assignment ID and V9 protocol digest, carry a timezone-aware server check time, and pass the payload `status_sha256` self-binding check.
- A fresh signed positive authority status is represented as current online authority. An unavailable or stale online check degrades only to a signed-assignment offline snapshot; it is never displayed as current online authorization.
- A previously verified signed assignment may support local `LOCAL_UNSEALED` capture while offline under the same safety and privacy gates. This does not grant server transfer, dataset admission, sealing or fault-ledger write authority.
- When a cryptographically verified online authority status reports the partner, technician or assignment inactive, the selected assignment is cleared immediately, new capture is locked, client transfer is blocked, and already encrypted local evidence is retained.
- The revocation-status route can identify the technician bound to a still-valid device session after revocation solely so the server can return a signed negative authority status. Ordinary assignment and custody operations continue to require active authenticated authority and remain blocked after revocation.
- Client transfer requires a fresh signed online authority status for the selected assignment. The server independently revalidates partner/technician/assignment authority again at upload initiation, resume, each chunk and commit.
- The live V3 shell reuses the repaired V2 capture runtime. It adds the separate `Review custody` surface and the explicit `Field episode` workflow without forking the V2 capture/queue authority gates.
- `/v1/field/review-status` responses are signed with the pinned receipt-authority Ed25519 key, bound to the exact V9 protocol digest and canonical `status_sha256`, and can expose configured credential/review custody validity plus optional per-episode cross-organization consensus state.
- Review status remains read-only. The client cannot register experts, create credentials, submit reviews, manufacture consensus, or record field-evaluation receipts. Credential-record counts are not represented as proof of real external experts.
- Guided capture exposes V9 healthy, fault, intervention, post-repair and verification requirements.
- Android/iOS/web have direct photo/video camera capture. Desktop targets use native media import until desktop-camera capture is separately qualified.
- Required source-video duration is enforced in the capture flow for real fault and post-repair verification sequences. The zero-duration V9 intervention requirement uses a small transport-only derivation floor and does not alter the V9 protocol minimum.
- Optional terminal/wiring capture fails closed unless qualified-technician and de-energization confirmations are explicit.
- Media cannot enter persistent custody until the live privacy-review flow is approved.
- Still images can be manually redacted. Redactions are burned into fresh pixel bytes and the image is re-encoded; the resulting sanitized SHA-256 must exactly equal the bytes queued for custody.
- Video makes no automatic-redaction claim. Review uses the exact captured/imported bytes in memory through the qualified cross-platform playback surface; it does not create an extra plaintext review file.
- Video approval is locked until the V3 full-clip tracker observes active playback from the beginning through completion without a forward seek gap. Paused seeks earn no review coverage, forward discontinuities reset the continuous pass, and native seek controls are disabled in the review UI.
- Full-clip playback completion is necessary but not sufficient: the reviewer must also explicitly confirm that no unrelated private/sensitive content remains. Playback error or an unknown/non-positive media duration fails closed.
- Raw video is never counted as `video_frame` evidence. The client creates a protocol-bound deterministic server-derivation plan.
- An exact source-self-pinned, FFmpeg/ffprobe-binary-pinned V2 derivation path is implemented and has been exercised locally with synthetic evidence. It derives frame identity from actual decoded timestamps and produces deterministic PNG frame manifests. This does **not** yet earn target-runtime/deployed qualification, so `qualified_video_derivation_runtime_available=false` remains the project claim boundary.
- When the derivation runtime is absent, video commit remains fail closed with HTTP 425 `video_derivation_runtime_not_qualified`. When a fully pinned runtime is configured, the server can return a signed `DERIVED_AND_VALIDATED` receipt while still treating raw video as source custody only.
- Every asset receives a local SHA-256. Every evidence candidate has a deterministic envelope SHA-256 over assignment, provenance, safety, privacy review and, when applicable, sequence-plan metadata.
- Media, manifest and accepted receipt bytes are persisted in an AES-256-GCM encrypted local queue.
- Media is encrypted in 512 KiB plaintext chunks by default with independent authenticated encryption and evidence/chunk-bound AAD.
- Upload session ID and the next server-acknowledged chunk index are persisted for crash-safe resume.
- The canonical transfer manifest has its own SHA-256. The client recomputes it after decryption before transfer.
- HTTP 408, 425, 429 and 5xx transfer failures are retryable. Recoverable bearer-session lifecycle failures preserve local encrypted evidence for re-authentication; an expired upload session resets only the remote upload-session binding/cursor. Authority revocation, malformed/unrecognized 401 responses and protocol/signature/privacy/sequence/hash/binding failures remain fail closed.
- HTTP success is never treated as custody by itself. `SERVER_SEALED` requires an Ed25519 receipt that binds evidence ID, asset SHA-256, envelope SHA-256 and manifest SHA-256; video additionally requires the signed derivation result.
- Sealed receipts remain visible in the persistent local custody ledger after restart/refresh.
- `POST /v1/field/dataset/admit` is an explicit post-seal operation. The client verifies the receipt-authority signature and admission self-digest, accepts only `external_probe`, refuses training promotion, and refuses raw-video dataset admission.
- For server-derived video, dataset admission returns exact derived `video_frame` asset IDs; the source video itself remains non-admitted source evidence.
- The live field-episode UI requires the technician to select the sealed evidence belonging to one episode instead of automatically mixing every capture from an assignment.
- Before a fault-ledger write, the selected admitted set must cover every mandatory V9 capture requirement. The server reruns the V9 auditor independently.
- `POST /v1/field/fault-episodes` submits diagnosis/outcome semantics and admitted phase asset IDs only. Physical identity, contributor binding, sequence references and verification duration are derived server-side from the qualified V9 dataset.
- V9 repair outcomes are exactly `resolved`, `not_resolved` and `escalated`. A resolved outcome cannot claim recurrence and must satisfy V9 verification evidence/duration requirements.
- Fault-ledger responses are signed with the pinned receipt-authority key. The client rejects any result that claims external expert consensus or a real external evaluation receipt was attached by this workflow.
- Episode revisions are append-only and guarded by explicit `expected_prior_revision`; stale writes are rejected instead of overwriting prior ground truth.

## Trust boundary

The live runtime does **not** accept unsigned pasted assignment JSON as capture authority.

Public authority keys and the HTTPS API base URL are non-secret build configuration. Production private signing keys, publisher keys, App Store signing identities and Android release keystores do not belong in this source tree or client build configuration.

The selected domain family is `mftintelligence.com`; the dedicated canonical FORGE service origin is `https://forge.mftintelligence.com`. The bare root is not treated as the FORGE custody API. `docs/MFTINTELLIGENCE_DOMAIN_BUILD_CONTRACT_V1.md` and `tool/build_mftintelligence_client.py` bind domain-aware builds explicitly, while `tool/verify_mftintelligence_forge_deployment.py` provides a read-only fail-closed HTTPS health probe. Domain selection is not deployment evidence.

The exact custody wire contract is documented in `docs/CUSTODY_TRANSPORT_CONTRACT_V1.md`. The read-only review projection is documented in `docs/EXPERT_REVIEW_STATUS_CONTRACT_V1.md`. Still-image dataset admission is documented in `docs/FIELD_DATASET_ADMISSION_CONTRACT_V1.md`, and the live post-seal episode workflow is documented in `docs/FIELD_EPISODE_WORKFLOW_CONTRACT_V1.md`.

These source contracts are not evidence that a production backend, production signing authority, real expert network, real field program or real external evaluator has been deployed.

## Current evidence-storage boundary

Evidence is persistent and encrypted at rest across the supported adapters:

- native platforms: application-support storage + Sembast;
- web/PWA: IndexedDB + Sembast Web;
- queue encryption key and API session token: platform secure storage;
- local media integrity: SHA-256 before queueing and after decryption;
- privacy and sequence metadata: deterministic evidence envelope + canonical manifest SHA-256;
- accepted server receipts: encrypted local custody ledger.

On web, secure-secret use requires a secure browser context. Production transport is HTTPS-only; localhost HTTP is accepted only for explicit development configuration.

## Generate all platform shells

With Flutter stable installed, run from this directory:

```bash
python tool/bootstrap_platforms.py
```

The bootstrap creates Android, iOS, web, Windows, macOS and Linux shells and applies current hardening:

- Android minimum SDK 24, camera/network permissions, app backup disabled, cleartext traffic disabled.
- iOS camera/photo-library descriptions and Keychain entitlement configuration; current camera initialization records video without audio.
- macOS user-selected read-only file access, outbound network-client and Keychain entitlements.
- standalone MUSITU FORGE web/PWA metadata.

The bootstrap creates no signing identity, production key, API token or queue key.

## Runtime authority configuration

The signed transport expects these non-secret build values:

- `FORGE_API_BASE_URL`
- `FORGE_ASSIGNMENT_KEY_ID`
- `FORGE_ASSIGNMENT_PUBLIC_KEY_B64`
- `FORGE_RECEIPT_KEY_ID`
- `FORGE_RECEIPT_PUBLIC_KEY_B64`

The canonical domain-bound helper fixes `FORGE_API_BASE_URL=https://forge.mftintelligence.com` and requires the four public authority values explicitly. Missing or invalid authority configuration leaves backend transport disabled and capture locked. The client does not invent fallback trust.

Optional backend review, field-dataset, video-derivation and fault-ledger surfaces are separately provenance/configuration gated. Partial or hash-mismatched configuration fails closed rather than selecting an unqualified implementation.

## Validation state

The private repository workflow `.github/workflows/universal-forge-client-ci.yml` is prepared for:

- Flutter analyze + tests + web build + Android debug APK on Ubuntu;
- Linux desktop debug build;
- Windows desktop debug build;
- iOS simulator + macOS debug builds on macOS.

The private repository still has the documented pre-runner-assignment Actions blocker: current private jobs end with no executable steps. Those failures are not represented as Flutter compilation failures, but they also do **not** qualify the private source.

A separate public qualification branch in `evansmusitu/aurora.com` performs source-free public dependency/toolchain smokes using Flutter 3.47.2 and public package surfaces only, without MUSITU application source, schemas, endpoints, keys, customer data or private artifacts.

The original six-platform source-free client package/toolchain run `34682073828` is **SUCCESS**. The later exact video-review admission authority, branch `foundry-forge-video-review-toolchain-20260912` at commit `4f63dfe54c625d0f54fc64cad65dcbca7e2529fd`, run `34702871510`, is also **SUCCESS** across Android, iOS simulator, web, Windows, macOS and Linux. It compiles the exact public memory-playback API surface used by the V12 privacy review and includes the required Linux `libmpv` system dependency.

These public qualifications earn public Flutter/package/toolchain compatibility for the tested surfaces on all six target families. They do **not** substitute for compiling the proprietary MUSITU application branch itself, so `private_client_compile_qualified=false` and `device_build_matrix_qualified=false` remain unchanged.

The authority/revocation continuation began in `evidence/app/MUSITU_FORGE_UNIVERSAL_CLIENT_V6_20260912.json`; the later V8 correction explicitly supersedes its overstatement of live-entrypoint coverage after the privacy-reviewed V2 path was discovered and repaired. The backend/controller signed-revocation regression remains valid, while live-entrypoint Flutter compilation remains unearned.

V10 records locally executed synthetic mechanics for deterministic video derivation, derived-frame V9 admission, a complete V9-ready synthetic capture set, and append-only fault-episode recording. Synthetic fixtures are not field evidence and do not change any real-external-evidence claim.

V12 records the qualified public playback dependency admission and the implemented in-memory full-clip anti-skip privacy gate. V14 records the corrected FORGE service origin, source-bound V3 health regression, and deployment-probe contract. Neither record upgrades private Flutter compilation or live deployment claims.

## Remaining implementation / evidence gates

1. Execute analyzer/tests/builds against the actual private client source on a private Flutter-capable runner or equivalent private execution surface.
2. Qualify the exact video-derivation source and pinned FFmpeg/ffprobe bytes on the authoritative CPython 3.12.13 / Linux x86_64 / glibc 2.39 target, then qualify/deploy the full V3 custody backend with external authority configuration.
3. Provision and independently verify the `forge.mftintelligence.com` DNS/TLS/backend route with the V14 health probe before setting any backend-deployed claim true.
4. Keep expert credential creation, expert review submission, consensus formation and field-evaluation receipt custody behind their separate qualified external-authority workflows; the client must not fabricate any of them.
5. Produce signed internal Android/iOS/PWA/desktop artifacts only after private-source compilation passes.
6. Keep production store signing and production publisher signing as separate external-authority gates.
7. Acquire required real partner/technician field evidence, independent expert credentials and a real external evaluation receipt before any production/commercial/superiority claim.

## Truth boundary

The new workflow does not change these claims without their separate evidence:

- `private_client_compile_qualified=false`;
- `device_build_matrix_qualified=false`;
- `backend_deployed=false`;
- `qualified_video_derivation_runtime_available=false`;
- `production_signing_authority_connected=false`;
- `production_authorized=false`;
- `commercial_candidate_sealed=false`;
- `real_field_evidence_complete=false`;
- `real_external_expert_credentials_present=false`;
- `real_field_evaluation_receipt_present=false`;
- `d12_identity_resolved=false`;
- `superiority_certified=false`.

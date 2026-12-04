# FORGE × Store private metadata continuation — 2026-12-04

Status: candidate code qualified; no live admission or commercial release.

Authoritative protected main at inspection ccb561a63f677ee99b343db69a28d8cc88c5cf5b. Original delivery source a2e95fd6e194c4d5b6400fc088f6ed3a93a48642; exact immutable provider identifiers and hashes are in FORGE_PRIVATE_DELIVERY_CANDIDATE.json. The verified private package remains owner-only and read-only Linux AMD64. Delivery run 47096429522 SUCCESS; independent readback 47108129855 attempt 2 SUCCESS. Preserve releases 467649713/467574194 and assets 826905568/826677142. Receipt artifact expires 2027-01-02; fail closed if required evidence unavailable.

## Implemented candidate
The existing admission workflow is adapted, not replaced by an uncontrolled parallel workflow. Protected main, manual dispatch, exact expected commit, environment and existing enable-variable gates remain. Its verification job uses contents:write only because the provider requires it to GET owner-only draft bytes, actions:read, no OIDC. It validates source/readback ancestry, exact successful attempt/job and log values, receipt/archive and release/asset identities, anonymous denial, full package SHA/size/format and current main. The OIDC job receives only the manifest/verifier evidence digest; contents:read, id-token:write; binary and review switches false. It sends the exact private provenance tuple to the Store and requires an independent fresh-token readback. No raw credentials or private receipt IDs printed. No package rebuild or publication.

Exact candidate variables remain required; no live configuration changed:
- FORGE_STORE_BUILD_WORKFLOW_ID=439302601
- FORGE_STORE_ARTIFACT_NAME=forge-private-main-package-receipt (receipt ZIP only)
- FORGE_STORE_PACKAGE_FILE=musitu-forge-v10-private_10.0.0~private1_amd64.deb (local verified Debian identity, not an Actions ZIP member)
- FORGE_STORE_API_ORIGIN and FORGE_STORE_OIDC_AUDIENCE must be approved/read back from existing real provider configuration, not invented.
- FORGE_STORE_ADMISSION_ENABLED must remain disabled until reviewed hosted acceptance.

## Qualification
Red 516e57d0ba70b860c8aa25995bf2ff1190195c90 / 47341582242: four expected contract assertion failures.
Green source 4a17fe8f6ddba1d18b76bda081ad839be51443ed / 47342216168: offline 25/25, real job-log transport READBACK_LOG_DENIED.
Corrected exact source 8790896d9c4858b728e7a126ae18edfaa09d824e / 47342603264: offline 25/25 job 145074031918; actual read-only historical run/attempt/log binding job 145074031198 PASS, using bounded signed HTTPS redirects without forwarding GH_TOKEN. Actual read-only evidence check has no draft access/OIDC; it does not replace successful independent byte retrieval or prove a hosted admission. One additional exact receipt/asset binding regression was added after implementation; not a pre-implementation red cycle.

Companion Store candidate: evansmusitu/mft-axiom-build branch integration/musitu-store-forge-private-delivery-20261204, tested b6d8a6c31a8361091e9fa7b529e107612b1c0b16 / run 47342479935, 66/66 Node/Worker, actual disposable SQL, 1/1 restricted HTTP/PostgreSQL integration. See evidence/musitu-store/FORGE_PRIVATE_DELIVERY_ADMISSION_20261204.md for full ledger. Existing Store drafts #258/#259 not merged.

## Mandatory gates remain
Actual protection rerun 46547883984 job 145075178459: environment node EN_kwDOV_MPcs8AAAAGwa78ow; main protected; branch policy present, zero required reviewers, prevent_self_review=false, protected_branches_only=false. Exact custom branch patterns not read. Ruleset 28451260 active, PR requirement but zero approvals; no bypass/deletion/force-push. Independent review not certified. Existing musitu-reviewer permission read on FORGE, write on Store; no review approval inferred. Do not grant non-owner FORGE write, which violates owner-only package check. No environment or rule modification.
Live Store disabled hosting readback 46632311491 job 145074769434 PASS; all activation flags false, existing Worker version unchanged. Neon service login NOLOGIN, all relevant rows zero, new migration not applied. Hosted actual issuance, approved authority/enrollment, durable metadata receipt, private quarantine, independent app review, customer runtime/identity/entitlements, Paynow settlement, customer acceptance and release authorization remain open. Do not claim customer release.

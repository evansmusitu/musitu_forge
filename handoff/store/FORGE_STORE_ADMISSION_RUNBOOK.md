# FORGE private Store admission — qualification runbook

Draft candidate only. No production release, commerce, signing or public distribution is authorized.

The manual admission workflow requires the exact protected main commit, a successful qualified build workflow/run, a single named artifact and approved installable package member, an owned HTTPS Store origin and matching workload audience. It uses a short-lived GitHub assertion; never copy, retain or print it. The Store must use the immutable repository identity and exact environment node ID, and issue a scoped short-lived metadata credential. A pending metadata receipt is not an uploaded artifact, review approval or release.

## Required operator controls
1. Independently approve the exact candidate revisions; do not merge or bypass review automatically.
2. Protect main with required reviews and passing checks, no bypass or force push. Configure forge-store required reviewer(s), prevent self-review and restrict deployments to approved protected main. Read back actual settings.
3. Verify the current environment identity. Non-admission inventory run 46546826434 observed EN_kwDOV_MPcs8AAAAGwa78ow, main unprotected, no reviewer or branch policy. This is not enrollment approval.
4. Confirm genuinely cost-free approved private hosting, a scoped Store enrollment and a real HTTPS metadata endpoint. Do not use a fixture endpoint or token.
5. Identify a genuinely qualified installable build artifact, workflow ID, artifact name and exact package member for the same protected main SHA.
6. Only after approval, set repository/environment variables FORGE_STORE_BUILD_WORKFLOW_ID, FORGE_STORE_ARTIFACT_NAME, FORGE_STORE_PACKAGE_FILE, FORGE_STORE_API_ORIGIN and FORGE_STORE_OIDC_AUDIENCE from verified sources, then enable FORGE_STORE_ADMISSION_ENABLED. Do not invent any values. Dispatch with the verified build_run_id.
7. Read back the exact pending metadata receipt and reconcile its source and package identity. Preserve redacted run/receipt evidence. Never print raw credentials.
8. On any failure, disable admission and revoke enrollment. Do not change guards to make a failed test pass.

Binary and review workflow switches are hardcoded false. The client implementations are tested against fixtures only. Enabling either needs separately approved hosted storage, orphan/ambiguous commit recovery, real artifact verification and reviewer controls. No independent review decision has been issued.

## Evidence
- Real GitHub issuer signature/JWKS compatibility and non-secret protection inventory: run 46546826434. This was a non-admission branch assertion, not an environment-bound admission credential.
- Client unit test run 46545037279: nine passed.
- Store draft PR evansmusitu/mft-axiom-build#259; base Store integration draft #258. Existing FORGE PR #1 untouched.

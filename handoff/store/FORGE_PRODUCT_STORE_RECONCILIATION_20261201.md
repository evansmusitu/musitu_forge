# FORGE product + Store integration reconciliation — 2026-12-01

Private candidate, not an installable release or admission authorization.

- Protected main base: 19ceb4563e35c4775c2a63708e864d93f05b609f.
- Product continuation PR #1: ada9ba523e3d0ae2778ce7f6be70aa903bfca73c.
- Admission client PR #2: 2b1f485a84818c6336638bc145c6d05abf54aba2.
- Common ancestor of main and PR #1: 538606ae928ea13eadf71f6ed1a26266aa31f445.
- Reconciled commit: 69268782881e323e39cb8e771e100db8f4d898b3; tree c5e1ff272b1c40053c1a3f5b4457b0a614765bc9.
- Compared complete non-tree entries (path, blob SHA, mode). No overlapping changes between product draft and six main additions / seven admission-client additions. All 252 entries reproduced exactly, no deletions or content changes. Main and both drafts retained as parents. No source branch or protected main was rewritten.

## Qualification boundary

The lightweight combined offline trust workflow exercises the existing admission client and catalog verifier together; it does not deploy, request an OIDC token, create a receipt, qualify a package, or grant production authority. The prior client matrix (46417649117) was successful at the product draft, but its artifacts explicitly carry the non-distributable marker. The existing admission client denies that marker. Do not remove it to manufacture eligibility.

The exact-runtime gate 46416756786 failed, including self-check and forge-mastery-status. The product PR records unresolved manifest dependency drift and custody races/recovery defects. That gate is not waived. The historical unsigned handoff workflow is retained as history, not a valid admission path: it does not enforce the protected-main provenance and package denial checks in the new client. Do not dispatch it for Store admission.

The Store endpoint's corrected owner signature and rate-limiter proof are documented in Store PR #259 at c071f8fad05c6a848df30a77d0cafdbe0bfebba3. Hosted identity and replay, verified installable build from protected main and actual durable receipt remain open. Keep enrollment and activation disabled. No independent reviewer added.

Next: repair exact-runtime manifest consistency and custody regressions, requalify the product, integrate approved source through protected main, build a real eligible package using a distinct qualified release-candidate workflow, then execute authorized admission. No public distribution or payment activation.


## Custody repair continuation — 2026-12-01

- Red: run [46642265666](https://github.com/evansmusitu/musitu_forge/actions/runs/46642265666), 5 expected failure assertions and one valid signing test. Green: [46642395944](https://github.com/evansmusitu/musitu_forge/actions/runs/46642395944), 6/6. Commit 8d48b42939f5c14fe5fe8f45daa18646ad5b1cfc rejects symlinked key path components using descriptor-relative no-follow opens, checks actual file type and permissions on each read, retains valid Ed25519 signing. Unsupported secure-open platforms fail closed.
- Red: [46642674784](https://github.com/evansmusitu/musitu_forge/actions/runs/46642674784), interrupted still-image commit reproduced FileExistsError in both upload stores; existing cross-technician binding and revoked-authority cases passed. Green: [46642785609](https://github.com/evansmusitu/musitu_forge/actions/runs/46642785609), 6 signer + 3 custody test methods passed, including recovery subtests for both classes. Commit dc8c6615b8e815b1b115167e6f882a0e8f44e403 recovers original signed receipt on collision only with matching exact image binding and valid current signer. Derived still-image commits share base logic; video commit behavior unchanged. The tests use actual filesystem and cryptography with fixture authority/core import; not a full runtime, power-loss or concurrent-process qualification. Historical key rotation is not certified (recovery with a different signer fails closed). Global evidence-ID collision across technicians is still denied, not solved; concurrent field-dataset admission, partial writes, video recovery and other custody filesystem paths remain open.
- Retrieved original exact-runtime artifact 15378256651 from run 46416756786, ZIP SHA256 63724a412af6293ef5470c42accddd35afa245e5b43ea5ba16f451943040cad3. Actual summary: 130/130 custody tests (111/111 historical subset), 335/338 V9 discovery tests passed, 1 failure, 2 skipped. Only failed discovery test: test_self_check_verifies_bundled_runtime. CLI self-check and forge-mastery-status exit 1. Rootfs/lineage, real OCR and pristine tree gates passed.
- Actual self-check problems: three dependency version mismatches (cryptography/cffi/pycparser); source manifest 71 discrepancies (10 hash, 10 size, 4 missing, 47 unexpected); vendor manifest 277 discrepancies (76 hash, 33 missing, 168 unexpected). Mastery status: source_inventory_freeze_mismatch. These are not solved by editing expected return codes, suppressing gates or blindly rehashing current bytes. Need actual pinned V9 product/overlay and authoritative manifest generation tools, controlled delta validation and independently reproducible V10 successor, then complete exact-runtime CI on reconciled source. Do not mutate historical V9.
- No new provider credentials, no deployment or protected main modification, no enrollment or admission. Draft #3 retained. Next executable tasks: inspect authoritative V9 archive/manifests; repair remaining custody races and crash cases with regression coverage; qualify successor and actual protected-main package. No additional independent reviewer added.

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

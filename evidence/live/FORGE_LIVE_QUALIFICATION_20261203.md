# FORGE live qualification, 2026-12-03

Scope: the public edge `forge.mftintelligence.com` and an isolated Modal backend used only for
qualification. Every identity is synthetic and is revoked at the end of each run. Nothing here is
field evidence, and `production_authorized` stays false. The machine-readable version is
`FORGE_LIVE_QUALIFICATION_20261203.json` next to this file. Live operations run from
`evansmusitu/mft-axiom-build`, branch `forge/edge-canary-20261203`, under the owner's 2026-11-30
authorization for FORGE deploys with canary and rollback.

## Edge Worker

- The hardened Worker (source sha256 `94ec9a79…3f41`, this repository at `ada9ba5`) has served
  100% since canary run 47046392113: 0% smoke 12/12, post-promote 12/12, rollback drill 11.3 s,
  roll-forward done. An independent boundary probe passed 13/13.
- Serving version now: `582446dc` (latest uploaded == deployed, single version at 100%).
- Every canary upload makes the canary the latest uploaded version, and Cloudflare inherit or
  content-only updates resolve against that version. A re-baseline therefore follows every
  canary: it uploads the pinned source with a fresh pilot proxy token allowed only in the pilot
  environment, smoke-tests it at 0%, promotes it, and now deletes the token of the version it
  replaced.

## Authenticated end-to-end runs through the production domain

| Run | Result | What it established |
|---|---|---|
| 47048801638 | 7/36 | New Modal proxy tokens need `proxy-tokens allow <token> main` on this RBAC workspace |
| 47050465281 | 34/37 | Found D-01 and D-03. Its restart checks are withdrawn (see D-04) |
| 47051105433 | 33/37 | Found D-02. Revoke-then-recreate failed (D-04) |
| 47052680547 | 33/37 | Same failures, reproduced |
| 47058302755 | 23/39 | Single-writer backend: revocation 4/4 and two real restarts proven. Found D-05 and D-06 |
| **47061607182** | **39/39** | All checks pass with this branch's app layer at `e24d844` |

Run 47061607182 covered, through the edge Worker with a 0% canary version override:

- CORS preflight, one-time activation codes, the protocol-digest gate and Ed25519-signed assignments, including tamper detection.
- Cross-technician denials, multi-chunk upload with idempotent retry, out-of-order and integrity rejection, resume, and commit binding.
- A signed `SERVER_SEALED` receipt and an identical receipt on retry.
- Raw video answered `425 video_derivation_runtime_not_qualified`, and the three unconfigured gates answered 503.
- A real backend restart (a different container served afterwards), followed by session and receipt persistence and device logout revocation.
- Partner revocation took effect on the next request, and it held after a second real restart.

## Defects found live and fixed

| ID | Defect | Fix |
|---|---|---|
| D-01 | Raw-video commit returned 500, not 425: the V3 handler matched a stale `VideoDerivationPending` class after the bootstrap re-imported the adapters | `37a987d` |
| D-02 | Errors answered before the request body was read ended in a TCP reset. The Modal relay then returned 500 for fault-episode submission (2 of 3 runs) | `43a710d` |
| D-03 | Custody changes committed from another Modal container are invisible to a running backend until it restarts, so out-of-band revocation did not take effect | Qualification backend is single-writer (mft-axiom-build `60c1ef6`). **Pilot V4 has the same split**; see below |
| D-04 | `modal deploy --strategy recreate` did not replace the serving container (one server start per run), so early "persistence across restart" passes proved nothing | Restart now stops the container and asserts that a different task serves (`60c1ef6`) |
| D-05 | This branch's base (PR #3) published no-clobber records with hard links. Modal Volume v1, the pilot's storage, rejects `link(2)` with EPERM (probe run 47060979797), so every upload failed, as 401 with internal paths in the message | `e24d844` (lock-guarded publication without hard links) and `0caa2ba` (OS errors map to 500 without details) |
| D-06 | Each re-baseline left one more live pilot proxy token. The workspace hit its token limit, the cleanup could not re-baseline, and a dead 0% canary stayed in the deployment as the latest version | mft-axiom-build `998496f`. Hygiene run 47059523285 retired the 4 tokens it had minted (49 to 46) and restored the edge. No other token was touched |

Every app-layer fix has a regression test that fails on the unfixed tree. The full custody suite
passes locally (148 tests, CPython 3.12.13, V9 core). Exact-runtime CI (attached CPython 3.12.13 /
glibc 2.39 rootfs, no network): run 47061620273 on `e24d844` passed custody 148/148, the historical
subset 111/111 and the regression script; run 47056608466 on `43a710d` passed custody 138/138.

## Pre-existing gate failure (not caused by this branch)

The exact-runtime gate is red on this branch and on the PR #3 base (run 47048794115) for the
same reason: V9 335/338 with `test_self_check_verifies_bundled_runtime` failing, and CLI
`self-check` and `forge-mastery-status` returning 1. The self-check compares the overlaid V9 tree
with D10-era manifests. Those report 71 source and 277 vendor mismatches, and
cryptography/cffi/pycparser version pins that predate the cryptography 50.0.1 upgrade. Mastery
status reports `source_inventory_freeze_mismatch`. Regenerating those manifests belongs to the V10
metadata lane and must reproduce its evidence; it was not changed here.

## The pilot backend is unchanged

`musitu-forge-private-staging` still runs pilot V4 with the V46 app layer (hashes match `ada9ba5`).
It is affected by D-01, D-02 and D-03, and not by D-05. The pilot has no enrolled technicians, so
no field user is affected today. D-03 must be fixed before the first real enrollment, because a
revocation recorded from another container would not stop a running backend.

Next step: pilot V5 = the qualified single-writer class plus the app layer at a pinned commit, on
the existing state volume and signing keys. Roll it out behind a 0% edge version, promote it, keep
V4 deployed for rollback, then re-baseline.

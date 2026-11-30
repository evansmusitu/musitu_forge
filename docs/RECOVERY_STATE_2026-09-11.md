# MUSITU Foundry + FORGE — Forensic Recovery State

Date: 2026-09-11
Working branch: `recovery/d12-forensic-bootstrap-20260911`

## Purpose

Recover the exact authoritative Foundry + FORGE lineage before commercialization work mutates or replaces historical evidence.

## Recovered D10 authority

Release ID:

`MFT_UNIFIED_SOVEREIGN_FOUNDRY_FORGE_CONTINUAL_CALIBRATION_D10_2026-08-29`

Verified release properties from preserved evidence:

- ZIP SHA-256: `34405cb7209b9f13f67b36d041e4206f85e2f1c787a243cb3b3ec5da3b37ffb4`
- ZIP size: 162,496,010 bytes
- ZIP members: 4,558
- source-tree tests: 224/224 PASS
- fresh-extraction tests: 224/224 PASS
- declared capabilities: 54
- declared operations: 37
- browser-controllable operations: 35
- hidden operations: 0
- registry records: 49
- Capability Genome records: 36
- ledger entries: 223
- clean-room platform: Linux x86_64, CPython 3.12.13, glibc 2.39
- production authority: false
- international frontier supremacy: NOT_CERTIFIED

D10 was explicitly a continuation from the sealed D9 real-data release. It added calibrated speech confidence, finite-sample PV prediction intervals, site-power uncertainty, and learned OOD abstention without mutating the D9 point-model weights.

## Recovered D11 training lineage

Campaign:

`MFT_D11_QWEN35_4B_ROUTED_SPECIALIST`

Base model contract:

- loader repository: `unsloth/Qwen3.5-4B`
- loader revision: `3764fa359b9082ea5a1e4a5e3ac3aaf6e9671636`
- upstream repository: `Qwen/Qwen3.5-4B`
- upstream revision: `851bf6e806efd8d0a36b00ddf55e13ccb7b8cd0a`
- license recorded in training contract: Apache-2.0
- parameter count: 4,659,865,088
- method: 16-bit LoRA SFT
- max steps: 1,200
- effective batch size: 8
- learning rate: 5e-5
- LoRA rank/alpha: 16/16
- seed: 3407
- training examples: 32,000
- evaluation examples: 1,024

### Stage 3

Verified completed boundary:

- stage: 600 -> 900
- status: COMPLETE
- checkpoint root: `checkpoints/checkpoint-900`
- train loss at boundary: 0.2654
- continuation manifest SHA-256: `40d02f99c963a52be41addf66dc0542b5afb01882f4c2d4702225fbb71cc952c`
- continuation aggregate digest: `5c2b5f6c5bce01a300839983e48c2d27717b5ace0bb49a42f9cc183d06fc6c14`
- adapter SHA-256 at checkpoint-900: `5dd79385b653887d97421484092ba95a215983ccba685222827b6fa311b5c2a4`

### Stage 4 submission

Verified child build:

- stage: 900 -> 1200
- run ID: `MFT_D11_QWEN35_4B_ROUTED_SPECIALIST_STAGE_04_20260831`
- local source SHA-256: `5e1d20bda975665d179e2a54ea544923885d4db778cab2850ca860f73df1ffd2`
- source ZIP: `MFT_D11_QWEN35_STAGE4_READY_TO_SUBMIT_20260901.zip`
- source ZIP SHA-256: `7ab6c9061ea9806d902d51d5c9a39a213c8233be33ba265950626e4f95255674`
- local unit tests: 32 passed, 0 failed
- Python compile: PASS
- Kaggle kernel: `tallyvans/mft-d11-qwen3-5-4b-training-stage-4`
- Kaggle version: 1
- private: true
- accelerator: NvidiaTeslaT4
- internet enabled: false
- push HTTP: 200
- pullback HTTP: 200

The preserved transition snapshot was taken while Stage 4 was still running. At that timestamp, full 1,200-step completion and final held-out evaluation were not yet verified.

## Later evidence about D11

A later Generation-1 backbone tournament preregistration names the candidate:

`unsloth/Qwen3.5-4B + completed D11 LoRA lineage`

and records revision:

`D11_COMPLETED_STAGE4_LINEAGE`

This is evidence that the project later regarded the Stage-4 lineage as completed. It is **not** a substitute for direct recovery and hashing of the final Stage-4 remote output archive and final held-out evaluation artifacts.

Until those bytes are recovered, D11 is admitted here as a recovered training lineage/challenger rather than silently promoted as a fully reverified production model.

## D12 recovery status

Project history states that Foundry + FORGE advanced to D12. Current Library searches recovered D10 and extensive D11/Generation-1 material but no artifact explicitly named or proven as the authoritative D12 release.

Therefore:

- D12 is **not reconstructed from memory**.
- D10 is **not relabeled D12**.
- D11 is **not relabeled D12**.
- The next authority action is to recover the exact D12 artifact or the remote evidence chain that produced it.

## Required remote recovery targets

Primary private Kaggle source:

`tallyvans/mft-d11-qwen3-5-4b-training-stage-4`

Expected successful final output set includes, where produced by the final-stage source:

- final Stage-4 archive
- `D11_STATUS.json`
- `D11_TRAINING_CAMPAIGN.json`
- `D11_TRAINED_HELDOUT_LOSS.json`
- `D11_RELEASE_MANIFEST.json`
- final continuation manifest
- final archive metadata/hash record

After those bytes are recovered, trace the immediate descendants and determine the exact D12 identity from evidence rather than naming convention alone.

## Commercialization gate

Commercial hardening begins from the newest verified descendant only after recovery. Historical packages remain immutable evidence. Any commercial GA descendant must have its own identity, hashes, security evidence, deployment evidence, and claim boundary.

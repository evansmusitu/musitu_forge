# F-01 dependency qualification target

Target dependency: `cryptography==50.0.1`

Target wheel:

`cryptography-50.0.1-cp39-abi3-manylinux_2_34_x86_64.whl`

Expected SHA-256:

`9dde0a357190eb3b1da1bb9ab750e9c85cba82ca5977aa0836cbb94e92611239`

Expected embedded OpenSSL identity for the 50.0.1 wheel family: `OpenSSL 4.0.2`.

Declared target runtime contract: Linux x86-64, CPython 3.12, glibc >= 2.34.

## Required qualification before F-01 can close

The exact wheel bytes must be acquired, the expected SHA-256 must match, package metadata must report 50.0.1, executable import must succeed under CPython 3.12, Ed25519 sign/verify must succeed, the embedded OpenSSL runtime identity must be inspected, and the resulting exact dependency bytes must then replace the historical vendored 46.0.0 tree before the full clean-room descendant suite is rerun.

Current status: **OPEN**. GitHub Actions is failing before runner assignment/step execution and the current local container cannot resolve the upstream Python/wheel download hosts, so no target-runtime qualification result is claimed.

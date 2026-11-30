# mftintelligence.com domain-bound client build contract

## Domain family and FORGE service origin

The selected MUSITU product domain family is:

`mftintelligence.com`

MUSITU services use dedicated subdomains so one product does not silently take over another product's route. The canonical Foundry + FORGE API origin is therefore:

`https://forge.mftintelligence.com`

For a domain-bound FORGE client build, `FORGE_API_BASE_URL` MUST be exactly that HTTPS origin. The Flutter runtime still reads the value through `FORGE_API_BASE_URL`; this preserves explicit build provenance and avoids silently inventing transport authority inside source code.

The bare root `https://mftintelligence.com` is the product-domain family root, not the FORGE custody API origin. This corrects the earlier V13 root-origin interpretation without rewriting the historical V13 evidence record.

This contract does **not** assert that the backend is currently deployed or reachable at the FORGE subdomain. Domain selection and deployment verification are separate evidence claims.

## Required non-secret authority inputs

A domain-bound build also requires all four externally supplied public-authority values:

- `FORGE_ASSIGNMENT_KEY_ID`
- `FORGE_ASSIGNMENT_PUBLIC_KEY_B64`
- `FORGE_RECEIPT_KEY_ID`
- `FORGE_RECEIPT_PUBLIC_KEY_B64`

The two public-key values MUST decode to exactly 32 bytes because the client verifies Ed25519 signatures. These values are public verification material, not signing secrets.

Production private signing keys, publisher keys, Android release keystores, Apple signing identities, API session tokens and one-time activation codes MUST NOT be supplied to the Flutter build command or committed to this repository.

## Reproducible helper

From `apps/musitu_forge_client`, use:

```text
python tool/build_mftintelligence_client.py --target <target>
```

Supported targets:

- `web`
- `android-debug`
- `linux-debug`
- `windows-debug`
- `macos-debug`
- `ios-simulator`

The helper:

1. fails unless all required public-authority variables are present and valid;
2. pins `FORGE_API_BASE_URL` to `https://forge.mftintelligence.com`;
3. passes the five values as explicit Flutter `--dart-define` arguments;
4. performs `flutter pub get` before the build;
5. creates no signing identity and performs no publisher-signing act.

## Deployment verification

`tool/verify_mftintelligence_forge_deployment.py` probes only the canonical FORGE service origin and validates the public health contract over certificate-verified HTTPS. A successful probe is evidence of observed service reachability and contract compatibility at the time of the probe; it is not production authorization, signing-authority qualification, field-evidence completion, or commercial sealing.

## Claim boundary

A successful helper invocation proves only that a particular client artifact was built with the canonical FORGE service origin and supplied public verification authorities. It does not by itself prove:

- that `forge.mftintelligence.com` is serving the FORGE backend;
- that the supplied public keys correspond to a live production signing service;
- production authorization;
- store readiness or publisher signing;
- real partner/technician enrollment;
- real field evidence, expert consensus, or external evaluation;
- commercial sealing or superiority.

Until those independent gates are earned, the project must keep the corresponding truth-boundary values false.

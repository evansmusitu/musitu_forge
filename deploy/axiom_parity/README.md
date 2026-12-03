# MUSITU FOUNDRY + FORGE — Axiom-parity deployment plane

This deployment plane ports the proven Axiom GitHub → Cloudflare → private Modal architecture to the current FOUNDRY + FORGE authority without changing product semantics or upgrading unearned claims.

## Authority split

- **GitHub**: private source, CI/CD, source/evidence binding, encrypted runtime transport and deployment workflows. GitHub is not the always-on production runtime.
- **Cloudflare**: public edge at `https://forge.mftintelligence.com`, D1 request/rate state, protocol gate, security headers and proxy boundary.
- **Modal**: private authenticated compute/runtime. The Modal endpoint MUST require proxy authentication and MUST NOT be exposed anonymously.
- **MUSITU Store**: application/package/catalog signing, release admission and install/distribution authority. No application publisher private key is stored in this repository.

## Required Cloudflare bindings

- D1 binding: `FORGE_DB`
- vars: `MODAL_ORIGIN`, `FORGE_PROTOCOL_DIGEST`, optional `FORGE_EDGE_RPM_LIMIT`
- secrets: `MODAL_KEY`, `MODAL_SECRET`

The Worker forwards user `Authorization`, `Origin`, content headers and `X-MUSITU-*` protocol/integrity headers to the canonical backend. It strips any caller-supplied `Modal-Key`/`Modal-Secret` and injects the private Cloudflare-held Modal proxy credentials.

## Required GitHub deployment secrets

Cloudflare deploy:
- `CLOUDFLARE_EMAIL`
- `CLOUDFLARE_GLOBAL_API_KEY`
- `FORGE_MODAL_ORIGIN`
- `FORGE_MODAL_PROXY_KEY`
- `FORGE_MODAL_PROXY_SECRET`

Modal deploy:
- `MODAL_TOKEN_ID`
- `MODAL_TOKEN_SECRET`
- `FORGE_RUNTIME_TRANSPORT_SECRET`

The Modal deployment also requires a verified encrypted runtime payload under `deploy_payload/forge_runtime/`. That payload must contain the exact qualified product/runtime/core bytes needed by the current backend. Missing payload or hash mismatch is a hard failure.

## Runtime signing boundary

MUSITU Store is the **application release signer/distributor**. The current backend's Ed25519 assignment/receipt signatures are service-runtime integrity signatures, not application publisher signatures. They remain external to the immutable release and must be supplied to the runtime through its private operational authority. This deployment plane does not silently substitute MUSITU Store catalog signing for the backend receipt protocol.

## Truth boundary

Deploying this plane does not by itself establish production authorization, real field evidence, external expert consensus, independent field evaluation, D12 identity, or superiority. `/v1/health` must continue to report `production_authorized=false` until those gates are genuinely earned.

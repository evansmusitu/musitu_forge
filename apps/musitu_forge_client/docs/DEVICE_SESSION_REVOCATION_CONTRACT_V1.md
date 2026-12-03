# MUSITU FORGE device-session revocation contract v1

This contract defines revocation of one short-lived device bearer. It does not
revoke the technician globally, modify field-partner authority, delete encrypted
evidence, or create production authorization.

## Server route

`POST /v1/device/session/revoke`

Required request properties:

- exact `X-MUSITU-Client-Protocol` equal to the V9 protocol digest;
- `Authorization: Bearer <device session token>`;
- no caller-supplied technician identity or revocation target;
- no production private signing material.

A successful request returns HTTP `204` with an empty body.

## Session binding and revocation state

The server stores only SHA-256 of bearer tokens. A session must already exist,
remain unexpired, use a private regular `0600` state file, and pass its stored
token-digest binding checks.

Revocation is append-only. The original session record is not deleted or
rewritten. Instead the server creates an owner-only `0600` marker under the
external session state root containing:

- schema `musitu.forge.revoked_device_session.v1`;
- exact bearer SHA-256;
- technician ID already bound by the existing session record;
- timezone-aware revocation time;
- fixed reason `device_logout`.

A repeated revocation of the same correctly bound session is idempotent.
Tampered, symlinked, permission-weakened, digest-mismatched, technician-mismatched
or malformed revocation markers fail closed.

## Authorization effects

Once the bearer itself is revoked it is rejected by both:

1. ordinary authenticated FORGE operations; and
2. the special authority-status identity path that otherwise permits a still-
   valid device session to retrieve a signed negative authority state after
   technician or assignment revocation.

Revoking one bearer does not revoke another bearer for the same technician.
A device may revoke its own still-valid bearer after technician revocation,
because requiring an active technician at logout time would trap a compromised
session.

## Client behavior

For a still-valid local session, logout is remote-first:

1. read the short-lived bearer from platform secure storage;
2. call `/v1/device/session/revoke` with the exact protocol digest;
3. require HTTP `204`;
4. only then delete the local API session;
5. clear selected assignment/current-authority UI state;
6. preserve the encrypted evidence store and queue-encryption key.

If remote revocation fails for a still-valid bearer, the client retains the local
bearer so the user can retry. Silently deleting it would remove the device's
ability to revoke a potentially stolen copy.

If the local session metadata says the bearer is already expired, the bearer is
already unusable by the server and may be cleared locally without a network
request.

## Evidence boundary

Local backend regression can prove the mechanics above. It does not prove that a
production backend is deployed, that `forge.mftintelligence.com` is provisioned,
or that the private Flutter client has compiled on the target device matrix.
Those remain separate gates.

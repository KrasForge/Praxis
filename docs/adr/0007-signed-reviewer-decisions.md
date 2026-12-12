# 0007. Reviewers decide effects with signed statements

- **Status:** Accepted
- **Date:** 2026-12-12
- **Supersedes:** none
- **Issue:** #283

## Context

ADR 0002 lets a delegating client post an approval for a user it vouches for.
The decision then rests on that client's bearer token alone: nothing in the
journal shows what the reviewer saw, and a replayed or rebound request is
indistinguishable from a new one. Modulo already signs reviewer decisions
(`modulo.approval.decision.v1`, Ed25519 over a canonical JSON array) for its own
offline evidence. Its reviewers also need one inbox across processes, not one
list per process.

## Decision

1. The host verifies Ed25519 in the standard library (`praxis.kernel.ed25519`,
   RFC 8032 section 6), so Praxis keeps zero runtime dependencies. It only
   verifies in production; signing exists for tests.
2. Trusted signers are listed in `[[decision_signers]]` with their client and
   SubjectPublicKeyInfo key. The public key in an envelope is ignored: `keyId`
   selects a configured key, and is the SHA-256 of its DER.
3. `POST /v1/effects/{effect_id}/decision` takes `{"envelope": ...}`. The
   statement must name the effect id, its current version, its process, its
   attempt, and `evidenceDigest` = the SHA-256 of the effect's identity, kind,
   target and payload. A statement for an older version, another attempt or
   different content is refused.
4. The signed `actor` becomes `<signer client>/<actor>`, and the ADR 0002
   approver rules decide whether that person may decide this effect. The
   delegating client's own identity does not count as the approver.
5. An approval applies the effect at once under its idempotency key. Settled
   outcomes (applied, rejected, failed) are stored per `idempotencyKey`: a replay
   returns the stored response, and another statement under the same key is a
   conflict. An uncertain outcome is not stored; replaying the statement re-drives
   the effect, which an adapter never sends twice, and only the person whose
   approval is on record can do that.
6. `GET /v1/effects/pending` lists every pending effect the caller may see, and
   `GET /v1/effects/events` streams `effect.*` events (SSE, resume with
   `after` or `Last-Event-ID`). Both use the role `approve`.

## Consequences

- A host without `[[decision_signers]]` answers 503 on the decision route; the
  ADR 0002 routes are unchanged.
- The journal shows which signer and person approved an effect. Modulo keeps the
  envelope for offline verification.
- Rotating a signer key is a configuration change; statements signed by a removed
  key are refused after the reload.
- The verifier is not constant time. It handles only public data, so that is
  acceptable; the host must not use `sign` with a long-lived secret.

# 0016. A finished process has a signed receipt

- **Status:** Accepted
- **Date:** 2026-12-23
- **Supersedes:** none

## Context

To prove what was verified and published, a reader needed the journal.

## Decision

1. `GET /v1/processes/{id}/receipt` returns `praxis.receipt` version 2 for a process in a
   final state: the digests of the spec, the contract and each artifact, the verification,
   the generation and the canonical revision.
2. It is signed with Ed25519 over the canonical JSON of all other fields. The host makes
   the key at the first start, in `data_dir/receipt.key` with mode 0600.
   `GET /v1/receipt-key` gives the public key.
3. The receipt is built from the journal alone, so it is the same after a restart.

## Consequences

A receipt proves what this host recorded. It is no attestation of a worker. Whoever reads
`receipt.key` can make receipts: back it up as a secret. Keep the public keys of replaced
keys, or old receipts cannot be checked.

## Compatibility

New routes only. A process that finished before this release has no artifact digests in its
journal, so it gets no invented ones.

## Verification

`tests/test_host_v2.py`.

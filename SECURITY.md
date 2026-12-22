# Security Policy

`commit-reveal` is a cryptographic library, so we treat security reports as our top priority.

## Reporting a vulnerability

`commit-reveal` is pre-launch. Security findings are tracked in **public issues** on purpose, so that fixes and discussion stay visible.

1. **Default:** open an issue with the `security` label: https://github.com/cryptuon/commit-reveal/issues/new
2. **If a finding must stay private** (for example, it affects a deployment someone else runs), use **[Report a vulnerability](https://github.com/cryptuon/commit-reveal/security/advisories/new)** instead, or email **contact@cryptuon.com** with the subject line `SECURITY: commit-reveal`.

We aim to acknowledge reports within 3 working days, and to agree a disclosure timeline with you if you reported privately. Please include:

- a description of the issue and its impact (which property breaks: hiding, binding, proof soundness, CLI storage, ...)
- a minimal proof of concept
- the affected version or commit
- any fix you'd suggest

We credit reporters in the release notes unless they prefer to stay anonymous. There is no bug bounty.

## Current status (December 2026)

- **Published advisory, unfixed: [GHSA-q6gw-w9gh-vxw9](https://github.com/cryptuon/commit-reveal/security/advisories/GHSA-q6gw-w9gh-vxw9) (high).** 1.0 commitments are not binding: a committer can shift bytes between the value and the salt, or exploit type confusion, to open one commitment to more than one value. The advisory lists workarounds (fixed salt length, a single value type, checking `verify_commitment_consistency` at reveal). The fix changes the commitment format and is tracked in [RFC #3](https://github.com/cryptuon/commit-reveal/discussions/3). **Until it ships, do not use 1.0 where a dishonest committer has something to gain unless you apply those workarounds.**
- No external audit has been done. The elliptic-curve code is a pure-Python, non-constant-time implementation written for this library.

## Supported versions

| Version | Supported |
| ------- | --------- |
| latest release on `main` | security fixes |
| older releases | no backports |

## What the library does and does not provide

**Provides**

- `secrets`-based salt generation (32 bytes by default) and nonce generation
- constant-time comparison (`hmac.compare_digest`) when checking a reveal
- an allow-list of hash algorithms (MD5, SHA-1 and SHA-224 are refused)
- a secure CLI (`commit-reveal-secure`) that never writes the committed value to disk. It does store the salt and the commitment with 0600 permissions, so anyone who can read those files can brute-force low-entropy values.

**What the Schnorr proof shows.** `create_zkp_proof` proves knowledge of a key derived from `(value, salt)`, bound to the commitment through the Fiat-Shamir challenge. It does **not** prove, before reveal, that the commitment opens to any particular or valid value. That link is checked at reveal time with `verify_commitment_consistency`. Range proofs and other statements about the committed value are not provided.

**Not provided / out of scope**

- side-channel resistance: scalar multiplication is not constant-time
- protection on a compromised host, or key management
- network transport, ordering or on-chain settlement (this is a library, not a protocol)

## Threat model assumptions

1. The library runs on a host you trust.
2. Salts stay secret until the reveal.
3. Parties agree out of band on the hash algorithm and value type used for a commitment.

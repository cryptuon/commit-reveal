# commit-reveal

**Cryptographic commit-reveal schemes with zero-knowledge proofs. Pure Python. Zero dependencies.**

---

<div class="grid cards" markdown>

-   **Multi-Algorithm Commitments**

    SHA-256, SHA-512, SHA-3, BLAKE2b/2s -- choose the right hash for your use case.

-   **Zero-Knowledge Proofs**

    Schnorr proofs on secp256k1, bound to a commitment. The link to the committed value is checked at reveal time.

-   **Audit Trail**

    Per-event integrity hashes for every operation. Not yet chained or signed.

-   **Secure CLI**

    Production command-line tool that never stores plaintext values on disk.

-   **Zero External Dependencies**

    Pure Python standard library. No supply-chain risk.

-   **Tested**

    mypy --strict, property-based tests with Hypothesis. Line coverage is about 42% today.

</div>

## Quick Install

!!! note
    `commit-reveal` is not yet published on PyPI (tracked in [#12](https://github.com/cryptuon/commit-reveal/issues/12)). Install it directly from GitHub.

```bash
pip install "git+https://github.com/cryptuon/commit-reveal.git"
```

## Quick Example

```python
from commit_reveal import CommitRevealScheme

scheme = CommitRevealScheme()

# Commit phase -- share the commitment, keep the salt secret
commitment, salt = scheme.commit("my secret value")

# Reveal phase -- prove you committed to this value
assert scheme.reveal("my secret value", salt, commitment)
```

### With Zero-Knowledge Proofs

```python
scheme = CommitRevealScheme(use_zkp=True)

commitment, salt = scheme.commit("secret")
public_key, R_compressed, challenge, response = scheme.create_zkp_proof(
    "secret", salt, commitment
)

# Anyone can check the proof is valid for this commitment and public key
assert scheme.verify_zkp_proof(
    commitment, public_key, R_compressed, challenge, response
)

# After the reveal, check the key matches the revealed value and salt
assert scheme.verify_commitment_consistency("secret", salt, commitment, public_key)
```

!!! note "What the proof shows"
    The proof shows knowledge of a key derived from `(value, salt)` and is bound to the
    commitment through the Fiat-Shamir challenge. It does not by itself prove that the
    commitment opens to any particular value; that link is checked at reveal time with
    `verify_commitment_consistency`.

## Next Steps

- [Getting Started](getting-started.md) -- installation and first steps
- [API Reference](api-reference.md) -- full method documentation
- [Use Cases](use-cases/index.md) -- auctions, voting, gaming, blockchain
- [Security Guide](security/index.md) -- threat model and best practices

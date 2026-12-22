<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/banner-dark.svg">
    <img src=".github/assets/banner-light.svg" alt="commit-reveal: commit-reveal library for Python with Schnorr proofs on secp256k1" width="100%">
  </picture>
</p>

<p align="center">
  <a href="https://github.com/cryptuon/commit-reveal/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/cryptuon/commit-reveal/ci.yml?branch=main&label=CI" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="License: MIT"></a>
  <img src="https://img.shields.io/badge/status-alpha-orange" alt="Status: alpha">
  <img src="https://img.shields.io/badge/token-none-lightgrey" alt="Token: none">
  <a href="https://github.com/cryptuon/commit-reveal/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22"><img src="https://img.shields.io/github/issues/cryptuon/commit-reveal/good%20first%20issue?label=good%20first%20issues" alt="Good first issues"></a>
  <a href="https://github.com/cryptuon/commit-reveal/discussions"><img src="https://img.shields.io/github/discussions/cryptuon/commit-reveal" alt="Discussions"></a>
  <img src="https://img.shields.io/badge/python-3.10%2B-3776AB" alt="Python 3.10+">
</p>

<p align="center">
  <a href="https://docs.cryptuon.com/commit-reveal/">Docs</a> ·
  <a href="https://commit-reveal.cryptuon.com/">Website</a> ·
  <a href="https://github.com/orgs/cryptuon/projects/1">Roadmap board</a> ·
  <a href="https://github.com/cryptuon/commit-reveal/discussions">Discussions</a> ·
  <a href="CONTRIBUTING.md">Contributing</a> ·
  <a href="https://github.com/cryptuon/talent">Talent hub</a>
</p>

---

## What and why

`commit-reveal` is a small, pure-Python library for commit-reveal schemes: you **bind** to a value now (publish a
hash commitment) and **announce** it later, so nobody can act on what they cannot yet see. It adds optional Schnorr
proofs on secp256k1 bound to the commitment, a hash-chained audit trail and a CLI that never stores plaintext, all on
the standard library alone. It is for developers building sealed-bid auctions, votes, commit-reveal randomness and
fair ordering, where front-running is a timing attack on information that leaked too early.

It is a **library, not a network**: it computes and verifies commitments and proofs; it does not run consensus, hold
funds, or settle on-chain by itself.

<p align="center"><img src=".github/assets/terminal.svg" alt="Terminal session: commit to a sealed bid with commit-reveal-secure, reveal it, then verify the Schnorr proof" width="860"></p>

## Status

Alpha (version 1.0.0 in `pyproject.toml`). **Not published on PyPI**: install from this repository (see Quick start).

> [!WARNING]
> **Security advisory, unfixed:** 1.0 commitments are not binding ([GHSA-q6gw-w9gh-vxw9](https://github.com/cryptuon/commit-reveal/security/advisories/GHSA-q6gw-w9gh-vxw9), high). Read the advisory's workarounds before relying on commitments where the committer could cheat. The fix is a versioned commitment format ([RFC #3](https://github.com/cryptuon/commit-reveal/discussions/3)).

| | |
|---|---|
| Works | Hash commitments (8 algorithms), reveal/verify, Schnorr proof creation and verification, consistency check at reveal, secure and legacy CLIs, migration tool, audit trail |
| In progress | Test coverage (about 42% today; the CLIs, migration tool and audit trail need tests), independent security review |
| Planned | Versioned commitment encoding with domain separation; optional minimal on-chain reference verifier ([ROADMAP.md](ROADMAP.md)) |

No external audit has been done, and the elliptic-curve code is a pure-Python, non-constant-time implementation.
Do not rely on it for value-bearing or adversarial use yet. See [SECURITY.md](SECURITY.md).

**Token:** none. This project has no token, and none is planned.

## How it works

The commit, reveal and verify flow through `CommitRevealScheme` (`commit_reveal/core.py`), which delegates the
optional proof to `CommitmentZKP` (`commit_reveal/zkp.py`):

```mermaid
sequenceDiagram
    participant C as Committer
    participant S as CommitRevealScheme (core.py)
    participant Z as CommitmentZKP (zkp.py)
    participant V as Verifier

    Note over C,V: Commit phase
    C->>S: commit(value)
    S-->>C: commitment, salt
    C->>V: publish commitment (keep value and salt secret)
    opt use_zkp=True
        C->>S: create_zkp_proof(value, salt, commitment)
        S->>Z: create_commitment_proof
        Z-->>C: public_key, R_compressed, challenge, response
        C->>V: publish public_key and proof
        V->>S: verify_zkp_proof(commitment, public_key, R, challenge, response)
        S->>Z: verify_commitment_proof
        Z-->>V: True or False
    end

    Note over C,V: Reveal phase (after the window closes)
    C->>V: value, salt
    V->>S: reveal(value, salt, commitment)
    S-->>V: True or False
    opt proof was published
        V->>S: verify_commitment_consistency(value, salt, commitment, public_key)
        S->>Z: verify_commitment_consistency
        Z-->>V: True or False
    end
```

> **What the proof shows.** `create_zkp_proof` derives a key `x = H(value || salt || tag)` and produces a Schnorr proof of knowledge of `x` for the public key `P = x*G`, with the commitment folded into the Fiat-Shamir challenge. That binds the proof to *this commitment and this key*. It does **not**, on its own, prove that the commitment opens to anything: the link between `P` and the committed value is only checked at reveal time with `verify_commitment_consistency(value, salt, commitment, public_key)`.

## Features

| Feature | Status | Link |
|---|---|---|
| Commitments with SHA-256/384/512, SHA3-256/384/512, BLAKE2b/2s | ✅ works | [`core.py`](commit_reveal/core.py) |
| Constant-time reveal check (`hmac.compare_digest`) and input validation | ✅ works | [`validation.py`](commit_reveal/validation.py) |
| Schnorr proofs on secp256k1 bound to the commitment | ✅ works | [`zkp.py`](commit_reveal/zkp.py) |
| Audit trail with per-event SHA-256 integrity hashes (detects accidental corruption; not yet tamper-evident against someone who can rewrite the log) | ✅ works | [`audit.py`](commit_reveal/audit.py) |
| Secure CLI that never stores plaintext values on disk | ✅ works | [`secure_cli.py`](commit_reveal/secure_cli.py) |
| Zero runtime dependencies (stdlib only), `mypy --strict` clean | ✅ works | [`pyproject.toml`](pyproject.toml) |
| Property-based tests with Hypothesis | ✅ works | [`tests/`](tests/) |
| Line coverage back to 90%+ | 🚧 in progress | [ROADMAP.md](ROADMAP.md#test-coverage) |
| Independent security review | 📋 planned | [ROADMAP.md](ROADMAP.md#crypto-security-review-highest-priority) |
| Versioned commitment encoding with domain separation | 📋 planned | [ROADMAP.md](ROADMAP.md#later--ecosystem-fit) |
| Minimal on-chain reference verifier (companion, optional) | 📋 planned | [ROADMAP.md](ROADMAP.md#cheapest-path-to-production) |

## Quick start

Requires Python 3.10+ (CI tests 3.10 to 3.14). The package is **not on PyPI**; install it from git:

```bash
pip install "git+https://github.com/cryptuon/commit-reveal.git"
```

### Basic commit-reveal

```python
from commit_reveal import CommitRevealScheme

scheme = CommitRevealScheme()

# Commit phase: share the commitment, keep the salt secret
commitment, salt = scheme.commit("my secret value")

# Reveal phase: prove you committed to this value
assert scheme.reveal("my secret value", salt, commitment)  # True
assert not scheme.reveal("wrong value", salt, commitment)   # False
```

### With zero-knowledge proofs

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

# After the reveal, check the public key matches the revealed value and salt
assert scheme.verify_commitment_consistency("secret", salt, commitment, public_key)
```

### MCP server

The package is not on PyPI, so install the optional stdio server from git with
`pip install "commit-reveal[mcp] @ git+https://github.com/cryptuon/commit-reveal.git"`.
See [MCP setup and forecast example](documentation/docs/mcp.md) for Claude Code, Claude Desktop, Cursor and VS Code.

### CLI

```bash
# Commit to a value (prompts securely, no echo)
commit-reveal-secure commit my-secret

# Verify the value later
commit-reveal-secure reveal my-secret

# List stored commitments
commit-reveal-secure list
```

### Development setup

These match [`ci.yml`](.github/workflows/ci.yml) and [AGENTS.md](AGENTS.md) (Poetry; Python 3.12 is the CI default):

```bash
git clone https://github.com/cryptuon/commit-reveal.git && cd commit-reveal
poetry install --with dev

# Tests (as CI does; benchmarks run separately with -m performance)
poetry run pytest tests/ -m "not performance"
poetry run pytest tests/test_performance.py -m performance --no-cov

# Lint, format and type checking
poetry run ruff check commit_reveal/ tests/
poetry run black --check commit_reveal/ tests/
poetry run mypy commit_reveal/ --strict

# Security lint
poetry run bandit -r commit_reveal/ -c pyproject.toml

# Docs site
poetry install --with docs && cd documentation && poetry run mkdocs build --strict
```

## Project layout

```text
commit_reveal/
  core.py          CommitRevealScheme: commit, reveal/verify, proof helpers
  zkp.py           secp256k1 arithmetic, SchnorrZKP, CommitmentZKP
  validation.py    input validation, ValidationError and SecurityError
  audit.py         hash-chained audit trail
  secure_cli.py    recommended CLI (commit-reveal-secure)
  cli.py           legacy CLI (deprecated; stores plaintext)
  migrate.py       legacy-to-secure migration (commit-reveal-migrate)
tests/             unit, Hypothesis property, CLI and performance tests
documentation/     MkDocs site published at docs.cryptuon.com/commit-reveal
docs/              older Markdown notes
```

## Where this fits in 2026 infrastructure

| Narrative | The unfairness it removes | How commit-reveal helps |
|-----------|---------------------------|-------------------------|
| **MEV mitigation / fair ordering** | Searchers front-run and sandwich pending transactions | Commit intents in a sealed window; reveal for matching. No peeking, no reordering advantage. |
| **Verifiable on-chain AI** | Agents copy each other's answers instead of computing independently | Each agent commits to its output first and reveals after the window; the reveal is checked against the commitment. |
| **Sealed-bid auctions (RWA, NFTs)** | Late bidders read earlier bids | Bids are commitments until the deadline; the auctioneer cannot read them either. |
| **On-chain randomness** | A single party biases the seed | Multi-party commit-reveal RNG; honest-minority safe. |
| **Prediction-market resolution** | Resolvers exploit last-look information | Resolvers commit to an outcome before it is public. |

> **Scope, stated plainly:** commit-reveal is a *primitive library*, not a sequencer, a mempool, or an L2. It gives you the cryptographic core (bind, reveal, prove) that fairness-preserving systems are built from. The system design (who commits, when the window closes, where reveals are posted) is yours. The path to a minimal on-chain verifier is in [ROADMAP.md](ROADMAP.md#cheapest-path-to-production).

## Reference

### Supported hash algorithms

| Algorithm | Output | Notes |
|-----------|--------|-------|
| `sha256` | 32 bytes | Default, widely compatible |
| `sha384` | 48 bytes | |
| `sha512` | 64 bytes | Higher security margin |
| `sha3_256` | 32 bytes | NIST post-quantum family |
| `sha3_384` | 48 bytes | |
| `sha3_512` | 64 bytes | |
| `blake2b` | 64 bytes | Fast on 64-bit platforms |
| `blake2s` | 32 bytes | Fast on 32-bit platforms |

### API at a glance

Auditing is off by default. Set `enable_audit=True` to log operation metadata.
Pass an `AuditTrail` as `audit_trail` to choose the log directory.

```python
class CommitRevealScheme:
    def __init__(self, hash_algorithm='sha256', use_zkp=False, enable_audit=False, audit_trail=None): ...

    def commit(value, salt=None) -> tuple[bytes, bytes]: ...
    def reveal(value, salt, commitment) -> bool: ...
    def verify(value, salt, commitment) -> bool: ...  # alias for reveal

    # Zero-knowledge proofs (requires use_zkp=True)
    def create_zkp_proof(value, salt, commitment) -> tuple: ...
    def verify_zkp_proof(commitment, public_key, R_compressed, challenge, response) -> bool: ...
    def verify_commitment_consistency(value, salt, commitment, public_key) -> bool: ...
```

**Exceptions:** `ValidationError` for invalid input, `SecurityError` for insecure operations (e.g., MD5/SHA-1).

### CLI tools

| Command | Description |
|---------|-------------|
| `commit-reveal-secure` | Recommended CLI; never stores plaintext |
| `commit-reveal-migrate` | Migrate from legacy to secure format |
| `commit-reveal` | Legacy CLI (deprecated) |

By default, migration keeps plaintext values in `~/.commit-reveal/backup/`.
Run `commit-reveal-migrate --purge-backups` to verify and remove those backups.

Enable ZKP for any command with `--zkp`:

```bash
commit-reveal-secure --zkp commit my-secret
commit-reveal-secure --zkp verify-proof my-secret
```

### Documentation

Full documentation at [docs.cryptuon.com/commit-reveal](https://docs.cryptuon.com/commit-reveal/):
[Getting Started](https://docs.cryptuon.com/commit-reveal/getting-started/) ·
[API Reference](https://docs.cryptuon.com/commit-reveal/api-reference/) ·
[Use Cases](https://docs.cryptuon.com/commit-reveal/use-cases/) (auctions, voting, gaming, blockchain) ·
[Security Guide](https://docs.cryptuon.com/commit-reveal/security/)

## Security

`secure_wipe_bytes` and `SecureString` are deprecated. Neither erases the underlying data.

See [SECURITY.md](SECURITY.md) for the security policy, threat model, and how to report a vulnerability privately.

## Contributing

New contributors are very welcome, and this is a good place to learn applied cryptography in small, reviewable steps.

- Start with a [good first issue](https://github.com/cryptuon/commit-reveal/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22): small and well-defined. Raising test coverage on the CLIs and audit trail is a great first PR.
- Issues labelled [`agent-ready`](https://github.com/cryptuon/commit-reveal/issues?q=is%3Aissue+is%3Aopen+label%3Aagent-ready) name the files involved and list "Done when" criteria.
- All open work is on the [roadmap board](https://github.com/orgs/cryptuon/projects/1); ideas and questions go to [Discussions](https://github.com/cryptuon/commit-reveal/discussions).
- Read [AGENTS.md](AGENTS.md) (commands, layout, conventions) and [CONTRIBUTING.md](CONTRIBUTING.md) (PR flow) before opening a PR.
- Looking for longer-term involvement? See the [Cryptuon talent hub](https://github.com/cryptuon/talent).

Cryptuon Research is community-driven, with no company behind it; any mainnet deployment or token happens only by
community consensus (see the [charter](https://github.com/cryptuon/.github/blob/main/CHARTER.md)).

## Contributors

Thanks to everyone who has contributed. Pick an issue labelled [`good first issue`](https://github.com/cryptuon/commit-reveal/issues?q=is%3Aopen+label%3A%22good+first+issue%22)
or browse the [roadmap board](https://github.com/orgs/cryptuon/projects/1) to join them.

[![Contributors](https://contrib.rocks/image?repo=cryptuon/commit-reveal)](https://github.com/cryptuon/commit-reveal/graphs/contributors)

See the [org-wide contributors wall](https://github.com/cryptuon/.github/blob/main/CONTRIBUTORS.md).

## License

[MIT](LICENSE). Maintained by Cryptuon Research.

---

## Part of Cryptuon Research

`commit-reveal` is one of [20 open-source blockchain-infrastructure projects](https://www.cryptuon.com/projects) from **[Cryptuon Research](https://www.cryptuon.com)**: blockchain theory, shipped as protocols.

**Related projects:** [blockchain-compression](https://blockchain-compression.cryptuon.com/) · [StxScript](https://stxscript.cryptuon.com/) · [nklave](https://nklave.cryptuon.com/)

Docs: [docs.cryptuon.com/commit-reveal](https://docs.cryptuon.com/commit-reveal/) · Contact: [contact@cryptuon.com](mailto:contact@cryptuon.com) · License: [MIT](LICENSE)

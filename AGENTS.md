# AGENTS.md

Notes for coding agents (and humans) working on `commit-reveal`, a dependency-free Python library for commit-reveal commitments with Schnorr proofs on secp256k1, plus three small CLIs.

## Commands

These match `.github/workflows/ci.yml` (Poetry, Python 3.10-3.14; 3.12 is the default).

```sh
poetry install --with dev                              # dev tools (add ",docs" for mkdocs)
poetry run pytest tests/ -m "not performance"          # tests + coverage floor (CI gate)
poetry run pytest tests/test_performance.py -m performance --no-cov   # benchmarks job
poetry run ruff check commit_reveal/ tests/            # lint
poetry run black --check commit_reveal/ tests/         # format
poetry run mypy commit_reveal/ --strict                # types (must stay clean)
poetry run bandit -r commit_reveal/ -c pyproject.toml  # security lint
cd documentation && poetry run mkdocs build --strict   # docs site
poetry build                                           # sdist + wheel
```

The CI integration job also pipes values into `python -m commit_reveal.secure_cli commit/reveal/list/delete` (with and without `--zkp`). Run those against a throwaway `HOME` if you touch the CLIs.

## Layout

- `commit_reveal/core.py`: `CommitRevealScheme` (`commit`, `reveal`/`verify`, `create_zkp_proof`, `verify_zkp_proof`, `verify_commitment_consistency`).
- `commit_reveal/zkp.py`: secp256k1 arithmetic (`EllipticCurve`), Schnorr proof (`SchnorrZKP`), and `CommitmentZKP`, which derives the proof key from `(value, salt)`.
- `commit_reveal/validation.py`: input validation, plus the `ValidationError` and `SecurityError` exceptions.
- `commit_reveal/audit.py`: hash-chained audit trail. `commit_reveal/secure_cli.py`: recommended CLI. `commit_reveal/cli.py`: legacy CLI (deprecated; stores plaintext). `commit_reveal/migrate.py`: legacy-to-secure migration.
- `tests/`: `test_core.py` (examples), `test_properties.py` (Hypothesis, including a state machine), `test_cli.py`, `test_performance.py`. Fixtures are in `tests/conftest.py`.
- `documentation/`: mkdocs site published at https://docs.cryptuon.com/commit-reveal/. `docs/`: older Markdown notes.

## Conventions

- No runtime dependencies. Standard library only in `commit_reveal/`.
- `secrets` for randomness, `hmac.compare_digest` for comparisons, validators from `validation.py` on every public entry point.
- Errors: raise `ValidationError` for bad input and `SecurityError` for insecure input. Verification functions return `False` rather than raising on a bad proof.
- Changing how commitments or proofs are encoded breaks existing users. Don't do it in a bug-fix PR; it needs an Ideas discussion and a major version.
- Keep GitHub Actions pinned by commit SHA, as in the existing workflows.

## Do not touch

- Security, coverage and performance claims in `README.md`, `SECURITY.md` and `documentation/`, unless your change adds the test or benchmark that backs them.
- The `release` job in `.github/workflows/ci.yml` (publishes to PyPI with a maintainer secret) unless the issue is about releases.
- `poetry.lock` beyond what your change needs.
- Anything describing an unfixed vulnerability. Security findings go in public issues with the `security` label by default; private vulnerability reporting is for findings that must stay private (`SECURITY.md`).

## Picking work

- Look for issues labelled [`agent-ready`](https://github.com/cryptuon/commit-reveal/issues?q=is%3Aissue+is%3Aopen+label%3Aagent-ready): they name the files involved and list "Done when" criteria.
- All open work is on the roadmap board: https://github.com/orgs/cryptuon/projects/1
- Comment on the issue to claim it, keep the PR to one issue, and link it with `Fixes #N`.
- See `CONTRIBUTING.md` for the PR flow.

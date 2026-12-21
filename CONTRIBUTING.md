# Contributing

Thanks for your interest in contributing. `commit-reveal` is a small cryptographic library from Cryptuon Research. Correctness matters more than features here, so please read this page and [`AGENTS.md`](AGENTS.md) (exact commands and layout) before opening a PR.

## Pick an issue

- All open work is on the Cryptuon roadmap board: https://github.com/orgs/cryptuon/projects/1
- Labels: [`good first issue`](https://github.com/cryptuon/commit-reveal/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22) (small and self-contained), [`help wanted`](https://github.com/cryptuon/commit-reveal/issues?q=is%3Aissue+is%3Aopen+label%3A%22help+wanted%22) (maintainers would welcome a PR), [`agent-ready`](https://github.com/cryptuon/commit-reveal/issues?q=is%3Aissue+is%3Aopen+label%3Aagent-ready) (file pointers and "Done when" criteria, suitable for a coding agent).
- Comment on the issue to claim it before you start, keep each PR to one issue, and link it with `Fixes #N`.
- Questions go to [Q&A in Discussions](https://github.com/cryptuon/commit-reveal/discussions/categories/q-a), and design questions to [Ideas](https://github.com/cryptuon/commit-reveal/discussions/categories/ideas).
- The organisation-wide guide is at https://github.com/cryptuon/.github/blob/main/CONTRIBUTING.md, and the code of conduct at https://github.com/cryptuon/.github/blob/main/CODE_OF_CONDUCT.md.
- **Security problems:** open an issue with the `security` label (findings are public on purpose while the project is pre-launch); see [SECURITY.md](SECURITY.md) for the private option.

## Development setup

```bash
git clone https://github.com/cryptuon/commit-reveal
cd commit-reveal
poetry install --with dev        # Python 3.10+
poetry run pytest tests/ -m "not performance"
```

## Reporting issues

When opening an issue, please include:

- the version (or commit) you're on
- your platform and Python version
- a minimal reproduction
- what you expected versus what happened

## Pull requests

1. Fork the repository and create a feature branch from `main`.
2. Keep each PR to one logical change.
3. Add tests for new behaviour or bug fixes. For anything in `core.py` or `zkp.py`, add a Hypothesis property test as well as an example-based test.
4. Run the same checks as CI (listed in `AGENTS.md`): ruff, black, `mypy --strict`, bandit and pytest.
5. Explain *why* in the commit message and PR description.

Changes to the commitment encoding or proof format are breaking for anyone holding commitments. They need an Ideas discussion first and a version bump.

## Code style

- Formatting: `black` (line length 88). Linting: `ruff`. Types: `mypy --strict` must stay clean.
- Use the `secrets` module for randomness and `hmac.compare_digest` for comparisons of secret-derived data.
- Validate inputs with the helpers in `commit_reveal/validation.py`.

## Tests

- Update tests that a change breaks rather than deleting them. If behaviour is genuinely deprecated, say why in the PR.
- Benchmarks (`tests/test_performance.py`, marker `performance`) are regression guards, not published numbers.

## Documentation

- Update the README and the docs site (`documentation/`) when public behaviour changes.
- Don't add security or performance claims without a test or benchmark in the repo that backs them.

## Releasing

Maintainers only. Move the `[Unreleased]` entries in `CHANGELOG.md` (and its copy in `documentation/docs/changelog.md`) under a new `## [X.Y.Z] - YYYY-MM-DD` heading, bump the version in `pyproject.toml`, and merge that to `main`.
Then tag the merge commit `vX.Y.Z` and push the tag (`git tag vX.Y.Z && git push origin vX.Y.Z`).
The release workflow creates a draft GitHub Release with that `CHANGELOG.md` section as its notes, and fails if the section is missing.
Check the draft on the Releases page and publish it; publishing it starts the PyPI job in `ci.yml`.

## License

By contributing you agree that your contributions are licensed under the MIT License.

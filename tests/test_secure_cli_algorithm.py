"""Tests that secure_cli remembers the hash algorithm of a commitment."""

import json
import sys
from unittest.mock import patch

import pytest

from commit_reveal import secure_cli


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setattr(secure_cli.Path, "home", lambda: tmp_path)
    return tmp_path


def run(argv, value=None):
    with (
        patch.object(sys, "argv", ["commit-reveal-secure", *argv]),
        patch.object(secure_cli, "prompt_for_value", return_value=value),
    ):
        secure_cli.main()


def test_reveal_uses_stored_algorithm(home, capsys):
    run(["--hash-algorithm", "sha512", "commit", "bid"], "secret")
    stored = json.loads((home / ".commit-reveal" / "bid.json").read_text())
    assert stored["hash_algorithm"] == "sha512"
    assert len(stored["commitment"]) == 128

    run(["reveal", "bid"], "secret")
    assert "Reveal successful" in capsys.readouterr().out


def test_legacy_file_without_algorithm_uses_default(home, capsys):
    run(["commit", "old"], "secret")
    path = home / ".commit-reveal" / "old.json"
    data = json.loads(path.read_text())
    del data["hash_algorithm"]
    path.write_text(json.dumps(data))

    run(["reveal", "old"], "secret")
    assert "Reveal successful" in capsys.readouterr().out


def test_conflicting_algorithm_flag_is_an_error(home, capsys):
    run(["--hash-algorithm", "sha512", "commit", "bid"], "secret")
    with pytest.raises(SystemExit) as exc:
        run(["--hash-algorithm", "sha256", "reveal", "bid"], "secret")
    assert exc.value.code == 1
    assert "sha512" in capsys.readouterr().err


def test_mixed_case_algorithm_flag_matches_stored(home, capsys):
    run(["--hash-algorithm", "sha512", "commit", "bid"], "secret")
    run(["--hash-algorithm", "SHA512", "reveal", "bid"], "secret")
    assert "Reveal successful" in capsys.readouterr().out


def test_list_shows_algorithm(home, capsys):
    run(["--hash-algorithm", "sha512", "commit", "bid"], "secret")
    run(["list"])
    assert "[sha512]" in capsys.readouterr().out

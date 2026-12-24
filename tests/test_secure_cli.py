"""Tests for the secure CLI."""

import getpass
import sys

from commit_reveal import secure_cli


def _run(monkeypatch, capsys, argv, value="secret-value"):
    monkeypatch.setattr(sys, "argv", ["commit-reveal-secure", *argv])
    monkeypatch.setattr(getpass, "getpass", lambda prompt="": value)
    secure_cli.main()
    return capsys.readouterr().out


def test_verify_is_an_alias_for_reveal(monkeypatch, capsys, tmp_path):
    monkeypatch.setattr(secure_cli.Path, "home", lambda: tmp_path)

    out = _run(monkeypatch, capsys, ["commit", "my-secret"])
    assert "created successfully" in out

    out = _run(monkeypatch, capsys, ["verify", "my-secret"])
    assert "Reveal successful! The value matches the commitment." in out

    out = _run(monkeypatch, capsys, ["reveal", "my-secret"])
    assert "Reveal successful! The value matches the commitment." in out

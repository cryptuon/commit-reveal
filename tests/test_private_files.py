"""Tests for private commitment file handling (issue #18)."""

import json
import os
import stat

import pytest

from commit_reveal import migrate, secure_cli
from commit_reveal._private_files import write_private_json

posix_only = pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")


def _mode(path):
    return stat.S_IMODE(path.stat().st_mode)


def test_save_refuses_overwrite_and_force_replaces(tmp_path, monkeypatch):
    storage = tmp_path / ".commit-reveal"
    monkeypatch.setattr(secure_cli, "get_storage_path", lambda: storage)

    secure_cli.save_secure_commitment("bid", b"commitment", b"salt-one")
    saved = storage / "bid.json"
    original = saved.read_text(encoding="utf-8")

    with pytest.raises(FileExistsError, match="--force"):
        secure_cli.save_secure_commitment("bid", b"other", b"salt-two")
    assert saved.read_text(encoding="utf-8") == original

    secure_cli.save_secure_commitment("bid", b"other", b"salt-two", force=True)
    data = json.loads(saved.read_text(encoding="utf-8"))
    assert data["salt"] == b"salt-two".hex()


@posix_only
def test_save_tightens_loose_storage_directory(tmp_path, monkeypatch):
    storage = tmp_path / ".commit-reveal"
    storage.mkdir(mode=0o755)
    storage.chmod(0o755)
    monkeypatch.setattr(secure_cli, "get_storage_path", lambda: storage)

    secure_cli.save_secure_commitment("bid", b"commitment", b"salt")

    assert _mode(storage) == 0o700
    assert _mode(storage / "bid.json") == 0o600


@posix_only
def test_write_private_json_created_owner_only_under_loose_umask(tmp_path):
    target = tmp_path / "secret.json"
    old_umask = os.umask(0)
    try:
        write_private_json(target, {"salt": "abc"})
    finally:
        os.umask(old_umask)
    assert _mode(target) == 0o600

    target.chmod(0o644)
    write_private_json(target, {"salt": "def"}, overwrite=True)
    assert _mode(target) == 0o600
    assert json.loads(target.read_text(encoding="utf-8"))["salt"] == "def"


def test_cli_commit_refuses_overwrite_without_force(
    tmp_path, monkeypatch, capsys
):
    storage = tmp_path / ".commit-reveal"
    monkeypatch.setattr(secure_cli, "get_storage_path", lambda: storage)
    monkeypatch.setattr(
        secure_cli.getpass, "getpass", lambda prompt="": "secret-value"
    )

    monkeypatch.setattr("sys.argv", ["secure-cli", "commit", "bid"])
    secure_cli.main()
    saved = storage / "bid.json"
    original = saved.read_text(encoding="utf-8")

    with pytest.raises(SystemExit) as excinfo:
        secure_cli.main()
    assert excinfo.value.code == 1
    assert "--force" in capsys.readouterr().out
    assert saved.read_text(encoding="utf-8") == original

    monkeypatch.setattr(
        "sys.argv", ["secure-cli", "commit", "bid", "--force"]
    )
    secure_cli.main()
    assert saved.read_text(encoding="utf-8") != original


@posix_only
def test_write_private_json_refuses_symlink(tmp_path):
    victim = tmp_path / "victim.json"
    victim.write_text("{}", encoding="utf-8")
    link = tmp_path / "link.json"
    link.symlink_to(victim)

    with pytest.raises(OSError):
        write_private_json(link, {"salt": "abc"}, overwrite=True)
    assert victim.read_text(encoding="utf-8") == "{}"


@posix_only
def test_migrate_writes_private_files(tmp_path, monkeypatch):
    storage = tmp_path / ".commit-reveal"
    storage.mkdir(mode=0o755)
    storage.chmod(0o755)
    monkeypatch.setattr(migrate, "get_storage_path", lambda: storage)

    migrate.backup_commitment("bid", {"salt": "old"})
    backups = list((storage / "backup").glob("*.backup"))
    assert len(backups) == 1
    assert _mode(storage / "backup") == 0o700
    assert _mode(backups[0]) == 0o600

    migrate.save_secure_commitment("bid", {"commitment": "aa", "salt": "bb"})
    assert _mode(storage) == 0o700
    assert _mode(storage / "bid.json") == 0o600

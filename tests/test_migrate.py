import json
import sys

import pytest

from commit_reveal import migrate

LEGACY = {"value": "private-bid", "commitment": "abc", "salt": "123"}


@pytest.fixture
def storage(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))  # Path.home() on Windows
    path = tmp_path / ".commit-reveal"
    path.mkdir()
    (path / "bid.json").write_text(json.dumps(LEGACY))
    return path


def run_migrate(monkeypatch, *args):
    monkeypatch.setattr(sys, "argv", ["commit-reveal-migrate", "--force", *args])
    migrate.main()


@pytest.mark.parametrize("args", [("--all",), ("--name", "bid")])
def test_migrate_warns_and_offers_cleanup(storage, monkeypatch, capsys, args):
    run_migrate(monkeypatch, *args)
    output = capsys.readouterr().out
    backup = storage / "backup"
    assert "WARNING" in output and "plaintext" in output
    assert str(backup) in output
    assert "commit-reveal-migrate --purge-backups" in output
    assert json.loads((backup / "bid.json.backup").read_text()) == LEGACY
    run_migrate(monkeypatch, "--purge-backups")
    assert not backup.exists()


def test_migrate_purge_removes_plaintext(storage, monkeypatch):
    run_migrate(monkeypatch, "--all", "--purge-backups")
    assert not (storage / "backup").exists()
    migrated = json.loads((storage / "bid.json").read_text())
    for key in ("commitment", "salt"):
        assert migrated[key] == LEGACY[key]
    for path in storage.rglob("*"):
        if path.is_file():
            assert LEGACY["value"] not in path.read_text()


@pytest.mark.parametrize("field", ["commitment", "salt"])
def test_migrate_keeps_mismatched_backup(storage, monkeypatch, field):
    run_migrate(monkeypatch, "--all")
    path = storage / "bid.json"
    data = json.loads(path.read_text())
    data[field] = "changed"
    path.write_text(json.dumps(data))
    with pytest.raises(SystemExit) as error:
        run_migrate(monkeypatch, "--purge-backups")
    assert error.value.code == 1
    assert (storage / "backup/bid.json.backup").exists()


def test_migrate_sanitizes_paths(storage):
    (storage / "bid.json").rename(storage / "_bid.json")
    assert migrate.migrate_commitment("../bid")
    assert json.loads((storage / "backup/_bid.json.backup").read_text()) == LEGACY
    assert not (storage / "bid.json.backup").exists()
    assert "value" not in json.loads((storage / "_bid.json").read_text())


def test_migrate_named_purge_preserves_other_backups(storage, monkeypatch):
    backup = storage / "backup"
    backup.mkdir()
    other = backup / "other.json.backup"
    other.write_text("unrelated")
    (storage / "bid.json").rename(storage / "_bid.json")
    run_migrate(monkeypatch, "--name", "../bid", "--purge-backups")
    assert list(backup.iterdir()) == [other]
    assert "value" not in json.loads((storage / "_bid.json").read_text())

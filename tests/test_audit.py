import json
from pathlib import Path
from tempfile import TemporaryDirectory

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from commit_reveal import CommitRevealScheme, SecurityError, audit
from commit_reveal.audit import AuditTrail


def test_default_scheme_leaves_read_only_home_empty(tmp_path, monkeypatch):
    home = tmp_path / "read-only-home"
    home.mkdir()
    monkeypatch.setattr(Path, "home", lambda: home)
    monkeypatch.setattr(audit, "_audit_trail", None)
    home.chmod(0o500)
    try:
        scheme = CommitRevealScheme()
        scheme.commit("private bid")
        assert not list(home.iterdir())
    finally:
        home.chmod(0o700)


def test_audit_is_lazy_and_records_one_event_per_call(tmp_path):
    trail = AuditTrail(tmp_path / "logs")
    assert not trail.audit_dir.exists()
    scheme = CommitRevealScheme(
        hash_algorithm="sha512", use_zkp=True, enable_audit=True, audit_trail=trail
    )
    assert not trail.audit_dir.exists()

    value = "private bid"
    commitment, salt = scheme.commit(value)
    assert scheme.reveal(value, salt, commitment)
    assert not scheme.verify("another bid", salt, commitment)
    proof = scheme.create_zkp_proof(value, salt, commitment)
    assert scheme.verify_zkp_proof(commitment, *proof)
    assert not scheme.verify_zkp_proof(commitment, *proof[:-1], proof[-1] + 1)
    with pytest.raises(SecurityError):
        scheme.commit(value, b"short")

    raw = trail.log_file.read_text(encoding="utf-8")
    assert value not in raw and salt.hex() not in raw
    events = [json.loads(line) for line in raw.splitlines()]
    assert [(e["operation"], e["success"]) for e in events] == [
        ("create_commitment", True),
        ("reveal_commitment", True),
        ("reveal_commitment", False),
        ("create_proof", True),
        ("verify_proof", True),
        ("verify_proof", False),
        ("create_commitment", False),
    ]
    assert all(e["details"] == {"hash_algorithm": "sha512"} for e in events)


@settings(deadline=None)
@given(st.integers(min_value=1, max_value=2**32))
def test_audit_metadata_is_independent_of_value(value):
    with TemporaryDirectory() as directory:
        trail = AuditTrail(Path(directory))
        scheme = CommitRevealScheme(enable_audit=True, audit_trail=trail)
        commitment, salt = scheme.commit(value)
        assert scheme.reveal(value, salt, commitment)
        assert [event["details"] for event in trail.get_events()] == [
            {"hash_algorithm": "sha256"},
            {"hash_algorithm": "sha256"},
        ]

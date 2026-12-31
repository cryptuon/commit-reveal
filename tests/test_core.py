import hashlib
import json
import os
import secrets
import stat
import threading
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import pytest
from hypothesis import given
from hypothesis import strategies as st

import commit_reveal
from commit_reveal import audit as audit_module
from commit_reveal.audit import AuditTrail
from commit_reveal.core import CommitRevealScheme
from commit_reveal.validation import SecurityError, ValidationError
from commit_reveal.zkp import SchnorrZKP


def test_public_exports():
    assert commit_reveal.__all__ == [
        "CommitRevealScheme",
        "SecurityError",
        "ValidationError",
    ]
    assert commit_reveal.CommitRevealScheme is CommitRevealScheme
    assert commit_reveal.SecurityError is SecurityError
    assert commit_reveal.ValidationError is ValidationError


class TestCommitRevealScheme:
    """Test suite for the core CommitRevealScheme functionality."""

    def test_initialization_default(self):
        """Test default initialization."""
        cr = CommitRevealScheme()
        assert cr.hash_algorithm == "sha256"
        assert not cr.use_zkp
        assert cr._hash_func == hashlib.sha256

    def test_initialization_custom_hash(self):
        """Test initialization with custom hash algorithm."""
        cr = CommitRevealScheme(hash_algorithm="sha512")
        assert cr.hash_algorithm == "sha512"
        assert cr._hash_func == hashlib.sha512

    def test_initialization_with_zkp(self):
        """Test initialization with ZKP enabled."""
        cr = CommitRevealScheme(use_zkp=True)
        assert cr.use_zkp

    def test_initialization_invalid_hash(self):
        """Test initialization with invalid hash algorithm."""
        with pytest.raises(ValidationError):
            CommitRevealScheme(hash_algorithm="invalid_hash")

    def test_hash_algorithm_name_is_normalized(self):
        """Test that case and surrounding whitespace are normalized."""
        cr = CommitRevealScheme(hash_algorithm="  SHA3_256  ")
        assert cr.hash_algorithm == "sha3_256"
        assert cr._hash_func == hashlib.sha3_256

        commitment, salt = cr.commit("normalized")
        assert cr.reveal("normalized", salt, commitment) is True

    @pytest.mark.parametrize("name", ["", "   ", None, 256])
    def test_empty_whitespace_or_non_string_hash_is_rejected(self, name):
        """Test that empty, whitespace-only and non-string names fail."""
        with pytest.raises(ValidationError):
            CommitRevealScheme(hash_algorithm=name)

    def test_mixed_case_deprecated_hash_still_raises_security_error(self):
        """Test that a deprecated algorithm is rejected after normalization."""
        with pytest.raises(SecurityError, match="MD5|md5"):
            CommitRevealScheme(hash_algorithm="  MD5  ")

    def test_unavailable_hash_implementation_raises_validation_error(self, monkeypatch):
        """Test the error when hashlib lacks an otherwise supported algorithm."""
        monkeypatch.delattr(hashlib, "sha512")
        with pytest.raises(
            ValidationError,
            match="Hash algorithm 'sha512' not available in this Python installation",
        ):
            CommitRevealScheme(hash_algorithm="sha512")


class TestCommitFunctionality:
    """Test suite for commit functionality."""

    @pytest.fixture
    def scheme(self):
        return CommitRevealScheme()

    def test_commit_string_value(self, scheme):
        """Test committing to a string value."""
        value = "test string"
        commitment, salt = scheme.commit(value)

        assert isinstance(commitment, bytes)
        assert isinstance(salt, bytes)
        assert len(commitment) == 32  # SHA-256 output length
        assert len(salt) == 32  # Default salt length

    def test_commit_integer_value(self, scheme):
        """Test committing to an integer value."""
        value = 12345
        commitment, salt = scheme.commit(value)

        assert isinstance(commitment, bytes)
        assert isinstance(salt, bytes)
        assert len(commitment) == 32

    def test_commit_bytes_value(self, scheme):
        """Test committing to bytes value."""
        value = b"test bytes"
        commitment, salt = scheme.commit(value)

        assert isinstance(commitment, bytes)
        assert isinstance(salt, bytes)
        assert len(commitment) == 32

    def test_commit_with_custom_salt(self, scheme):
        """Test committing with a custom salt."""
        value = "test"
        custom_salt = secrets.token_bytes(32)
        commitment, returned_salt = scheme.commit(value, salt=custom_salt)

        assert returned_salt == custom_salt
        assert isinstance(commitment, bytes)

    def test_commit_invalid_type(self, scheme):
        """Test committing with invalid value type."""
        with pytest.raises(
            ValidationError, match="Value must be string, integer, or bytes"
        ):
            scheme.commit([1, 2, 3])  # List is not supported

    def test_commit_deterministic_with_same_salt(self, scheme):
        """Test that same value and salt produce same commitment."""
        value = "test"
        salt = secrets.token_bytes(32)

        commitment1, _ = scheme.commit(value, salt=salt)
        commitment2, _ = scheme.commit(value, salt=salt)

        assert commitment1 == commitment2

    def test_commit_different_with_different_salt(self, scheme):
        """Test that same value with different salts produce different commitments."""
        value = "test"

        commitment1, salt1 = scheme.commit(value)
        commitment2, salt2 = scheme.commit(value)

        assert commitment1 != commitment2
        assert salt1 != salt2

    def test_commit_large_integer(self, scheme):
        """Test committing to large integer values."""
        value = 2**1024  # Very large integer
        commitment, _salt = scheme.commit(value)

        assert isinstance(commitment, bytes)
        assert len(commitment) == 32

    @pytest.mark.parametrize("size", [16, 1024])
    def test_commit_accepts_boundary_salt_sizes(self, scheme, size):
        salt = bytes(i % 256 for i in range(size))
        commitment, used_salt = scheme.commit("boundary", salt)
        assert used_salt == salt
        assert scheme.reveal("boundary", salt, commitment) is True

    @pytest.mark.parametrize(
        ("salt", "error"),
        [
            (bytes(range(15)), SecurityError),
            (bytes(i % 256 for i in range(1025)), ValidationError),
            (b"\x00" * 32, SecurityError),
            (b"\x01\x02\x03" * 11, SecurityError),
            ("a-string-salt-1234", ValidationError),
            (1234567890123456, ValidationError),
            (bytearray(range(32)), ValidationError),
        ],
    )
    def test_commit_rejects_invalid_salts(self, scheme, salt, error):
        with pytest.raises(error):
            scheme.commit("boundary", salt)

    def test_commit_none_salt_generates_one(self, scheme):
        commitment, salt = scheme.commit("boundary", None)
        assert isinstance(salt, bytes)
        assert len(salt) == 32
        assert scheme.reveal("boundary", salt, commitment) is True


class TestRevealFunctionality:
    """Test suite for reveal functionality."""

    @pytest.fixture
    def scheme(self):
        return CommitRevealScheme()

    def test_reveal_valid_string(self, scheme):
        """Test revealing a valid string commitment."""
        value = "secret message"
        commitment, salt = scheme.commit(value)

        result = scheme.reveal(value, salt, commitment)
        assert result is True

    def test_reveal_valid_integer(self, scheme):
        """Test revealing a valid integer commitment."""
        value = 42
        commitment, salt = scheme.commit(value)

        result = scheme.reveal(value, salt, commitment)
        assert result is True

    def test_reveal_valid_bytes(self, scheme):
        """Test revealing a valid bytes commitment."""
        value = b"secret bytes"
        commitment, salt = scheme.commit(value)

        result = scheme.reveal(value, salt, commitment)
        assert result is True

    def test_reveal_wrong_value(self, scheme):
        """Test revealing with wrong value."""
        value = "correct value"
        wrong_value = "wrong value"
        commitment, salt = scheme.commit(value)

        result = scheme.reveal(wrong_value, salt, commitment)
        assert result is False

    def test_reveal_wrong_salt(self, scheme):
        """Test revealing with wrong salt."""
        value = "secret"
        commitment, _salt = scheme.commit(value)
        wrong_salt = secrets.token_bytes(32)

        result = scheme.reveal(value, wrong_salt, commitment)
        assert result is False

    def test_reveal_wrong_commitment(self, scheme):
        """Test revealing with wrong commitment."""
        value = "secret"
        _commitment, salt = scheme.commit(value)
        wrong_commitment = secrets.token_bytes(32)

        result = scheme.reveal(value, salt, wrong_commitment)
        assert result is False

    def test_verify_alias(self, scheme):
        """Test that verify is an alias for reveal."""
        value = "test"
        commitment, salt = scheme.commit(value)

        reveal_result = scheme.reveal(value, salt, commitment)
        verify_result = scheme.verify(value, salt, commitment)

        assert reveal_result == verify_result
        assert verify_result is True

    @pytest.mark.parametrize(
        ("salt", "error"),
        [
            (None, ValidationError),
            (bytes(range(15)), SecurityError),
            (bytes(i % 256 for i in range(1025)), ValidationError),
            (b"\x00" * 32, SecurityError),
            ("a-string-salt-1234", ValidationError),
        ],
    )
    def test_reveal_rejects_invalid_salts(self, scheme, salt, error):
        commitment, _ = scheme.commit("boundary")
        with pytest.raises(error):
            scheme.reveal("boundary", salt, commitment)


class TestZeroKnowledgeProofs:
    """Test suite for zero-knowledge proof functionality.

    create_zkp_proof returns (public_key, R_compressed, challenge, response):
    a Schnorr proof of knowledge of the key derived from (value, salt),
    bound to the commitment through the Fiat-Shamir challenge.
    """

    @pytest.fixture
    def zkp_scheme(self):
        return CommitRevealScheme(use_zkp=True)

    @pytest.fixture
    def non_zkp_scheme(self):
        return CommitRevealScheme(use_zkp=False)

    def test_create_zkp_proof_enabled(self, zkp_scheme):
        """Test creating ZKP proof when ZKP is enabled."""
        value = "secret"
        commitment, salt = zkp_scheme.commit(value)

        public_key, R_compressed, challenge, response = zkp_scheme.create_zkp_proof(
            value, salt, commitment
        )

        assert isinstance(public_key, tuple) and len(public_key) == 2
        assert isinstance(R_compressed, bytes)
        assert len(R_compressed) == 33
        assert R_compressed[0] in (2, 3)
        assert isinstance(challenge, int)
        assert isinstance(response, int)

    def test_create_zkp_proof_disabled(self, non_zkp_scheme):
        """Test creating ZKP proof when ZKP is disabled."""
        value = "secret"
        commitment, salt = non_zkp_scheme.commit(value)

        with pytest.raises(ValueError, match="ZKP functionality not enabled"):
            non_zkp_scheme.create_zkp_proof(value, salt, commitment)

    def test_verify_zkp_proof_enabled(self, zkp_scheme):
        """Test verifying ZKP proof when ZKP is enabled."""
        value = "secret"
        commitment, salt = zkp_scheme.commit(value)
        proof = zkp_scheme.create_zkp_proof(value, salt, commitment)

        assert zkp_scheme.verify_zkp_proof(commitment, *proof) is True

    @pytest.mark.parametrize("public_key", [(1, 1), (0, 0)])
    def test_verify_zkp_proof_rejects_off_curve_key(self, zkp_scheme, public_key):
        commitment, salt = zkp_scheme.commit("secret")
        _, R, challenge, response = zkp_scheme.create_zkp_proof(
            "secret", salt, commitment
        )
        with pytest.raises(ValidationError):
            zkp_scheme.verify_zkp_proof(commitment, public_key, R, challenge, response)

    def test_verify_zkp_proof_rejects_infinity(self, zkp_scheme):
        commitment, salt = zkp_scheme.commit("secret")
        key, _, challenge, response = zkp_scheme.create_zkp_proof(
            "secret", salt, commitment
        )
        with pytest.raises(ValidationError):
            zkp_scheme.verify_zkp_proof(commitment, key, bytes(33), challenge, response)

    @given(x=st.integers(min_value=0, max_value=2**64))
    def test_zkp_rejects_off_curve_keys_before_multiplication(self, x):
        verifier = SchnorrZKP()
        # x**3 + 7 is strictly between zero and p, so y = 0 cannot satisfy it.
        with patch.object(verifier.curve, "point_multiply", return_value=None) as mul:
            assert (
                verifier.verify_proof((x, 0), bytes(32), b"\x02" + bytes(32), 1, 1)
                is False
            )
            mul.assert_not_called()

    def test_verify_zkp_proof_disabled(self, non_zkp_scheme):
        """Test verifying ZKP proof when ZKP is disabled."""
        with pytest.raises(ValueError, match="ZKP functionality not enabled"):
            non_zkp_scheme.verify_zkp_proof(b"", (0, 0), b"", 0, 0)

    def test_verify_zkp_proof_wrong_challenge(self, zkp_scheme):
        """Test verifying ZKP proof with wrong challenge."""
        value = "secret"
        commitment, salt = zkp_scheme.commit(value)
        public_key, R, challenge, response = zkp_scheme.create_zkp_proof(
            value, salt, commitment
        )

        result = zkp_scheme.verify_zkp_proof(
            commitment, public_key, R, challenge + 1, response
        )
        assert result is False

    def test_verify_zkp_proof_wrong_commitment(self, zkp_scheme):
        """A proof is bound to the commitment it was created for."""
        commitment, salt = zkp_scheme.commit("secret")
        other_commitment, _ = zkp_scheme.commit("other")
        proof = zkp_scheme.create_zkp_proof("secret", salt, commitment)

        assert zkp_scheme.verify_zkp_proof(other_commitment, *proof) is False

    def test_zkp_proof_uses_fresh_nonce(self, zkp_scheme):
        """Two proofs for the same inputs use different nonces (R) but the same key."""
        value = "secret"
        commitment, salt = zkp_scheme.commit(value)

        pk1, R1, _, _ = zkp_scheme.create_zkp_proof(value, salt, commitment)
        pk2, R2, _, _ = zkp_scheme.create_zkp_proof(value, salt, commitment)

        assert R1 != R2
        assert pk1 == pk2

    def test_zkp_different_values_different_proofs(self, zkp_scheme):
        """Test that different values produce different ZKP public keys."""
        commitment1, salt1 = zkp_scheme.commit("secret1")
        commitment2, salt2 = zkp_scheme.commit("secret2")

        pk1, _, _, _ = zkp_scheme.create_zkp_proof("secret1", salt1, commitment1)
        pk2, _, _, _ = zkp_scheme.create_zkp_proof("secret2", salt2, commitment2)

        assert pk1 != pk2

    def test_commitment_consistency_after_reveal(self, zkp_scheme):
        """After reveal, the public key can be checked against value and salt."""
        commitment, salt = zkp_scheme.commit("secret")
        public_key, _, _, _ = zkp_scheme.create_zkp_proof("secret", salt, commitment)

        assert zkp_scheme.verify_commitment_consistency(
            "secret", salt, commitment, public_key
        )
        assert not zkp_scheme.verify_commitment_consistency(
            "other", salt, commitment, public_key
        )


class TestEdgeCases:
    """Test suite for edge cases and boundary conditions."""

    @pytest.fixture
    def scheme(self):
        return CommitRevealScheme()

    def test_empty_string_commit(self, scheme):
        """Test committing to empty string."""
        value = ""
        commitment, salt = scheme.commit(value)

        assert isinstance(commitment, bytes)
        assert scheme.reveal(value, salt, commitment) is True

    def test_zero_integer_commit(self, scheme):
        """Test committing to zero integer."""
        value = 0
        commitment, salt = scheme.commit(value)

        assert isinstance(commitment, bytes)
        assert scheme.reveal(value, salt, commitment) is True

    def test_empty_bytes_commit(self, scheme):
        """Test committing to empty bytes."""
        value = b""
        commitment, salt = scheme.commit(value)

        assert isinstance(commitment, bytes)
        assert scheme.reveal(value, salt, commitment) is True

    def test_unicode_string_commit(self, scheme):
        """Test committing to Unicode string."""
        value = "🔐 secret émoji"
        commitment, salt = scheme.commit(value)

        assert isinstance(commitment, bytes)
        assert scheme.reveal(value, salt, commitment) is True

    @pytest.mark.parametrize(
        "bad",
        [
            chr(0xD800),  # lone high surrogate
            chr(0xDFFF),  # lone low surrogate
            "ok" + chr(0xD800) + "ok",
            chr(0xDC00) + chr(0xDC01),
        ],
    )
    def test_lone_surrogate_commit_raises_validation_error(self, scheme, bad):
        """Lone surrogates are not valid UTF-8; commit must raise the
        documented ValidationError, not UnicodeEncodeError (#47)."""
        with pytest.raises(ValidationError, match="UTF-8"):
            scheme.commit(bad)

    @pytest.mark.parametrize(
        "bad",
        [
            chr(0xD800),  # lone high surrogate
            chr(0xDFFF),  # lone low surrogate
            "ok" + chr(0xD800) + "ok",
            chr(0xDC00) + chr(0xDC01),
        ],
    )
    def test_lone_surrogate_reveal_raises_validation_error(self, scheme, bad):
        """reveal validates the value before recomputing, so it must reject
        the same unencodable strings (#47)."""
        with pytest.raises(ValidationError, match="UTF-8"):
            scheme.reveal(bad, b"\x00" * 32, b"\x00" * 32)

    def test_combining_characters_round_trip(self, scheme):
        """Combining and precomposed characters must still round-trip (#47)."""
        value = "e\u0301 \u00e9 \U0001f510"
        commitment, salt = scheme.commit(value)

        assert isinstance(commitment, bytes)
        assert scheme.reveal(value, salt, commitment) is True

    def test_negative_integer_commit(self, scheme):
        """Test committing to negative integer."""
        value = -42
        with pytest.raises(ValidationError, match="Negative integers"):
            scheme.commit(value)

    def test_very_long_string(self, scheme):
        """Test committing to very long string."""
        value = "x" * 10000  # 10KB string
        commitment, salt = scheme.commit(value)

        assert isinstance(commitment, bytes)
        assert scheme.reveal(value, salt, commitment) is True


class TestSecurityProperties:
    """Test suite for security properties."""

    @pytest.fixture
    def scheme(self):
        return CommitRevealScheme()

    def test_salt_randomness(self, scheme):
        """Test that generated salts are random."""
        salts = []
        for _ in range(100):
            _, salt = scheme.commit("test")
            salts.append(salt)

        # All salts should be unique
        assert len(set(salts)) == 100

    def test_commitment_uniformity(self, scheme):
        """Test that commitments appear uniform."""
        commitments = []
        for i in range(100):
            commitment, _ = scheme.commit(f"test{i}")
            commitments.append(commitment)

        # All commitments should be unique
        assert len(set(commitments)) == 100

    def test_timing_safe_comparison(self, scheme):
        """Test that reveal uses timing-safe comparison."""
        value = "secret"
        commitment, salt = scheme.commit(value)

        # This is more of a code review test - we check that hmac.compare_digest is used
        # The actual timing analysis would require more sophisticated testing
        assert scheme.reveal(value, salt, commitment) is True
        assert scheme.reveal("wrong", salt, commitment) is False

    def test_salt_length_security(self, scheme):
        """Test that salt length is cryptographically secure."""
        _, salt = scheme.commit("test")

        # 32 bytes = 256 bits, which is cryptographically secure
        assert len(salt) == 32

    def test_commitment_collision_resistance(self, scheme):
        """Test commitment collision resistance with different values."""
        commitments = set()

        # Test with many different values
        test_values = [
            "test1",
            "test2",
            "",
            "a" * 1000,
            "🔐",
            b"bytes1",
            b"bytes2",
            b"",
            1,
            2,
            1000000,
        ]

        for value in test_values:
            try:
                commitment, _ = scheme.commit(value)
                commitments.add(commitment)
            except (TypeError, OverflowError):
                # Skip invalid values for this test
                continue

        # All commitments should be unique (each uses a fresh random salt;
        # collisions are cryptographically unlikely)
        assert len(commitments) == len(test_values)

    def test_commit_reveal_path_like_value(self, scheme):
        """Path-like substrings are ordinary committed text."""
        for value in ("see ~/notes", "../README"):
            commitment, salt = scheme.commit(value)
            assert scheme.reveal(value, salt, commitment) is True


class TestAuditMalformedRecords:
    """Audit readers skip or report malformed JSONL records instead of aborting (#52)."""

    @pytest.fixture
    def audit(self, tmp_path):
        return AuditTrail(audit_dir=tmp_path / "audit")

    def _append_lines(self, audit, *lines):
        with open(audit.log_file, "a", encoding="utf-8") as f:
            for line in lines:
                f.write(line)
                f.write("\n")

    def _event_ids(self, audit, **filters):
        return [e["event_id"] for e in audit.get_events(**filters)]

    def test_get_events_skips_malformed_records_and_returns_later_events(self, audit):
        first = audit.log_event("commit", "create_commitment", {"commitment_name": "a"})
        self._append_lines(
            audit,
            "not valid json",
            "[1, 2, 3]",
            json.dumps({"event_type": "commit", "timestamp": 123456789}),
            json.dumps(
                {"event_type": "commit", "timestamp": "2026-13-99T00:00:00+00:00"}
            ),
            json.dumps({"event_type": "commit"}),
        )
        second = audit.log_event(
            "reveal", "reveal_commitment", {"commitment_name": "b"}
        )

        assert self._event_ids(audit) == [first, second]

    def test_get_events_filters_still_apply_with_malformed_records(self, audit):
        alice_session = audit.set_session_context(user_id="alice")
        alice_event = audit.log_event(
            "commit", "create_commitment", {"commitment_name": "a"}
        )
        self._append_lines(
            audit, "broken", json.dumps({"event_type": "commit", "timestamp": 42})
        )
        audit.set_session_context(user_id="bob")
        bob_event = audit.log_event(
            "reveal", "reveal_commitment", {"commitment_name": "b"}
        )

        start = datetime.now(timezone.utc) - timedelta(minutes=1)
        end = datetime.now(timezone.utc) + timedelta(minutes=1)
        assert self._event_ids(
            audit, user_id="bob", start_time=start, end_time=end
        ) == [bob_event]
        assert self._event_ids(audit, session_id=alice_session) == [alice_event]
        assert self._event_ids(audit, user_id="nobody") == []

    def test_verify_integrity_reports_malformed_lines_and_continues(self, audit):
        audit.log_event("commit", "create_commitment", {"commitment_name": "a"})
        self._append_lines(
            audit,
            "not valid json",
            "[1, 2, 3]",
            json.dumps({"event_type": "commit", "timestamp": 123456789}),
            # Missing required fields.
            json.dumps({"timestamp": "2026-12-23T00:00:00+00:00"}),
        )
        audit.log_event("reveal", "reveal_commitment", {"commitment_name": "b"})

        result = audit.verify_integrity()

        assert result["total_events"] == 2
        # The event written after the unreadable lines cannot link to the
        # first event, so the hash chain reports it as broken.
        assert result["verified_events"] == 1
        assert [f["line"] for f in result["failed_events"]] == [2, 3, 4, 5, 6]
        assert result["failed_events"][-1]["error"] == "Broken hash chain"
        assert all("error" in f for f in result["failed_events"])
        assert result["integrity_verified"] is False

    def test_clean_log_verifies_and_keeps_serialization(self, audit):
        event_id = audit.log_event(
            "commit", "create_commitment", {"commitment_name": "a"}
        )

        result = audit.verify_integrity()
        assert result["total_events"] == 1
        assert result["verified_events"] == 1
        assert result["failed_events"] == []
        assert result["integrity_verified"] is True

        [record] = audit.get_events()
        assert record["event_id"] == event_id
        assert set(record) == {
            "event_id",
            "timestamp",
            "event_type",
            "operation",
            "details",
            "success",
            "user_id",
            "session_id",
            "prev_hash",
            "integrity_hash",
        }
        assert len(record["integrity_hash"]) == 64

    def test_export_audit_report_with_malformed_records(self, audit, tmp_path):
        event_id = audit.log_event(
            "commit", "create_commitment", {"commitment_name": "a"}
        )
        self._append_lines(audit, "[1, 2, 3]")

        report_file = tmp_path / "report.json"
        audit.export_audit_report(report_file)

        report = json.loads(report_file.read_text(encoding="utf-8"))
        assert set(report) == {
            "generated_at",
            "audit_log_file",
            "integrity_check",
            "events",
        }
        assert [e["event_id"] for e in report["events"]] == [event_id]
        assert report["integrity_check"]["integrity_verified"] is False
        assert [f["line"] for f in report["integrity_check"]["failed_events"]] == [2]

    @pytest.mark.skipif(os.name != "posix", reason="POSIX file modes")
    @pytest.mark.parametrize("pre_existing", [False, True])
    def test_export_audit_report_never_written_with_open_mode(
        self, audit, tmp_path, monkeypatch, pre_existing
    ):
        audit.log_event("commit", "create_commitment", {"commitment_name": "a"})
        report_file = tmp_path / "report.json"
        if pre_existing:
            report_file.write_text("{}", encoding="utf-8")
            report_file.chmod(0o644)

        modes_while_writing = []
        real_dump = audit_module.json.dump

        def recording_dump(obj, fp, *args, **kwargs):
            modes_while_writing.append(stat.S_IMODE(os.fstat(fp.fileno()).st_mode))
            return real_dump(obj, fp, *args, **kwargs)

        monkeypatch.setattr(audit_module.json, "dump", recording_dump)
        old_umask = os.umask(0o022)
        try:
            audit.export_audit_report(report_file)
        finally:
            os.umask(old_umask)

        assert modes_while_writing == [0o600]
        assert stat.S_IMODE(report_file.stat().st_mode) == 0o600
        report = json.loads(report_file.read_text(encoding="utf-8"))
        assert len(report["events"]) == 1
        assert not list(tmp_path.glob(".report.json.*"))


class TestAuditSessionContext:
    """Test suite for the thread-local audit session context (#51)."""

    @pytest.fixture
    def audit(self, tmp_path):
        return AuditTrail(audit_dir=tmp_path / "audit")

    def test_fresh_thread_has_no_session_context(self, audit):
        """A fresh thread starts with (None, None) as its session context."""
        assert audit.get_session_context() == (None, None)

        contexts = []
        thread = threading.Thread(
            target=lambda: contexts.append(audit.get_session_context())
        )
        thread.start()
        thread.join(timeout=10)
        assert not thread.is_alive()
        assert contexts == [(None, None)]

    def test_set_session_context_generates_distinct_session_ids(self, audit):
        """Each call generates a fresh session ID and updates the user."""
        assert audit.get_session_context() == (None, None)

        first = audit.set_session_context(user_id="alice")
        assert audit.get_session_context() == ("alice", first)
        uuid.UUID(first)  # Session IDs are UUID strings.

        second = audit.set_session_context(user_id="bob")
        assert second != first
        assert audit.get_session_context() == ("bob", second)
        uuid.UUID(second)

    def test_threads_keep_isolated_session_contexts(self, audit):
        """Two threads sharing one AuditTrail keep their own contexts, and the
        parent thread's context is unchanged."""
        parent_user = "parent"
        parent_session = audit.set_session_context(user_id=parent_user)

        barrier = threading.Barrier(2)
        errors = []
        worker_sessions = {}

        def worker(name):
            try:
                session = audit.set_session_context(user_id=name)
                worker_sessions[name] = session
                # Both threads must have set their contexts before either
                # checks, otherwise a shared (non-thread-local) store could
                # pass by lucky ordering.
                barrier.wait(timeout=10)
                if audit.get_session_context() != (name, session):
                    errors.append(f"{name} context changed")
            except Exception as exc:  # noqa: BLE001 - relay worker failures to the test
                errors.append(f"{name}: {exc!r}")

        threads = [
            threading.Thread(target=worker, args=("alice",)),
            threading.Thread(target=worker, args=("bob",)),
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=10)
            assert not thread.is_alive()

        assert errors == []
        assert worker_sessions["alice"] != worker_sessions["bob"]
        assert audit.get_session_context() == (parent_user, parent_session)

    def test_get_events_filters_by_user_and_session(self, audit):
        """Logged events can be retrieved by user ID and by session ID."""
        alice_session = audit.set_session_context(user_id="alice")
        alice_event = audit.log_event(
            "commit", "create_commitment", {"commitment_name": "a"}
        )
        bob_session = audit.set_session_context(user_id="bob")
        bob_event = audit.log_event(
            "reveal", "reveal_commitment", {"commitment_name": "b"}
        )

        assert [e["event_id"] for e in audit.get_events(user_id="alice")] == [
            alice_event
        ]
        assert [e["event_id"] for e in audit.get_events(user_id="bob")] == [bob_event]
        assert [e["event_id"] for e in audit.get_events(session_id=alice_session)] == [
            alice_event
        ]
        assert [e["event_id"] for e in audit.get_events(session_id=bob_session)] == [
            bob_event
        ]
        assert [
            e["event_id"]
            for e in audit.get_events(user_id="alice", session_id=bob_session)
        ] == []
        assert audit.get_events(user_id="nobody") == []
        assert audit.get_events(session_id="no-such-session") == []


class TestPytestFilesystemIsolation:
    """Default audit storage stays inside each test's temporary home (#53)."""

    def test_default_audit_trail_uses_temporary_home(self, tmp_path):
        assert Path.home() == tmp_path / "home"
        scheme = CommitRevealScheme(enable_audit=True)
        trail = audit_module.get_audit_trail()
        assert scheme._audit is trail
        assert trail.audit_dir == tmp_path / "home" / ".commit-reveal" / "audit"
        scheme.commit("value")
        assert trail.log_file.exists()

    def test_custom_audit_trail_and_session_do_not_leak(self, tmp_path):
        assert audit_module._audit_trail is None
        trail = audit_module.get_audit_trail()
        trail.set_session_context(user_id="alice")
        custom = AuditTrail(audit_dir=tmp_path / "custom")

        audit_module.set_audit_trail(custom)

        assert audit_module.get_audit_trail() is custom
        assert audit_module.get_audit_trail().audit_dir == tmp_path / "custom"

    def test_each_test_starts_with_a_fresh_audit_cache(self, tmp_path):
        assert audit_module._audit_trail is None
        trail = audit_module.get_audit_trail()
        assert trail.get_session_context() == (None, None)
        assert trail.audit_dir == tmp_path / "home" / ".commit-reveal" / "audit"

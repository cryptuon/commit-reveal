import pytest

from commit_reveal.validation import SecureString, SecurityError, secure_wipe_bytes


def test_secure_wipe_bytes_is_deprecated():
    data = b"secret"
    with pytest.warns(DeprecationWarning, match="secure_wipe_bytes"):
        secure_wipe_bytes(data)
    assert data == b"secret"


def test_secure_string_is_deprecated():
    value = "secret"
    with pytest.warns(DeprecationWarning, match="SecureString"):
        wrapped = SecureString(value)
    assert str(wrapped) == value
    wrapped.clear()
    with pytest.raises(SecurityError):
        str(wrapped)
    assert value == "secret"

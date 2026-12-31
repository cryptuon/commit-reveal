"""In-process tests for the optional MCP tools."""

import asyncio
import os
import subprocess
import sys

import pytest

from commit_reveal import CommitRevealScheme, secure_cli


def test_core_import_without_site_packages():
    subprocess.run(
        [sys.executable, "-E", "-S", "-c", "import commit_reveal"], check=True
    )


@pytest.fixture
def server(tmp_path, monkeypatch):
    pytest.importorskip("mcp")
    from commit_reveal import mcp_server

    monkeypatch.setattr(secure_cli, "get_storage_path", lambda: tmp_path / "store")
    return mcp_server


def test_tools(server):
    tools = asyncio.run(server.mcp.list_tools())
    assert {tool.name for tool in tools} == {
        "commit",
        "reveal",
        "verify",
        "verify_proof",
        "list_commitments",
    }
    for tool in tools:
        assert tool.annotations.readOnlyHint == (tool.name != "commit")

    content, result = asyncio.run(
        server.mcp.call_tool("commit", {"name": "forecast", "value": "rain"})
    )
    data = secure_cli.load_commitment("forecast")
    assert result == {"result": data["commitment"]}
    assert data["salt"] not in str((content, result))
    path = secure_cli.get_storage_path() / "forecast.json"
    assert "rain" not in path.read_text()
    if os.name == "posix":
        assert path.stat().st_mode & 0o777 == 0o600
    assert server.list_commitments() == ["forecast"]
    assert server.reveal("forecast", "rain")
    assert not server.reveal("forecast", "sun")
    assert not server.reveal("missing", "rain")
    assert not server.verify_proof("forecast")


def test_custom_hash_and_proof(server):
    sha512_scheme = CommitRevealScheme("sha512", enable_audit=False)
    digest = server.commit("bid", "42", hash_algorithm="sha512", zkp=True)
    salt = secure_cli.load_commitment("bid")["salt"]
    assert sha512_scheme.verify("42", bytes.fromhex(salt), bytes.fromhex(digest))
    assert server.reveal("bid", "42")
    assert server.verify_proof("bid")
    assert server.verify(digest, "42", salt, hash_algorithm="sha512")


def test_stateless_verify(server):
    scheme = CommitRevealScheme(enable_audit=False)
    digest, salt = scheme.commit("snow")
    assert server.verify(digest.hex(), "snow", salt.hex())
    assert not server.verify(digest.hex(), "rain", salt.hex())
    assert not server.verify("bad hex", "snow", salt.hex())
    assert not secure_cli.get_storage_path().exists()

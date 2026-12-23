"""Optional stdio MCP server backed by the secure CLI store."""

from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations

from . import CommitRevealScheme, SecurityError, ValidationError, secure_cli

mcp = FastMCP("commit-reveal")


def commit(
    name: str, value: str, hash_algorithm: str = "sha256", zkp: bool = False
) -> str:
    """Write or replace a named commitment on disk. Return only the commitment hex."""
    scheme = CommitRevealScheme(hash_algorithm, use_zkp=zkp, enable_audit=False)
    digest, salt = scheme.commit(value)
    proof = None
    if zkp:
        key, point, challenge, response = scheme.create_zkp_proof(value, salt, digest)
        proof = {
            "public_key": key,
            "R_compressed": point,
            "challenge": challenge,
            "response": response,
        }
    secure_cli.save_secure_commitment(name, digest, salt, proof, scheme.hash_algorithm)
    return digest.hex()


def reveal(name: str, value: str) -> bool:
    """Read a local commitment and check the value without writing to disk."""
    data = secure_cli.load_commitment(name)
    if not data:
        return False
    return verify(
        data["commitment"], value, data["salt"], data.get("hash_algorithm", "sha256")
    )


def verify(
    commitment_hex: str, value: str, salt_hex: str, hash_algorithm: str = "sha256"
) -> bool:
    """Check another party's reveal without reading or writing disk."""
    try:
        scheme = CommitRevealScheme(hash_algorithm, enable_audit=False)
        return scheme.verify(
            value, bytes.fromhex(salt_hex), bytes.fromhex(commitment_hex)
        )
    except (ValueError, ValidationError, SecurityError):
        return False


def verify_proof(name: str) -> bool:
    """Check a locally stored Schnorr proof without writing to disk."""
    try:
        data = secure_cli.load_commitment(name)
        if not data or not data.get("zkp"):
            return False
        proof = data["zkp_data"]
        scheme = CommitRevealScheme(use_zkp=True, enable_audit=False)
        return scheme.verify_zkp_proof(
            bytes.fromhex(data["commitment"]),
            tuple(proof["public_key"]),
            bytes.fromhex(proof["R_compressed"]),
            proof["challenge"],
            proof["response"],
        )
    except (KeyError, TypeError, ValueError, ValidationError, SecurityError):
        return False


def list_commitments() -> list[str]:
    """List local commitment names without writing to disk."""
    return secure_cli.list_commitments()


mcp.add_tool(
    commit,
    annotations=ToolAnnotations(
        readOnlyHint=False, destructiveHint=True, openWorldHint=False
    ),
)
for tool in (reveal, verify, verify_proof, list_commitments):
    mcp.add_tool(
        tool, annotations=ToolAnnotations(readOnlyHint=True, openWorldHint=False)
    )


def main() -> None:
    """Serve MCP requests over standard input and output."""
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()

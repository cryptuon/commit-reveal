# MCP server

Install the optional server in a Python 3.10+ environment. The package is not
on PyPI yet, so install it from GitHub.

```sh
pip install "commit-reveal[mcp] @ git+https://github.com/cryptuon/commit-reveal.git"
command -v commit-reveal-mcp
```

On Windows, use `where.exe commit-reveal-mcp` to find the executable.
Replace the example path below with the absolute path from your installation.
The client starts the server over stdio.

## Claude Code

```sh
claude mcp add --transport stdio commit-reveal -- /path/to/commit-reveal-mcp
```

## Claude Desktop and Cursor

In Claude Desktop, open **Settings → Developer → Edit Config** and edit
`claude_desktop_config.json`. In Cursor, use `.cursor/mcp.json` in your project.
Merge this entry with any existing servers and restart the client.

```json
{
  "mcpServers": {
    "commit-reveal": {
      "command": "/path/to/commit-reveal-mcp"
    }
  }
}
```

## VS Code

Add the server to `.vscode/mcp.json` in your workspace.

```json
{
  "servers": {
    "commit-reveal": {
      "type": "stdio",
      "command": "/path/to/commit-reveal-mcp"
    }
  }
}
```

## Commit to your forecast, reveal after the event

1. Before the forecast window closes, ask your agent to call
   `commit(name="final-score", value="2-1", zkp=true)`. Share the returned
   commitment hex before kickoff. Keep the exact forecast text for later.
2. After the match, call `reveal(name="final-score", value="2-1")` on the
   same account. A match returns `true`. This is a local check. It doesn't
   publish the forecast or return the salt.
3. To check someone else's published reveal, call
   `verify(commitment_hex=..., value="2-1", salt_hex=...)`. This uses no local
   records. If they chose a different hash, pass the same `hash_algorithm`
   they used for `commit` (the default is `sha256`).

Only `commit` writes to disk. It saves the salt and optional proof in the
[secure CLI](cli.md) store under `~/.commit-reveal`. Reusing a name replaces
its record. Use `list_commitments()` to see names and `verify_proof(name="final-score")`
to check a saved proof. The agent sees the value you supply, so choose a
client you trust with your forecast.

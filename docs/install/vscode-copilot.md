# Install in VS Code + GitHub Copilot

> **Untested — written from VS Code's official docs ([code.visualstudio.com/docs/agent-customization/mcp-servers](https://code.visualstudio.com/docs/agent-customization/mcp-servers), [MCP configuration reference](https://code.visualstudio.com/docs/agents/reference/mcp-configuration)).** Nobody has confirmed these steps in VS Code yet. If you do, please open an issue or pull request.

> **Pre-release:** `@sso-auditor/mcp` is not published to npm yet, so the `npx` config below won't start the server until it is. Use [From source](#from-source-works-today) for now.

Requires Node.js 20 or later.

VS Code currently has two MCP config formats. The docs recommend the Copilot one for new setups; the older editor-managed format (`.vscode/mcp.json` with a `servers` key) belongs to the "Local harness", which the docs say will be removed in February 2027.

## Option A: Copilot config (recommended by the docs)

User-level file: `~/.copilot/mcp-config.json` (or `$COPILOT_HOME/mcp-config.json` when `COPILOT_HOME` is set). A workspace-root `.mcp.json` with the same format is also read when the experimental setting `chat.mcp.workspaceRootConfig.enabled` is on.

```json
{
  "mcpServers": {
    "sso-auditor": {
      "type": "stdio",
      "command": "npx",
      "args": ["-y", "@sso-auditor/mcp"],
      "tools": ["*"]
    }
  }
}
```

Optional: `"env": { "SSO_AUDITOR_ALLOWED_DIRS": "/Users/you/sso-cases" }` (string values).

## Option B: `.vscode/mcp.json` (deprecated format)

In a workspace, `.vscode/mcp.json`:

```json
{
  "servers": {
    "sso-auditor": {
      "type": "stdio",
      "command": "npx",
      "args": ["-y", "@sso-auditor/mcp"]
    }
  }
}
```

Or add it to your user profile from a shell:

```bash
code --add-mcp '{"name":"sso-auditor","type":"stdio","command":"npx","args":["-y","@sso-auditor/mcp"]}'
```

Or in VS Code: Command Palette > **MCP: Add Server** > **Command (stdio)**.

## From source (works today)

```bash
git clone https://github.com/andresbeltre/sso-auditor-agent.git
cd sso-auditor-agent
npm install
npm run build
npm run check:mcp   # should print: MCP ROUNDTRIP OK (<n> tools)
```

Replace the command in either format with `node` and the absolute path:

```json
{
  "mcpServers": {
    "sso-auditor": {
      "type": "stdio",
      "command": "node",
      "args": ["/Users/you/sso-auditor-agent/packages/mcp/dist/stdio.js"],
      "tools": ["*"]
    }
  }
}
```

## Which files it can read

Paths must be absolute. The docs say the Local harness (Option B) gives servers the workspace folders as MCP roots, so reads are limited to the open workspace; with the Copilot config (Option A) the workspace folders don't set the roots. If no roots are shared, the server can read any absolute path your user can read. Set `SSO_AUDITOR_ALLOWED_DIRS` to limit it either way. Details: [docs/privacy.md](../privacy.md#path-rules).

## Verify

1. Command Palette > **MCP: List Servers**: `sso-auditor` should be running (**Show Output** shows its log). Accept the trust prompt when VS Code asks to start it.
2. Open the cloned `sso-auditor-agent` folder, switch Copilot Chat to agent mode, and ask:

   > Use the sso-auditor tools to audit fixtures/okta/saml-response-audience-mismatch.xml against fixtures/okta/sp-metadata.xml. Load them by absolute path.

3. Expand the tool calls in the chat to confirm they ran (a plausible answer alone doesn't prove the server is connected). You should see `load_artifact`, `parse_saml_response`, `parse_sp_metadata` and `compare_metadata`, and an answer naming an **audience mismatch**: the assertion's audience is `https://app.example.com/` (trailing slash) but the SP entity ID is `https://app.example.com`. The NameID appears masked as `s***@example.org`.

## Troubleshooting

- **Server running but tools missing:** a running server doesn't guarantee its tools are available in the current chat session; check the tools picker.
- **Trust decisions:** reset them with **MCP: Reset Trust**.
- **Before publish, `npx` fails with a 404 from npm:** use From source.
- **"only absolute paths are accepted":** ask for the full path.

## Sources

- MCP servers in VS Code: https://code.visualstudio.com/docs/agent-customization/mcp-servers (Copilot config locations and format, deprecation of the Local harness, `code --add-mcp`, MCP: Add Server)
- MCP configuration reference: https://code.visualstudio.com/docs/agents/reference/mcp-configuration (`servers` / `mcpServers` fields, roots behaviour)
- Manage MCP servers: https://code.visualstudio.com/docs/agents/run/manage-mcp-servers (MCP: List Servers, trust, verifying tool calls)

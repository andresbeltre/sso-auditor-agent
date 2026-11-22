# Install in VS Code + GitHub Copilot

> **Untested — written from VS Code's official docs ([code.visualstudio.com/docs/agent-customization/mcp-servers](https://code.visualstudio.com/docs/agent-customization/mcp-servers), [MCP configuration reference](https://code.visualstudio.com/docs/agents/reference/mcp-configuration), [MCP developer guide](https://code.visualstudio.com/api/extension-guides/ai/mcp)).** Nobody has confirmed these steps in VS Code yet. If you do, please open an issue or pull request.

> **Pre-release:** `@sso-auditor/mcp` is not published to npm yet, so the `npx` config below won't start the server until it is. Use [From source](#from-source-works-today) for now.

Requires Node.js 20 or later.

VS Code currently has two MCP config formats. The docs recommend the Copilot one for new setups; the older editor-managed format (`.vscode/mcp.json` with a `servers` key) belongs to the "Local harness", which the docs say will be removed in February 2027.

## Option A: Copilot config (recommended by the docs)

User-level file: `~/.copilot/mcp-config.json` (or `$COPILOT_HOME/mcp-config.json` when `COPILOT_HOME` is set). A workspace-root `.mcp.json` with the same format is the workspace option; the docs describe the experimental setting `chat.mcp.workspaceRootConfig.enabled` as offering it in **MCP: Add Server**.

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

Paths must be absolute. The docs say the Local harness (Option B) gives servers the workspace folders as MCP roots, so reads are limited to the open workspace; with the Copilot config (Option A) the workspace folders don't set the roots, so the roots Copilot shares may not include the open folder. If the app supports MCP roots, the server reads only inside the folders the app shares, and refuses every read until it has them; if the app supports roots but shares no folders, every read is refused with "the client shared no folders (MCP roots)". If the app does not support roots, the server can read any absolute path your user account can read. Set `SSO_AUDITOR_ALLOWED_DIRS` to limit it either way. If the verify step below fails with a roots error under Option A, use Option B for now. Details: [docs/privacy.md](../privacy.md#path-rules).

## Verify

1. Command Palette > **MCP: List Servers**: `sso-auditor` should be running (**Show Output** shows its log). Accept the trust prompt when VS Code asks to start it.
2. Open the cloned `sso-auditor-agent` folder, switch Copilot Chat to agent mode, and ask:

   > Use the sso-auditor tools to audit fixtures/okta/saml-response-audience-mismatch.xml against fixtures/okta/sp-metadata.xml. Load them by absolute path.

3. Expand the tool calls in the chat to confirm they ran (a plausible answer alone doesn't prove the server is connected). You should see `load_artifact`, `parse_saml_response`, `parse_sp_metadata` and `compare_metadata`, and an answer naming an **audience mismatch**: the assertion's audience is `https://app.example.com/` (trailing slash) but the SP entity ID is `https://app.example.com`. The NameID appears masked as `s***@example.org`.

## Troubleshooting

- **Server running but tools missing:** a running server doesn't guarantee its tools are available in the current chat session; check the tools picker.
- **Trust decisions:** reset them with **MCP: Reset Trust**.
- **Before publish, `npx` fails with a 404 from npm:** use From source.
- **"the client shared no folders (MCP roots)" or "outside the folders the client shared (MCP roots)":** the app supports MCP roots and the file is not inside a folder it shares. Open the file's folder as the workspace or project, or move the file into it.
- **"only absolute paths are accepted":** ask for the full path.

## Sources

- MCP servers in VS Code: https://code.visualstudio.com/docs/agent-customization/mcp-servers (overview, deprecation of the Local harness)
- MCP configuration reference: https://code.visualstudio.com/docs/agents/reference/mcp-configuration (Copilot config locations, `mcpServers` and `servers` fields, `chat.mcp.workspaceRootConfig.enabled`, `code --add-mcp`)
- MCP developer guide: https://code.visualstudio.com/api/extension-guides/ai/mcp (roots behaviour of the Local harness and the Copilot harness)
- Manage MCP servers: https://code.visualstudio.com/docs/agents/run/manage-mcp-servers (MCP: List Servers, trust, verifying tool calls)
